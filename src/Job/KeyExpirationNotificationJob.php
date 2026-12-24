<?php declare(strict_types=1);

/***********************************************************************
 * This file is part of KeyHarbor for BASE3 Framework.
 *
 * KeyHarbor manages durable API credentials for BASE3 applications.
 * It provides secure credential lifecycle and encryption profiles.
 * Authorization and credential subjects follow existing shared contracts.
 *
 * Developed by Daniel Dahme
 * Licensed under GPL-3.0-or-later
 * https://www.gnu.org/licenses/gpl-3.0.en.html
 *
 * https://base3.de/v/keyharbor
 * https://github.com/ddbase3/KeyHarbor
 **********************************************************************/

namespace Base3\KeyHarbor\Job;

use Base3\CoreFoundation\Api\ISystemService;
use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\LinkTarget\Api\ILinkTargetService;
use Base3\CoreFoundation\Logger\Api\ILogger;
use Base3\CoreFoundation\State\Api\IStateStore;
use Base3\CoreFoundation\Worker\Api\IPolicyControlledJob;
use Base3\CoreFoundation\Worker\Policy\PolicyControlledJobTrait;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Display\KeyManagementDisplay;
use Base3\KeyHarbor\Display\KeyHarborAdminDisplay;
use Base3\KeyHarbor\Message\KeyExpiredMessageTypeDefinition;
use Base3\KeyHarbor\Message\KeyExpiringMessageTypeDefinition;
use Base3\KeyHarbor\Model\ApiCredential;
use Base3\KeyHarbor\Service\CredentialServiceCatalog;
use Base3\MessagingFoundation\Api\IMessageRenderer;
use Base3\MessagingFoundation\Api\IMessageService;
use Base3\MessagingFoundation\Dto\MessageAddress;
use RuntimeException;
use Throwable;

/**
 * Queues credential expiry warnings and expiry notifications through MessageHub.
 */
final class KeyExpirationNotificationJob implements IPolicyControlledJob {

	use PolicyControlledJobTrait;

	private const LOCK_KEY = 'locks.keyharbor.expiration-notification';
	private const LOCK_TTL_SECONDS = 900;
	private const WARNING_WINDOW_SECONDS = 604800;
	private const DEFAULT_PRIORITY = 1;

	private ?array $jobConfiguration = null;

	public function __construct(
		private readonly ICredentialRepository $repository,
		private readonly CredentialServiceCatalog $serviceCatalog,
		private readonly IMessageRenderer $messageRenderer,
		private readonly IMessageService $messageService,
		private readonly IStateStore $stateStore,
		private readonly IConfiguration $configuration,
		private readonly ISystemService $systemService,
		private readonly ILinkTargetService $linkTargetService,
		private readonly ILogger $logger
	) {}

	public static function getName(): string {
		return 'keyexpirationnotificationjob';
	}

	public function isActive(): bool {
		$configuration = $this->getJobConfiguration();
		return ((int)($configuration[self::getName() . '.active'] ?? 0)) === 1;
	}

	public function getPriority(): int {
		$configuration = $this->getJobConfiguration();
		return (int)($configuration[self::getName() . '.priority'] ?? self::DEFAULT_PRIORITY);
	}

	public function getPolicyDefinition(): array {
		return [
			'policy' => 'intervaljobpolicy',
			'data' => [
				'seconds' => 3600,
				'id' => 'keyharbor-expiration'
			]
		];
	}

	public function go(): string {
		if (!$this->stateStore->setIfNotExists(self::LOCK_KEY, time(), self::LOCK_TTL_SECONDS)) {
			return 'Skip (KeyHarbor expiration notification job already running)';
		}

		try {
			$now = time();
			$expired = $this->repository->findExpired($now);
			$expiring = $this->repository->findExpiring($now, $now + self::WARNING_WINDOW_SECONDS);
			$this->validateCredentials($expired, $expiring);

			$counts = ['queued' => 0, 'failed' => 0, 'opted_out' => 0];
			foreach ($expired as $credential) {
				$counts[$this->queueNotification($credential, true, $now)]++;
			}
			foreach ($expiring as $credential) {
				$counts[$this->queueNotification($credential, false, $now)]++;
			}

			$this->markRun();

			return 'KeyHarbor expiration notifications queued: ' . $counts['queued'] . '; failed: ' . $counts['failed']
				. ($counts['opted_out'] ? '; opted out: ' . $counts['opted_out'] : '') . '.';
		} finally {
			$this->stateStore->delete(self::LOCK_KEY);
		}
	}

	/**
	 * @param array<int,ApiCredential> $expired
	 * @param array<int,ApiCredential> $expiring
	 */
	private function validateCredentials(array $expired, array $expiring): void {
		foreach (array_merge($expired, $expiring) as $credential) {
			if (!$credential instanceof ApiCredential) {
				throw new RuntimeException('Credential repository returned an invalid expiration result.');
			}
		}
	}

	private function queueNotification(ApiCredential $credential, bool $expired, int $notifiedAt): string {
		try {
			$result = 'queued';
			$address = $credential->isServiceCredential() ? trim($credential->getNotificationAddress()) : '';
			if ($credential->isServiceCredential() && $address === '') {
				throw new RuntimeException('Credential has no notification address.');
			}
			if ($credential->getExpiresAt() === null) {
				throw new RuntimeException('Credential has no expiration timestamp.');
			}

			$typeName = $expired
				? KeyExpiredMessageTypeDefinition::getId()
				: KeyExpiringMessageTypeDefinition::getId();
			$language = $this->normalizeLanguage($credential->getNotificationLanguage());
			$context = $this->createContext($credential);
			$message = $this->messageRenderer
				->render($typeName, $language, $context)
				->withMetadata(
					[
						'keyharbor_credential_id' => $credential->getId(),
						'keyharbor_public_id' => $credential->getPublicId(),
						'keyharbor_owner_user_id' => $credential->getOwnerUserId(),
						'keyharbor_notification_kind' => $expired ? 'expired' : 'expiring'
					]
				);

			if ($credential->isServiceCredential()) {
				$this->messageService->enqueue(
					$message->withRecipients(
						[
							new MessageAddress('to', $address, $credential->getOwnerName())
						]
					),
					'',
					100,
					$notifiedAt
				);
			} else {
				$ids = $this->messageService->notify(
					$message,
					$credential->getOwnerUserId(),
					false,
					$notifiedAt
				);
				if ($ids === []) $result = 'opted_out';
			}
			$marked = $expired
				? $this->repository->markExpiryNotified($credential->getId(), $notifiedAt)
				: $this->repository->markWarningNotified($credential->getId(), $notifiedAt);

			if (!$marked) {
				throw new RuntimeException('Credential notification timestamp could not be marked.');
			}

			return $result;
		} catch (Throwable $throwable) {
			$this->logger->warning(
				'KeyHarbor credential notification could not be queued.',
				[
					'scope' => 'keyharbor',
					'credential_id' => $credential->getId(),
					'notification_kind' => $expired ? 'expired' : 'expiring',
					'error' => $throwable->getMessage(),
					'exception' => get_class($throwable)
				]
			);

			return 'failed';
		}
	}

	/**
	 * @return array<string,string>
	 */
	private function createContext(ApiCredential $credential): array {
		$expiresAt = $credential->getExpiresAt();
		if ($expiresAt === null) {
			throw new RuntimeException('Credential has no expiration timestamp.');
		}

		return [
			'user_name' => $this->plainText($credential->getOwnerName()),
			'key_label' => $this->plainText($credential->getLabel()),
			'key_public_id' => $credential->getPublicId(),
			'expires_at' => date('Y-m-d H:i:s T', $expiresAt),
			'service_labels' => $this->getServiceLabels($credential),
			'system_name' => $this->getSystemName(),
			'manage_url' => $this->linkTargetService->getLink(
				[
					'name' => $credential->isServiceCredential()
					? KeyHarborAdminDisplay::getName() : KeyManagementDisplay::getName(),
					'out' => 'html'
				]
			)
		];
	}

	private function getServiceLabels(ApiCredential $credential): string {
		$labels = [];
		foreach ($credential->getServiceIds() as $serviceId) {
			$service = $this->serviceCatalog->getService($serviceId);
			$labels[] = $this->plainText($service !== null ? $service->getLabel() : $serviceId);
		}

		return implode(', ', $labels);
	}

	private function getSystemName(): string {
		$host = $this->plainText($this->systemService->getHostSystemName());
		$embedded = $this->plainText($this->systemService->getEmbeddedSystemName());

		if ($host !== '' && $embedded !== '' && strcasecmp($host, $embedded) !== 0) {
			return $host . ' / ' . $embedded;
		}
		if ($host !== '') {
			return $host;
		}
		if ($embedded !== '') {
			return $embedded;
		}

		return 'BASE3';
	}

	private function normalizeLanguage(string $language): string {
		$language = strtolower(trim($language));
		return $language === '' ? 'en' : substr($language, 0, 12);
	}

	private function plainText(string $value): string {
		$value = strip_tags($value);
		$value = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value) ?? $value;
		return trim(preg_replace('/\s+/u', ' ', $value) ?? $value);
	}

	private function getJobConfiguration(): array {
		if ($this->jobConfiguration === null) {
			$this->jobConfiguration = (array)$this->configuration->get('job');
		}

		return $this->jobConfiguration;
	}
}
