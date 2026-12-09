<?php declare(strict_types=1);

/***********************************************************************
 * This file is part of KeyHarbor for BASE3 Framework.
 *
 * KeyHarbor manages durable API credentials for BASE3 applications.
 * It provides secure credential lifecycle and encryption profiles.
 * Authorization and credential subjects follow existing shared contracts.
 *
 * Developed by Daniel Dahme
 * Licensed under GPL-3.0
 * https://www.gnu.org/licenses/gpl-3.0.en.html
 *
 * https://base3.de
 * https://github.com/ddbase3/KeyHarbor
 **********************************************************************/

namespace Base3\KeyHarbor\Display;

use Base3\CoreFoundation\Usermanager\Permission;
use Base3\CoreFoundation\Authorization\Dto\AuthorizationRequest;
use Base3\CoreFoundation\Authorization\Api\IAuthorizationService;
use Base3\CoreFoundation\Api\IAssetResolver;
use Base3\CoreFoundation\Api\IDisplay;
use Base3\CoreFoundation\Api\IMvcView;
use Base3\CoreFoundation\Api\IRequest;
use Base3\CoreFoundation\LinkTarget\Api\ILinkTargetService;
use Base3\CoreFoundation\Logger\Api\ILogger;
use Base3\CoreFoundation\Usermanager\User;
use Base3\CredentialFoundation\Dto\CredentialServiceDefinition;
use InvalidArgumentException;
use Base3\KeyHarbor\Dto\IssuedCredential;
use Base3\KeyHarbor\Exception\CredentialHmacConfigurationException;
use Base3\KeyHarbor\Exception\CredentialManagementException;
use Base3\KeyHarbor\Model\ApiCredential;
use Base3\KeyHarbor\Service\CredentialManagementService;
use Throwable;

/**
 * Lets the current user manage only their own API credentials.
 */
final class KeyManagementDisplay implements IDisplay {

	public function __construct(
		private readonly IRequest $request,
		private readonly IMvcView $view,
		private readonly IAssetResolver $assetResolver,
		private readonly ILinkTargetService $linkTargetService,
		private readonly ILogger $logger,
		private readonly CredentialManagementService $managementService,
		private readonly IAuthorizationService $settingsAuthorization
	) {}

	public static function getName(): string {
		return 'keymanagementdisplay';
	}

	public function setData($data) {
		// no-op
	}

	public function getOutput(string $out = 'html', bool $final = false): string {
		if (!$this->settingsAuthorization->decide(new AuthorizationRequest(
			$this->settingsAuthorization->getDefaultAuthority(),
			Permission::for('feature', \Base3\KeyHarbor\SettingsTab\KeymanagementSettingsTab::getName())
		))->isAllowed()) {
			http_response_code(403);
			return '';
		}

		if (strtolower($out) === 'json') {
			return $this->handleJson($final);
		}

		return $this->handleHtml();
	}

	public function getHelp(): string {
		$this->view->setPath(dirname(__DIR__, 2));
		$this->view->loadBricks('Display');
		$translations = $this->view->getBricks('keyharbor_management_display');
		$translations = is_array($translations) ? $translations : [];
		$help = trim((string)($translations['help'] ?? ''));
		return $help !== '' ? $help : 'Manage API credentials owned by the current user.';
	}

	private function handleHtml(): string {
		$this->view->setPath(dirname(__DIR__, 2));
		$this->view->loadBricks('Display');
		$translations = $this->view->getBricks('keyharbor_management_display');
		$translations = is_array($translations) ? $translations : [];

		$error = '';
		$profile = [];
		$canAdmin = false;

		try {
			$user = $this->managementService->getCurrentUser();
			$canAdmin = $this->managementService->isCurrentUserAdmin();
			$profile = $this->userToArray($user, $canAdmin);
		} catch (CredentialManagementException $exception) {
			$error = trim((string)($translations['error_' . $exception->getReason()] ?? ''));
			if ($error === '') {
				$error = $exception->getMessage();
			}
		} catch (Throwable $throwable) {
			$this->logFailure('KeyHarbor user display failed.', $throwable);
			$error = trim((string)($translations['unavailable_error'] ?? ''));
			if ($error === '') {
				$error = 'Credential management is currently unavailable.';
			}
		}

		$this->view->setTemplate('Display/KeyManagementDisplay.php');
		$this->view->assign('error', $error);
		$this->view->assign('profile', $profile);
		$this->view->assign('translations', $translations);
		$this->view->assign(
			'service',
			$this->linkTargetService->getLink([
				'name' => self::getName(),
				'out' => 'json'
			])
		);
		$this->view->assign(
			'cssUrl',
			$this->assetResolver->resolve('plugin/KeyHarbor/assets/keyharbor/keyharbor.css')
		);
		$this->view->assign(
			'gridJsUrl',
			$this->assetResolver->resolve('plugin/ClientStack/assets/modulargrid/index.js')
		);

		$this->view->assign('gridCssUrl', $this->assetResolver->resolve('plugin/ClientStack/assets/modulargrid/styles/modulargrid.css'));
		$this->view->assign('dialogCssUrl', $this->assetResolver->resolve('plugin/ClientStack/assets/modulardialog/styles/modulardialog.css'));
		$this->view->assign('dialogJsUrl', $this->assetResolver->resolve('plugin/ClientStack/assets/modulardialog/index.js'));

		return $this->view->loadTemplate();
	}

	private function handleJson(bool $final): string {
		$errorId = $this->createErrorId();

		try {
			$response = $this->buildJsonResponse();
		} catch (CredentialHmacConfigurationException $exception) {
			$response = [
				'ok' => false,
				'error_code' => 'hmac_configuration',
				'error' => $exception->getMessage()
			];
		} catch (CredentialManagementException $exception) {
			$response = [
				'ok' => false,
				'error_code' => $exception->getReason(),
				'error' => $exception->getMessage()
			];
		} catch (InvalidArgumentException $exception) {
			$response = [
				'ok' => false,
				'error_code' => 'invalid_input',
				'error' => $exception->getMessage()
			];
		} catch (Throwable $throwable) {
			$this->logFailure('KeyHarbor user request failed.', $throwable, [
				'error_id' => $errorId
			]);
			$response = [
				'ok' => false,
				'error_code' => 'internal_error',
				'error_id' => $errorId,
				'error' => 'Credential request failed. Reference: ' . $errorId
			];
		}

		if ($final && !headers_sent()) {
			header('Content-Type: application/json; charset=utf-8');
		}

		return (string)json_encode(
			$response,
			JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT
		);
	}

	/**
	 * @return array<string,mixed>
	 */
	private function buildJsonResponse(): array {
		$this->assertAjaxJsonRequest();
		$payload = $this->request->getJsonBody();
		$mode = $this->readString($payload, 'mode', 'list');

		if ($mode === 'list') {
			foreach (['search', 'status', 'sort', 'direction'] as $key) {
				if (array_key_exists($key, $payload) && !is_string($payload[$key])) {
					throw new InvalidArgumentException('Invalid credential query option: ' . $key);
				}
			}
			$user = $this->managementService->getCurrentUser();
			$now = time();
			$total = null;
			$credentials = $this->managementService->listForCurrentUser([
				'page' => $this->readPageNumber($payload, 'page', 1),
				'pageSize' => $this->readPageNumber($payload, 'pageSize', 50),
				'search' => $this->readString($payload, 'search'),
				'status' => $this->readString($payload, 'status'),
				'sort' => $this->readString($payload, 'sort', 'created_at') ?: 'created_at',
				'direction' => $this->readString($payload, 'direction', 'desc') ?: 'desc',
				'serviceOnly' => false,
				'now' => $now
			], $total);
			return [
				'ok' => true,
				'profile' => $this->userToArray(
					$user,
					$this->managementService->isCurrentUserAdmin()
				),
				'services' => array_map(
					fn(CredentialServiceDefinition $service): array => $service->toArray(),
					$this->managementService->getAvailableServices()
				),
				'total' => $total,
				'credentials' => array_map(
					fn(ApiCredential $credential): array => $this->credentialToArray($credential, $now),
					$credentials
				)
			];
		}

		if ($mode === 'create') {
			$issued = $this->managementService->createForCurrentUser(
				$this->readString($payload, 'label'),
				$this->readString($payload, 'notification_address'),
				$this->readString($payload, 'notification_language'),
				$this->readNullableTimestamp($payload, 'expires_at'),
				$this->readServiceIds($payload),
				$this->readString($payload, 'authentication_mode', 'bearer')
			);
			return $this->issuedResponse('created', $issued);
		}

		if ($mode === 'update') {
			$credential = $this->managementService->updateForCurrentUser(
				$this->readString($payload, 'credential_id'),
				$this->readString($payload, 'label'),
				$this->readString($payload, 'notification_address'),
				$this->readString($payload, 'notification_language'),
				$this->readNullableTimestamp($payload, 'expires_at'),
				$this->readServiceIds($payload)
			);
			return [
				'ok' => true,
				'action' => 'updated',
				'credential' => $this->credentialToArray($credential)
			];
		}

		if ($mode === 'rotate') {
			$issued = $this->managementService->rotateForCurrentUser(
				$this->readString($payload, 'credential_id')
			);
			return $this->issuedResponse('rotated', $issued);
		}

		if ($mode === 'revoke') {
			$credential = $this->managementService->revokeForCurrentUser(
				$this->readString($payload, 'credential_id')
			);
			return [
				'ok' => true,
				'action' => 'revoked',
				'credential' => $this->credentialToArray($credential)
			];
		}

		if ($mode === 'delete') {
			$credentialId = $this->readString($payload, 'credential_id');
			$this->managementService->deleteForCurrentUser($credentialId);
			return [
				'ok' => true,
				'action' => 'deleted',
				'credential_id' => $credentialId
			];
		}

		throw new InvalidArgumentException('Unsupported credential management mode: ' . $mode);
	}

	/**
	 * @return array<string,mixed>
	 */
	private function issuedResponse(string $action, IssuedCredential $issued): array {
		return [
			'ok' => true,
			'action' => $action,
			'credential' => $this->credentialToArray($issued->getCredential()),
			'token' => $issued->getGeneratedToken()->getToken()
		];
	}

	/**
	 * @return array<string,mixed>
	 */
	private function credentialToArray(ApiCredential $credential, ?int $now = null): array {
		$now ??= time();
		$status = 'active';
		if ($credential->isRevoked()) {
			$status = 'revoked';
		} elseif ($credential->isExpired($now)) {
			$status = 'expired';
		}

		return [
			'id' => $credential->getId(),
			'public_id' => $credential->getPublicId(),
			'token_prefix' => 'b3k_' . $credential->getPublicId() . '_',
			'label' => $credential->getLabel(),
			'notification_address' => $credential->getNotificationAddress(),
			'notification_language' => $credential->getNotificationLanguage(),
			'auth_mode' => $credential->isHmacEnabled() ? 'hmac' : 'bearer',
			'created_at' => $credential->getCreatedAt(),
			'expires_at' => $credential->getExpiresAt(),
			'revoked_at' => $credential->getRevokedAt(),
			'status' => $status,
			'service_ids' => $credential->getServiceIds()
		];
	}

	/**
	 * @return array<string,mixed>
	 */
	private function userToArray(User $user, bool $admin): array {
		return [
			'id' => (string)$user->id,
			'login' => (string)($user->userid ?? ''),
			'name' => (string)($user->name ?? ''),
			'email' => (string)($user->email ?? ''),
			'language' => (string)($user->lang ?? ''),
			'admin' => $admin
		];
	}

	/**
	 * @param array<string,mixed> $payload
	 */
	private function readString(array $payload, string $key, string $default = ''): string {
		$value = $payload[$key] ?? $default;
		return is_scalar($value) ? trim((string)$value) : $default;
	}

	/**
	 * @param array<string,mixed> $payload
	 */
	private function readPageNumber(array $payload, string $key, int $default): int {
		$value = $payload[$key] ?? $default;
		if (!is_int($value) || $value < 1) {
			throw new InvalidArgumentException('Invalid credential page number.');
		}
		return $value;
	}

	/** @param array<string,mixed> $payload */
	private function readNullableTimestamp(array $payload, string $key): ?int {
		$value = $payload[$key] ?? null;
		if ($value === null || $value === '') {
			return null;
		}
		if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
			throw new InvalidArgumentException('Credential expiration must be a Unix timestamp or null.');
		}
		return (int)$value;
	}

	/**
	 * @param array<string,mixed> $payload
	 * @return array<int,mixed>
	 */
	private function readServiceIds(array $payload): array {
		$serviceIds = $payload['service_ids'] ?? [];
		if (!is_array($serviceIds)) {
			throw new InvalidArgumentException('Credential service ids must be an array.');
		}
		return array_values($serviceIds);
	}

	private function assertAjaxJsonRequest(): void {
		$method = strtoupper(trim((string)$this->request->server('REQUEST_METHOD', '')));
		$requestedWith = strtolower(trim((string)$this->request->server('HTTP_X_REQUESTED_WITH', '')));
		$contentType = strtolower(trim((string)$this->request->server('CONTENT_TYPE', '')));

		if ($method !== 'POST' || $requestedWith !== 'xmlhttprequest' ||
			!str_starts_with($contentType, 'application/json')) {
			throw new InvalidArgumentException(
				'Credential management requests must use AJAX with a JSON POST body.'
			);
		}
	}

	private function createErrorId(): string {
		return bin2hex(random_bytes(6));
	}

	/**
	 * @param array<string,mixed> $context
	 */
	private function logFailure(string $message, Throwable $throwable, array $context = []): void {
		$errorId = trim((string)($context['error_id'] ?? ''));
		$parts = [rtrim($message)];
		if ($errorId !== '') {
			$parts[] = 'Reference: ' . $errorId;
		}
		$parts[] = $this->formatThrowable($throwable);

		$this->logger->error(implode(' ', $parts), [
			'scope' => 'keyharbor'
		]);
	}

	private function formatThrowable(Throwable $throwable): string {
		$parts = [];
		$current = $throwable;
		$depth = 0;

		while ($current !== null && $depth < 5) {
			$parts[] = $current::class . ': ' . $current->getMessage() .
				' @ ' . $current->getFile() . ':' . $current->getLine();
			$current = $current->getPrevious();
			$depth++;
		}

		return implode(' <- ', $parts);
	}
}
