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

namespace Base3\KeyHarbor\Privacy;

use Base3\CoreFoundation\Authorization\Api\IAuthorizationService;
use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\Privacy\Base\AbstractPrivacyProvider;
use Base3\CoreFoundation\Privacy\Dto\PrivacyOperation;
use Base3\CoreFoundation\Privacy\Dto\PrivacyOutcome;
use Base3\CoreFoundation\Privacy\Dto\PrivacyProcessingInformation;
use Base3\CoreFoundation\Privacy\Dto\PrivacyProviderRequest;
use Base3\CoreFoundation\Privacy\Dto\PrivacyProviderResult;
use Base3\CoreFoundation\Privacy\Dto\PrivacySubject;
use Base3\CoreFoundation\Translation\Api\ITranslation;
use RuntimeException;
use Base3\CoreFoundation\Usermanager\Api\IUsermanager;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Repository\DatabaseCredentialRepository;

/**
 * Owner participant for personal credentials and exact technical issuer associations.
 */
final class KeyHarborPrivacyProvider extends AbstractPrivacyProvider {

	public function __construct(
		private readonly IConfiguration $configuration,
		private readonly IAuthorizationService $authorization,
		private readonly ITranslation $translation,
		private readonly IUsermanager $users,
		private readonly ICredentialRepository $repository
	) {}

	public static function getName(): string {
		return 'keyharborprivacyprovider';
	}

	/**
	 * Verify the exact deployment and authority before any owner read or write.
	 * @return string|null Native account ID, or null for a verified external selector
	 * @throws RuntimeException If the scope is not this installation
	 */
	private function account(PrivacySubject $subject): ?string {
		$instance = $this->configuration->getString('privacydesk', 'instance_id');
		if ($instance === '' || $subject->instance !== $instance
			|| $subject->authority !== $this->authorization->getDefaultAuthority()) {
			throw new RuntimeException('Privacy subject is outside this installation.');
		}
		if ($subject->account === null) {
			return null;
		}
		$id = (string)$subject->account->id;
		if (trim($id) === '' || $id === 'internal') {
			throw new RuntimeException('Invalid native privacy subject.');
		}
		return $id;
	}

	public function describe(PrivacySubject $subject): array {
		$this->account($subject);
		return [
			new PrivacyProcessingInformation(
				'credential_metadata',
				$this->translation->translate('KeyHarborPrivacy', 'processing', 'purpose'),
				['credential_metadata', 'operation_grants', 'issuer_metadata', 'notification_markers'],
				['native_account', 'credential_manager', 'authentication'],
				['authorized_account', 'authorized_operators', 'configured_notification_transports'],
				$this->translation->translate('KeyHarborPrivacy', 'processing', 'retention')
			)
		];
	}

	public function getCapabilities(PrivacySubject $subject): array {
		if ($this->account($subject) === null || !$this->repository instanceof DatabaseCredentialRepository) {
			return [PrivacyOperation::INFORMATION];
		}
		return [
			PrivacyOperation::INFORMATION,
			PrivacyOperation::ACCESS,
			PrivacyOperation::PORTABILITY,
			PrivacyOperation::RECTIFICATION,
			PrivacyOperation::ERASURE
		];
	}

	public function execute(PrivacyProviderRequest $request): PrivacyProviderResult {
		$id = $this->account($request->request->subject);
		$operation = $request->request->operation;
		if ($operation === PrivacyOperation::INFORMATION) {
			return new PrivacyProviderResult(
				PrivacyOutcome::COMPLETE,
				'',
				array_map(
					static fn(PrivacyProcessingInformation $activity): array => get_object_vars($activity),
					$this->describe($request->request->subject)
				)
			);
		}
		if ($id === null || !$this->repository instanceof DatabaseCredentialRepository) {
			return new PrivacyProviderResult(PrivacyOutcome::UNAVAILABLE, 'native_owner_unavailable');
		}
		if ($operation === PrivacyOperation::ACCESS || $operation === PrivacyOperation::PORTABILITY) {
			$after = $request->cursor ?? '';
			if ($after !== '' && !preg_match('/^[a-f0-9]{32}$/D', $after)) {
				throw new RuntimeException('Invalid credential export cursor.');
			}
			$limit = min(100, $request->limit);
			$rows = $this->repository->privacyPage(
				$id,
				$after,
				$limit + 1,
				$operation === PrivacyOperation::PORTABILITY
			);
			$records = array_slice($rows, 0, $limit);
			if (count($rows) > $limit) {
				return new PrivacyProviderResult(
					PrivacyOutcome::PARTIAL,
					'more_records',
					$records,
					[],
					(string)$records[count($records) - 1]['id']
				);
			}
			return new PrivacyProviderResult(
				PrivacyOutcome::COMPLETE,
				'native_account_projection',
				$records
			);
		}
		$scope = $request->request->parameters['KeyHarbor'] ?? null;
		if ($operation === PrivacyOperation::RECTIFICATION && is_array($scope)
			&& ($scope['scope'] ?? '') === 'refresh_native_identity' && $request->cursor === null) {
			$user = $this->users->getUserById($id);
			if ($user === null || (string)$user->id !== $id || !is_string($user->userid) || !is_string($user->name)) {
				return new PrivacyProviderResult(
					PrivacyOutcome::UNAVAILABLE,
					'native_account_unavailable'
				);
			}
			$this->repository->refreshPrivacyIdentity($id, $user->userid, $user->name);
			return new PrivacyProviderResult(PrivacyOutcome::COMPLETE, 'native_identity_refreshed');
		}
		if ($operation === PrivacyOperation::ERASURE && is_array($scope) && ($scope['scope'] ?? '') === 'revoked_personal_credential'
			&& is_string($scope['credential_id'] ?? null) && preg_match(
				'/^[a-f0-9]{32}$/D',
				$scope['credential_id']
			)
			&& $request->cursor === null) {
			$credential = $this->repository->getByOwner($scope['credential_id'], $id);
			if ($credential === null) {
				return new PrivacyProviderResult(PrivacyOutcome::NO_DATA, 'personal_credential_absent');
			}
			if (!$credential->isRevoked()) {
				return new PrivacyProviderResult(
					PrivacyOutcome::RETAINED,
					'credential_revocation_required'
				);
			}
			if (!$this->repository->deleteRevokedForOwner($scope['credential_id'], $id)) {
				return new PrivacyProviderResult(PrivacyOutcome::PENDING, 'credential_scope_changed');
			}
			return new PrivacyProviderResult(
				PrivacyOutcome::COMPLETE,
				'revoked_personal_credential_deleted'
			);
		}
		return new PrivacyProviderResult(PrivacyOutcome::UNSUPPORTED, 'owner_review_required');
	}
}
