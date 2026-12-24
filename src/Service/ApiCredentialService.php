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

namespace Base3\KeyHarbor\Service;

use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\State\Api\IStateStore;
use Base3\CoreFoundation\Usermanager\Api\IUsermanager;
use Base3\CredentialFoundation\Api\IApiCredentialService;
use Base3\CredentialFoundation\Api\ICredentialOperationAccess;
use Base3\CredentialFoundation\Dto\CredentialAuthenticationResult;
use Base3\CredentialFoundation\Dto\CredentialIdentityResult;
use Base3\CredentialFoundation\Dto\HmacAuthenticationRequest;
use Base3\CredentialFoundation\Dto\CredentialSubject;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Exception\CredentialHmacConfigurationException;
use Base3\KeyHarbor\Model\ApiCredential;
use Base3\KeyHarbor\Security\CredentialSecretCipher;
use Base3\KeyHarbor\Security\CredentialTokenService;
use Base3\CredentialFoundation\Security\HmacRequestSigner;

/**
 * Authenticates credentials and authorizes their service grants.
 */
final class ApiCredentialService implements IApiCredentialService, ICredentialOperationAccess {

	private const DEFAULT_CLOCK_SKEW_SECONDS = 300;
	private const MINIMUM_CLOCK_SKEW_SECONDS = 30;
	private const MAXIMUM_CLOCK_SKEW_SECONDS = 3600;
	private const NONCE_MAXIMUM_BYTES = 255;

	private ?ApiCredential $currentCredential = null;
	private ?CredentialIdentityResult $currentIdentity = null;

	public function __construct(
		private readonly ICredentialRepository $repository,
		private readonly CredentialTokenService $tokenService,
		private readonly CredentialServiceCatalog $serviceCatalog,
		private readonly CredentialSecretCipher $secretCipher,
		private readonly HmacRequestSigner $hmacRequestSigner,
		private readonly IStateStore $stateStore,
		private readonly IConfiguration $configuration,
		private readonly IUsermanager $users
	) {}

	// Implementation of IApiCredentialService

	public function authenticateBearer(
		string $token,
		string $serviceId
	): CredentialAuthenticationResult {
		$identity = $this->identifyBearer($token);
		if (!$identity->isAuthenticated()) {
			return CredentialAuthenticationResult::failure(
				$identity->getFailureCode(),
				$serviceId
			);
		}

		return $this->authorizeService($serviceId);
	}

	public function authenticateHmac(
		HmacAuthenticationRequest $request,
		string $serviceId
	): CredentialAuthenticationResult {
		$identity = $this->identifyHmac($request);
		if (!$identity->isAuthenticated()) {
			return CredentialAuthenticationResult::failure(
				$identity->getFailureCode(),
				$serviceId
			);
		}

		return $this->authorizeService($serviceId);
	}

	// Implementation of ICredentialAccess

	public function reset(): void {
		$this->currentCredential = null;
		$this->currentIdentity = null;
	}

	public function identifyBearer(string $token): CredentialIdentityResult {
		$this->reset();

		$credential = $this->resolveCredential($token);
		if ($credential instanceof CredentialIdentityResult) {
			return $this->setIdentity($credential);
		}
		if ($credential->isHmacEnabled()) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_HMAC_REQUIRED
				)
			);
		}

		return $this->setAuthenticatedCredential($credential);
	}

	public function identifyHmac(HmacAuthenticationRequest $request): CredentialIdentityResult {
		$this->reset();

		$credential = $this->resolveCredential($request->getToken());
		if ($credential instanceof CredentialIdentityResult) {
			return $this->setIdentity($credential);
		}
		if (!$credential->isHmacEnabled()) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_HMAC_NOT_ENABLED
				)
			);
		}

		$clockSkew = $this->getClockSkewSeconds();
		if (abs(time() - $request->getTimestamp()) > $clockSkew) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_INVALID_TIMESTAMP
				)
			);
		}
		if (!$this->isValidNonce($request->getNonce())) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_INVALID_NONCE
				)
			);
		}

		try {
			$secret = $this->secretCipher->decrypt(
				(string)$credential->getSecretCiphertext(),
				(string)$credential->getSecretCipherNonce()
			);
		} catch (CredentialHmacConfigurationException) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_INVALID_CREDENTIAL
				)
			);
		}

		try {
			$signatureValid = $this->hmacRequestSigner->verify($request, $secret);
		} finally {
			if (function_exists('sodium_memzero')) {
				sodium_memzero($secret);
			}
		}

		if (!$signatureValid) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_INVALID_SIGNATURE
				)
			);
		}

		$nonceKey = 'keyharbor.hmac.nonce.' . $credential->getId() . '.' . hash('sha256', $request->getNonce());
		if (!$this->stateStore->setIfNotExists(
			$nonceKey,
			$request->getTimestamp(),
			($clockSkew * 2) + 60
		)) {
			return $this->setIdentity(
				CredentialIdentityResult::failure(
					CredentialIdentityResult::FAILURE_REPLAY_DETECTED
				)
			);
		}

		return $this->setAuthenticatedCredential($credential);
	}

	public function authorizeService(string $serviceId): CredentialAuthenticationResult {
		$rejection = $this->checkServiceGrant($serviceId);
		if ($rejection !== null) {
			return $rejection;
		}
		if ($this->currentCredential->isServiceCredential()) {
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_OPERATION_REQUIRED,
				$serviceId
			);
		}
		return $this->successForService($serviceId);
	}

	public function authorizeOperation(string $serviceId, string $operation): CredentialAuthenticationResult {
		$rejection = $this->checkServiceGrant($serviceId);
		if ($rejection !== null) {
			return $rejection;
		}
		$service = $this->serviceCatalog->getService($serviceId);
		if ($service === null || !in_array($operation, $service->getOperations(), true)) {
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_OPERATION_NOT_FOUND,
				$serviceId
			);
		}
		if (!$this->currentCredential->hasOperation($serviceId, $operation)) {
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_OPERATION_NOT_GRANTED,
				$serviceId
			);
		}
		return $this->successForService($serviceId);
	}

	private function checkServiceGrant(string $serviceId): ?CredentialAuthenticationResult {
		if (trim($serviceId) === '' || !$this->serviceCatalog->hasService($serviceId)) {
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_SERVICE_NOT_FOUND,
				$serviceId
			);
		}
		if ($this->currentCredential === null || $this->currentIdentity === null || !$this->currentIdentity->isAuthenticated()) {
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_INVALID_CREDENTIAL,
				$serviceId
			);
		}
		if (!$this->activeOwner($this->currentCredential)) {
			$this->reset();
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_INVALID_CREDENTIAL,
				$serviceId
			);
		}
		if (!$this->currentCredential->hasService($serviceId)) {
			return CredentialAuthenticationResult::failure(
				CredentialAuthenticationResult::FAILURE_SERVICE_NOT_GRANTED,
				$serviceId
			);
		}
		return null;
	}

	private function successForService(string $serviceId): CredentialAuthenticationResult {
		$credential = $this->currentCredential;
		return CredentialAuthenticationResult::success(
			$credential->getId(),
			$credential->isServiceCredential() ? null : $credential->getOwnerUserId(),
			$serviceId,
			$credential->getExpiresAt(),
			$credential->getSubject()
		);
	}

	public function getIdentity(): ?CredentialIdentityResult {
		return $this->currentIdentity;
	}

	private function resolveCredential(string $token): ApiCredential|CredentialIdentityResult {
		$parsedToken = $this->tokenService->parse($token);
		if ($parsedToken === null) {
			return CredentialIdentityResult::failure(
				CredentialIdentityResult::FAILURE_MALFORMED_CREDENTIAL
			);
		}

		$credential = $this->repository->getByPublicId($parsedToken->getPublicId());
		if ($credential === null || !$this->tokenService->verifySecret(
			$parsedToken->getSecret(),
			$credential->getSecretHash()
		)) {
			return CredentialIdentityResult::failure(
				CredentialIdentityResult::FAILURE_INVALID_CREDENTIAL
			);
		}
		if ($credential->isRevoked()) {
			return CredentialIdentityResult::failure(
				CredentialIdentityResult::FAILURE_REVOKED
			);
		}
		if ($credential->isExpired(time())) {
			return CredentialIdentityResult::failure(
				CredentialIdentityResult::FAILURE_EXPIRED
			);
		}

		if (!$this->activeOwner($credential)) {
			return CredentialIdentityResult::failure(CredentialIdentityResult::FAILURE_INVALID_CREDENTIAL);
		}

		return $credential;
	}

	/**
	 * A personal credential requires the existing native account; services are separate principals.
	 */
	private function activeOwner(ApiCredential $credential): bool {
		if ($credential->isServiceCredential()) return true;
		$id = $credential->getOwnerUserId();
		try {
			$user = $this->users->getUserById($id);
			return $user !== null && (string)$user->id === (string)$id;
		} catch (\Throwable) {
			return false;
		}
	}

	private function setAuthenticatedCredential(ApiCredential $credential): CredentialIdentityResult {
		$this->currentCredential = $credential;

		return $this->setIdentity(
			CredentialIdentityResult::success(
				$credential->getId(),
				$credential->isServiceCredential() ? null : $credential->getOwnerUserId(),
				$credential->getExpiresAt(),
				$credential->getSubject()
			)
		);
	}

	private function setIdentity(CredentialIdentityResult $identity): CredentialIdentityResult {
		$this->currentIdentity = $identity;
		return $identity;
	}

	private function getClockSkewSeconds(): int {
		$seconds = $this->configuration->getInt(
			'keyharbor',
			'hmac_clock_skew_seconds',
			self::DEFAULT_CLOCK_SKEW_SECONDS
		);

		return max(
			self::MINIMUM_CLOCK_SKEW_SECONDS,
			min(self::MAXIMUM_CLOCK_SKEW_SECONDS, $seconds)
		);
	}

	private function isValidNonce(string $nonce): bool {
		$nonce = trim($nonce);
		return $nonce !== '' &&
			strlen($nonce) <= self::NONCE_MAXIMUM_BYTES &&
			!preg_match('/[\x00-\x1F\x7F]/', $nonce);
	}
}
