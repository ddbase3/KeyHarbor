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

namespace Base3\KeyHarbor\Test\Service;

use Base3\CoreFoundation\Api\IClassMap;
use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\ConfigValue\Api\IConfigValueResolver;
use Base3\CoreFoundation\State\Api\IStateStore;
use Base3\CredentialFoundation\Api\ICredentialServiceProvider;
use Base3\CredentialFoundation\Dto\CredentialAuthenticationResult;
use Base3\CredentialFoundation\Dto\CredentialServiceDefinition;
use Base3\CredentialFoundation\Dto\HmacAuthenticationRequest;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Model\ApiCredential;
use Base3\KeyHarbor\Security\CredentialSecretCipher;
use Base3\KeyHarbor\Security\CredentialTokenService;
use Base3\KeyHarbor\Service\ApiCredentialService;
use Base3\KeyHarbor\Service\CredentialServiceCatalog;
use PHPUnit\Framework\TestCase;

final class AuthenticationTestRepository implements ICredentialRepository {

	/**
	 * @var array<string,ApiCredential>
	 */
	private array $credentialsByPublicId = [];

	/**
	 * @param array<int,ApiCredential> $credentials
	 */
	public function __construct(array $credentials) {
		foreach ($credentials as $credential) {
			$this->credentialsByPublicId[$credential->getPublicId()] = $credential;
		}
	}

	public function insert(ApiCredential $credential): void {
		$this->credentialsByPublicId[$credential->getPublicId()] = $credential;
	}

	public function getById(string $id): ?ApiCredential {
		foreach ($this->credentialsByPublicId as $credential) {
			if ($credential->getId() === $id) {
				return $credential;
			}
		}
		return null;
	}

	public function getByPublicId(string $publicId): ?ApiCredential {
		return $this->credentialsByPublicId[$publicId] ?? null;
	}

	public function getByOwner(string $id, int|string $ownerUserId): ?ApiCredential {
		$credential = $this->getById($id);
		if ($credential === null || $credential->getOwnerUserId() !== (string)$ownerUserId) {
			return null;
		}
		return $credential;
	}

	public function listByOwner(int|string $ownerUserId, ?array $query = null, ?int &$total = null): array {
		if ($query !== null) { throw new \LogicException('Owner pages are not used in authentication tests.'); }
		$rows = array_values(
			array_filter(
				$this->credentialsByPublicId,
				fn(ApiCredential $credential): bool => !$credential->isServiceCredential() && $credential->getOwnerUserId() === (string)$ownerUserId
			)
		);
		$total = count($rows);
		return $rows;
	}

	public function listAll(?array $query = null, ?int &$total = null): array {
		if ($query !== null) { throw new \LogicException('Administration queries are not used in authentication tests.'); }
		$total = count($this->credentialsByPublicId);
		return array_values($this->credentialsByPublicId);
	}

	public function update(ApiCredential $credential): bool {
		if ($this->getById($credential->getId()) === null) {
			return false;
		}
		$this->credentialsByPublicId[$credential->getPublicId()] = $credential;
		return true;
	}

	public function updateForOwner(ApiCredential $credential, int|string $ownerUserId): bool {
		if ($this->getByOwner($credential->getId(), $ownerUserId) === null) {
			return false;
		}
		return $this->update($credential);
	}

	public function erasePersonalForOwner(int|string $ownerUserId): void {
		$this->credentialsByPublicId = array_filter(
			$this->credentialsByPublicId,
			static fn(ApiCredential $credential): bool =>
			$credential->isServiceCredential() || $credential->getOwnerUserId() !== (string)$ownerUserId
		);
	}

	public function deleteRevoked(string $id): bool {
		return false;
	}

	public function deleteRevokedForOwner(string $id, int|string $ownerUserId): bool {
		return false;
	}

	public function findExpiring(int $fromExclusive, int $toInclusive): array {
		return [];
	}

	public function findExpired(int $now): array {
		return [];
	}

	public function markWarningNotified(string $id, int $notifiedAt): bool {
		return $this->getById($id) !== null;
	}

	public function markExpiryNotified(string $id, int $notifiedAt): bool {
		return $this->getById($id) !== null;
	}
}
