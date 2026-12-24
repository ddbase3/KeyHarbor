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

use Base3\CoreFoundation\Api\IClassMap;
use Base3\CoreFoundation\ConfigValue\Api\IConfigValueResolver;
use Base3\CoreFoundation\Crypt\Api\ICrypt;
use Base3\CoreFoundation\Settings\Api\ISettingsStore;
use Base3\CredentialFoundation\Api\IEncryptionProfileService;
use Base3\CredentialFoundation\Dto\EncryptionKeyMaterial;
use InvalidArgumentException;
use Base3\KeyHarbor\Exception\EncryptionProfileValidationException;
use Base3\KeyHarbor\Security\CredentialSecretCipher;
use RuntimeException;
use UnexpectedValueException;

/**
 * Owns the single SettingsStore representation of managed encryption profiles.
 * API credentials remain managed by the existing credential services.
 */
final class EncryptionProfileService implements IEncryptionProfileService {

	private const PROFILE_GROUP = 'keyharbor_encryption_profiles';
	private const ID_PATTERN = '/^[a-z0-9][a-z0-9._:-]{0,127}$/D';

	public function __construct(
		private readonly ISettingsStore $settings,
		private readonly IConfigValueResolver $resolver,
		private readonly IClassMap $classMap,
		private readonly CredentialSecretCipher $secretCipher,
		private readonly CredentialManagementService $management
	) {}

	public function getProfileIds(): array {
		$ids = [];
		foreach ($this->profiles() as $id => $profile) {
			$id = (string)$id;
			if (!preg_match(self::ID_PATTERN, $id) || !is_array($profile) || $profile === []) {
				throw new RuntimeException('Invalid encryption profile catalog record.');
			}
			$ids[] = $id;
		}
		sort($ids, SORT_STRING);
		return $ids;
	}

	public function getWriteKey(?string $profileId): ?EncryptionKeyMaterial {
		if ($profileId === null) {
			return null;
		}
		$profile = $this->requireProfile($this->assertId($profileId));
		$keyId = $profile['key_id'] ?? null;
		$method = $profile['method'] ?? null;
		if (!is_string($keyId) || $keyId === '' || !is_string($method) || $method === '') {
			throw new RuntimeException('Selected encryption profile lacks an active key or method.');
		}
		$this->requireMethod($method);
		return new EncryptionKeyMaterial($method, $keyId, $this->resolveStoredKey($profile, $keyId));
	}

	public function getReadKey(string $method, string $keyId): string {
		$this->assertId($keyId);
		$matched = null;
		foreach ($this->profiles() as $profileId => $profile) {
			if (!is_array($profile) || !isset($profile['keys'][$keyId])) {
				continue;
			}
			if ($matched !== null) {
				throw new RuntimeException('Duplicate historical encryption key ID: ' . $keyId);
			}
			$matched = $profile;
		}
		if ($matched === null || ($matched['method'] ?? null) !== $method) {
			throw new RuntimeException('Historical encryption key is unavailable for the recorded method.');
		}
		$this->requireMethod($method);
		return $this->resolveStoredKey($matched, $keyId);
	}

	/**
	 * @return string[]
	 */
	public function getMethodsForAdmin(): array {
		$this->management->assertCurrentUserAdmin();
		$methods = array_keys($this->getMethodMap());
		sort($methods, SORT_STRING);
		return $methods;
	}

	/**
	 * Returns a bounded page of public profile metadata from the SettingsStore inventory.
	 * Search, method filter and sorting cover the entire group before the slice;
	 * raw secrets, ciphertext and nonce are never returned.
	 *
	 * @param int $page One-based page number
	 * @param int $pageSize Requested size, between 1 and 200
	 * @param string $search Literal case-insensitive search in displayed fields
	 * @param string $sort Supported public field (id, label, method, key_id, key_count)
	 * @param string $direction asc or desc
	 * @param string $method Exact method filter or empty for all methods
	 * @return array{profiles:list<array<string,mixed>>,total:int}
	 * @throws InvalidArgumentException For unsupported query values
	 * @throws RuntimeException If the inventory cannot be read
	 */
	public function listProfilesForAdmin(
		int $page = 1,
		int $pageSize = 50,
		string $search = '',
		string $sort = 'id',
		string $direction = 'asc',
		string $method = ''
	): array {
		$this->management->assertCurrentUserAdmin();
		if ($page < 1 || $pageSize < 1 || $pageSize > 200 || strlen($search) > 512 || strlen($method) > 128
			|| !in_array($sort, ['id', 'label', 'method', 'key_id', 'key_count'], true)
			|| !in_array($direction, ['asc', 'desc'], true)) {
			throw new InvalidArgumentException('Invalid encryption profile list query.');
		}
		$rows = [];
		foreach ($this->profiles() as $id => $data) {
			if (!is_array($data) || !is_array($data['keys'] ?? null)) {
				throw new UnexpectedValueException('Invalid encryption profile record.');
			}
			if ($method !== '' && ($data['method'] ?? null) !== $method) continue;
			$row = [
				'id' => (string)$id,
				'label' => (string)($data['label'] ?? ''),
				'method' => (string)($data['method'] ?? ''),
				'key_id' => (string)($data['key_id'] ?? ''),
				'key_count' => count($data['keys'])
			];
			if ($search !== '' && !array_filter(
				$row,
				static fn($value): bool => stripos(
					(string)$value,
					$search
				) !== false
			)) continue;
			$row['data'] = $data;
			$rows[] = $row;
		}
		usort(
			$rows,
			static function(array $a, array $b) use ($sort, $direction): int {
			$cmp = $sort === 'key_count' ? $a[$sort] <=> $b[$sort] : strcasecmp($a[$sort], $b[$sort]);
			return ($direction === 'desc' ? -1 : 1) * ($cmp ?: strcmp($a['id'], $b['id']));
		}
		);
		$total = count($rows);
		$pageRows = $page > (int)ceil($total / $pageSize) ? [] : array_slice(
			$rows,
			($page - 1) * $pageSize,
			$pageSize
		);
		$profiles = [];
		foreach ($pageRows as $entry) {
			$id = $entry['id'];
			$data = $entry['data'];
			$keys = [];
			foreach ($data['keys'] ?? [] as $keyId => $definition) {
				if (!is_array($definition)) {
					throw new UnexpectedValueException('Invalid encryption key source record.');
				}
				$public = ['id' => (string)$keyId, 'mode' => (string)($definition['mode'] ?? '')];
				foreach (['name', 'path', 'group', 'key'] as $field) {
					if (isset($definition[$field])) {
						$public[$field] = (string)$definition[$field];
					}
				}
				$keys[] = $public;
			}
			$profiles[] = [
				'id' => (string)$id,
				'label' => (string)($data['label'] ?? ''),
				'method' => (string)($data['method'] ?? ''),
				'key_id' => (string)($data['key_id'] ?? ''),
				'keys' => $keys,
				'key_count' => count($keys)
			];
		}
		return ['profiles' => $profiles, 'total' => $total];
	}

	/**
	 * Saves profile metadata and additional keys without ever changing or removing
	 * persisted key definitions. New fixed keys are generated and encrypted here;
	 * a new profile without key entries automatically receives its first fixed key.
	 *
	 * @param array<string,mixed> $input Complete editor record
	 * @return void
	 * @throws InvalidArgumentException If stored keys are missing or modified, or input is invalid
	 * @throws RuntimeException If the settings store cannot persist the profile
	 * @sideeffect Persists the updated profile in ISettingsStore
	 */
	public function saveProfileForAdmin(array $input): void {
		$this->management->assertCurrentUserAdmin();
		$id = $this->assertId($input['id'] ?? null);
		$label = trim((string)($input['label'] ?? ''));
		$method = $input['method'] ?? null;
		$activeId = $input['key_id'] ?? null;
		if ($label === '' || strlen($label) > 200 || !is_string($method) || !is_string($activeId)) {
			throw new EncryptionProfileValidationException(
				'profile_fields',
				'Profile label, method and active key ID are required.'
			);
		}
		$this->requireMethod($method);
		$old = $this->settings->get(self::PROFILE_GROUP, $id);
		if ($old !== [] && ($old['method'] ?? null) !== $method) {
			throw new EncryptionProfileValidationException(
				'method_immutable',
				'The encryption method of an existing profile cannot be changed. Create another profile.'
			);
		}
		$incoming = $input['keys'] ?? null;
		if (!is_array($incoming) || !array_is_list($incoming)) {
			throw new EncryptionProfileValidationException('keys_list', 'Encryption keys must be a list.');
		}
		if ($old === [] && $incoming === []) {
			$activeId = $this->generateNewKeyId();
			$incoming[] = ['id' => $activeId, 'mode' => 'fixed'];
		}
		if ($old !== [] && !is_array($old['keys'] ?? null)) {
			throw new RuntimeException('Invalid stored encryption keys.');
		}
		$previousKeys = $old['keys'] ?? [];
		$keys = [];
		foreach ($incoming as $entry) {
			if (!is_array($entry)) {
				throw new EncryptionProfileValidationException(
					'invalid_key_entry',
					'Invalid key entry.'
				);
			}
			$mode = $entry['mode'] ?? null;
			if (!is_string($mode) || !in_array($mode, ['fixed', 'env', 'file', 'configuration'], true)) {
				throw new EncryptionProfileValidationException(
					'unsupported_source',
					'Unsupported encryption key source.'
				);
			}
			$keyId = ($mode === 'fixed' && ($entry['id'] ?? null) === '')
				? $this->generateNewKeyId($keys)
				: $this->assertId($entry['id'] ?? null);
			if (isset($keys[$keyId])) {
				throw new EncryptionProfileValidationException(
					'duplicate_key_id',
					'Duplicate key ID within the profile.'
				);
			}
			if ($old === [] && count($incoming) === 1 && $activeId === '') {
				$activeId = $keyId;
			}
			$previous = $previousKeys[$keyId] ?? null;
			if ($previous !== null) {
				if (!is_array($previous) || ($previous['mode'] ?? null) !== $mode) {
					throw new EncryptionProfileValidationException(
						'key_immutable',
						'Persisted encryption keys are immutable.'
					);
				}
				if ($mode === 'fixed') {
					if (($entry['secret'] ?? '') !== '') {
						throw new EncryptionProfileValidationException(
							'fixed_immutable',
							'Persisted encryption secrets cannot be replaced. Rotate the key.'
						);
					}
				} else {
					$fields = $mode === 'env' ? ['name'] : ($mode === 'file' ? ['path'] : [
						'group',
						'key'
					]);
					foreach ($fields as $field) {
						if (!is_string($entry[$field] ?? null) || trim($entry[$field]) !== ($previous[$field] ?? null)) {
							throw new EncryptionProfileValidationException(
								'source_immutable',
								'Persisted encryption key sources cannot be changed.'
							);
						}
					}
				}
				$keys[$keyId] = $previous;
				continue;
			}
			if ($mode === 'fixed') {
				if (($entry['secret'] ?? '') !== '') {
					throw new EncryptionProfileValidationException(
						'fixed_managed',
						'Fixed encryption keys are generated by KeyHarbor, not entered manually.'
					);
				}
				$keys[$keyId] = $this->createEncryptedFixedKey();
			} else {
				$keys[$keyId] = ['mode' => $mode];
				$fields = $mode === 'env' ? ['name'] : ($mode === 'file' ? ['path'] : ['group', 'key']);
				foreach ($fields as $field) {
						$value = $entry[$field] ?? null;
					if (!is_string($value) || trim($value) === '') {
							throw new EncryptionProfileValidationException(
								'source_fields_required',
								'Encryption key source is missing a required field.'
							);
						}
					$keys[$keyId][$field] = trim($value);
				}
			}
		}
		if ($activeId === '' || !isset($keys[$activeId])) {
			throw new EncryptionProfileValidationException(
				'active_key_missing',
				'The active key ID must reference a configured key.'
			);
		}
		$this->assertId($activeId);
		foreach ($this->profiles() as $otherId => $otherProfile) {
			if ((string)$otherId === $id) {
				continue;
			}
			foreach (array_keys($keys) as $keyId) {
				if (array_key_exists($keyId, (array)($otherProfile['keys'] ?? []))) {
					throw new EncryptionProfileValidationException(
						'key_id_global_duplicate',
						'Encryption key IDs must be globally unique.'
					);
				}
			}
		}
		foreach (array_keys($previousKeys) as $previousId) {
			if (!array_key_exists($previousId, $keys)) {
				throw new EncryptionProfileValidationException(
					'stored_key_missing',
					'Persisted encryption keys cannot be removed.'
				);
			}
		}
		$this->settings->set(
			self::PROFILE_GROUP,
			$id,
			[
				'label' => $label,
				'method' => $method,
				'key_id' => $activeId,
				'keys' => $keys
			]
		);
		$this->settings->save();
	}

	/**
	 * Rotates a fixed key by adding a new random secret and switching the active ID.
	 * All historical keys and the profile identity remain unchanged.
	 *
	 * @param string $id Existing profile ID
	 * @return string Newly activated key ID
	 * @throws InvalidArgumentException If the active key is not fixed
	 * @throws RuntimeException If the profile is invalid or persistence fails
	 * @sideeffect Persists a new encrypted fixed secret and the active key ID
	 */
	public function rotateFixedKeyForAdmin(string $id): string {
		$this->management->assertCurrentUserAdmin();
		$profile = $this->requireProfile($this->assertId($id));
		$active = $profile['key_id'] ?? null;
		if (!is_string($active) || ($profile['keys'][$active]['mode'] ?? null) !== 'fixed') {
			throw new EncryptionProfileValidationException(
				'rotation_requires_fixed',
				'Only profiles with an active fixed key support automatic rotation.'
			);
		}
		$newId = $this->generateNewKeyId();
		$profile['keys'][$newId] = $this->createEncryptedFixedKey();
		$profile['key_id'] = $newId;
		$this->settings->set(self::PROFILE_GROUP, $id, $profile);
		$this->settings->save();
		return $newId;
	}

	/**
	 * @param array<string,array<string,mixed>> $reserved Keys already assembled in the current save
	 * @return string Unique random public key identifier
	 */
	private function generateNewKeyId(array $reserved = []): string {
		$id = 'key-' . bin2hex(random_bytes(12));
		if (isset($reserved[$id])) {
			throw new RuntimeException('Generated encryption key ID already exists.');
		}
		foreach ($this->profiles() as $profile) {
			if (array_key_exists($id, (array)($profile['keys'] ?? []))) {
				throw new RuntimeException('Generated encryption key ID already exists.');
			}
		}
		return $id;
	}

	/**
	 * @return array{mode:string,ciphertext:string,nonce:string}
	 */
	private function createEncryptedFixedKey(): array {
		$secret = base64_encode(random_bytes(32));
		$encrypted = $this->secretCipher->encrypt($secret);
		return [
			'mode' => 'fixed',
			'ciphertext' => $encrypted->getCiphertext(),
			'nonce' => $encrypted->getNonce()
		];
	}

	/**
	 * @return array<string,array<string,mixed>>
	 */
	private function profiles(): array {
		return $this->settings->getGroup(self::PROFILE_GROUP);
	}

	/**
	 * @return array<string,mixed>
	 */
	private function requireProfile(string $id): array {
		$profile = $this->settings->get(self::PROFILE_GROUP, $id);
		if ($profile === []) {
			throw new RuntimeException('Encryption profile is missing: ' . $id);
		}
		if (!is_array($profile['keys'] ?? null)) {
			throw new RuntimeException('Invalid stored encryption keys.');
		}
		return $profile;
	}

	/**
	 * @param array<string,mixed> $profile
	 */
	private function resolveStoredKey(array $profile, string $keyId): string {
		$definition = $profile['keys'][$keyId] ?? null;
		if (!is_array($definition)) {
			throw new RuntimeException('Encryption key not available: ' . $keyId);
		}
		if (($definition['mode'] ?? null) === 'fixed') {
			$secret = $this->secretCipher->decrypt(
				(string)($definition['ciphertext'] ?? ''),
				(string)($definition['nonce'] ?? '')
			);
		} else {
			$mode = $definition['mode'] ?? null;
			if (!in_array($mode, ['env', 'file', 'configuration'], true)) {
				throw new RuntimeException('Unsupported stored encryption key source.');
			}
			$secret = $this->resolver->resolve($definition);
		}
		if (!is_string($secret) || $secret === '') {
			throw new RuntimeException('Encryption key source did not resolve to a secret.');
		}
		return $secret;
	}

	/**
	 * @return array<string,ICrypt>
	 */
	private function getMethodMap(): array {
		$methods = [];
		foreach ($this->classMap->getInstancesByInterface(ICrypt::class) as $candidate) {
			if (!$candidate instanceof ICrypt) {
				throw new UnexpectedValueException('Invalid framework encryption implementation.');
			}
			$method = $candidate->getMethod();
			if (isset($methods[$method])) {
				throw new RuntimeException('Duplicate framework encryption method: ' . $method);
			}
			$methods[$method] = $candidate;
		}
		return $methods;
	}

	private function requireMethod(string $method): void {
		if ($method === '' || !isset($this->getMethodMap()[$method])) {
			throw new EncryptionProfileValidationException('unknown_method', 'Unknown encryption method.');
		}
	}

	private function assertId(mixed $id): string {
		if (!is_string($id) || !preg_match(self::ID_PATTERN, $id)) {
			throw new EncryptionProfileValidationException(
				'invalid_identifier',
				'Invalid encryption identifier.'
			);
		}
		return $id;
	}
}
