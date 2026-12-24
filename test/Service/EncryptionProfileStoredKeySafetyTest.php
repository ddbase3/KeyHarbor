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

use Base3\CoreFoundation\Authorization\Api\IAuthorizationService;
use Base3\CoreFoundation\Authorization\Dto\AuthorizationDecision;
use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\ConfigValue\Api\IConfigValueResolver;
use Base3\CoreFoundation\Crypt\Api\ICrypt;
use Base3\CoreFoundation\Usermanager\Api\IUsermanager;
use Base3\CoreFoundation\Usermanager\User;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Exception\EncryptionProfileValidationException;
use Base3\KeyHarbor\Security\CredentialSecretCipher;
use Base3\KeyHarbor\Security\CredentialTokenService;
use Base3\KeyHarbor\Service\CredentialManagementService;
use Base3\KeyHarbor\Service\CredentialServiceCatalog;
use Base3\KeyHarbor\Service\EncryptionProfileService;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EncryptionProfileStoredKeySafetyTest extends TestCase {

	public function testReadKeyRejectsUnsupportedPersistedSourceMode(): void {
		$settings = $this->settingsWithProfile(['mode' => 'legacy-secret']);
		$service = $this->service($settings);

		$this->expectException(RuntimeException::class);
		$this->expectExceptionMessage('Unsupported stored encryption key source.');
		$service->getReadKey('xchacha20poly1305-v1', 'key-2026');
	}

	public function testReadKeyRejectsMissingOrNonStringResolvedSecrets(): void {
		foreach ([null, '', false, ['secret' => 'unsafe']] as $resolved) {
			$service = $this->service(
				$this->settingsWithProfile(['mode' => 'env', 'name' => 'SECRET']),
				$resolved
			);
			try {
				$service->getReadKey('xchacha20poly1305-v1', 'key-2026');
				self::fail('Unresolved encryption key material must not be returned.');
			} catch (RuntimeException $exception) {
				self::assertSame(
					'Encryption key source did not resolve to a secret.',
					$exception->getMessage()
				);
			}
		}
	}

	public function testSelectedWriteKeyRejectsUnknownStoredSourceBeforeReturningMaterial(): void {
		$settings = $this->settingsWithProfile(['mode' => 'obsolete-source']);
		$service = $this->service($settings);

		$this->expectException(RuntimeException::class);
		$this->expectExceptionMessage('Unsupported stored encryption key source.');
		$service->getWriteKey('profile-a');
	}

	public function testAdminProfileListNeverIncludesEncryptedSecretMaterial(): void {
		$settings = $this->settingsWithProfile(
			[
				'mode' => 'fixed',
				'ciphertext' => 'stored-ciphertext',
				'nonce' => 'stored-nonce',
				'secret' => 'should-not-appear'
			]
		);
		$profiles = $this->service($settings)->listProfilesForAdmin()['profiles'];

		self::assertCount(1, $profiles);
		self::assertSame([['id' => 'key-2026', 'mode' => 'fixed']], $profiles[0]['keys']);
		self::assertSame('profile-a', $profiles[0]['id']);
		self::assertSame('key-2026', $profiles[0]['key_id']);
		self::assertStringNotContainsString('stored-ciphertext', json_encode($profiles, JSON_THROW_ON_ERROR));
		self::assertStringNotContainsString('should-not-appear', json_encode($profiles, JSON_THROW_ON_ERROR));
	}

	public function testNewConfigurationSourceFieldsAreTrimmedAndRetainedAsMetadata(): void {
		$settings = new EncryptionTestSettingsStore();
		$service = $this->service($settings);
		$service->saveProfileForAdmin(
			[
				'id' => 'profile-a',
				'label' => 'Config profile',
				'method' => 'xchacha20poly1305-v1',
				'key_id' => 'key-2026',
				'keys' => [
					[
						'id' => 'key-2026',
						'mode' => 'configuration',
						'group' => ' settings ',
						'key' => ' secret '
					]
				]
			]
		);

		self::assertSame(
			[
				'mode' => 'configuration',
				'group' => 'settings',
				'key' => 'secret'
			],
			$settings->get('keyharbor_encryption_profiles', 'profile-a')['keys']['key-2026']
		);
		self::assertSame(
			[
				[
					'id' => 'key-2026',
					'mode' => 'configuration',
					'group' => 'settings',
					'key' => 'secret'
				]
			],
			$service->listProfilesForAdmin()['profiles'][0]['keys']
		);
		self::assertSame(str_repeat('s', 40), $service->getReadKey('xchacha20poly1305-v1', 'key-2026'));
	}

	public function testCorruptPersistedKeyMapCannotBeOverwrittenBySavingAProfile(): void {
		$settings = new EncryptionTestSettingsStore();
		$settings->set(
			'keyharbor_encryption_profiles',
			'profile-a',
			[
				'label' => 'Existing',
				'method' => 'xchacha20poly1305-v1',
				'key_id' => 'key-2026',
				'keys' => false
			]
		);
		$before = $settings->get('keyharbor_encryption_profiles', 'profile-a');
		$service = $this->service($settings);

		try {
			$service->saveProfileForAdmin(
				[
					'id' => 'profile-a',
					'label' => 'Replacement',
					'method' => 'xchacha20poly1305-v1',
					'key_id' => 'key-2026',
					'keys' => [
						[
							'id' => 'key-2026',
							'mode' => 'env',
							'name' => 'NEW_KEY'
						]
					]
				]
			);
			self::fail('A corrupted persisted key record must be rejected.');
		} catch (RuntimeException $exception) {
			self::assertSame('Invalid stored encryption keys.', $exception->getMessage());
		}
		self::assertSame($before, $settings->get('keyharbor_encryption_profiles', 'profile-a'));
	}

	public function testProfileReferenceRejectsAnUnresolvableKeyWithoutWriting(): void {
		$settings = $this->settingsWithProfile(['mode' => 'env', 'name' => 'MISSING_KEY']);
		$service = $this->service($settings, '');

		try {
			$service->getWriteKey('profile-a');
			self::fail('An unresolvable key cannot be used for writes.');
		} catch (RuntimeException $exception) {
			self::assertSame(
				'Encryption key source did not resolve to a secret.',
				$exception->getMessage()
			);
		}
		self::assertSame([], $settings->getGroup('keyharbor_encryption_targets'));
	}

	public function testNullProfileDoesNotWriteSettings(): void {
		$settings = new EncryptionTestSettingsStore();
		$service = $this->service($settings);
		self::assertNull($service->getWriteKey(null));

		self::assertSame([], $settings->getGroup('keyharbor_encryption_targets'));
		self::assertSame([], $service->getProfileIds());
	}

	public function testUnsupportedSourceFieldsAreRejectedBeforePersistence(): void {
		foreach ([
			'env' => ['name'],
			'file' => ['path'],
			'configuration' => [
				'group',
				'key'
			]
		] as $mode => $required) {
			foreach ($required as $field) {
				$settings = new EncryptionTestSettingsStore();
				$input = [
					'id' => 'profile-a',
					'label' => 'Key profile',
					'method' => 'xchacha20poly1305-v1',
					'key_id' => 'key-2026',
					'keys' => [
						[
							'id' => 'key-2026',
							'mode' => $mode,
							'name' => 'NAME',
							'path' => '/key',
							'group' => 'config',
							'key' => 'name'
						]
					]
				];
				$input['keys'][0][$field] = [];
				try {
					$this->service($settings)->saveProfileForAdmin($input);
					self::fail('Non-string source fields cannot be persisted.');
				} catch (EncryptionProfileValidationException $exception) {
					self::assertSame('source_fields_required', $exception->getReason());
				}
				self::assertSame([], $settings->getGroup('keyharbor_encryption_profiles'));
			}
		}
	}

	private function settingsWithProfile(array $definition): EncryptionTestSettingsStore {
		$settings = new EncryptionTestSettingsStore();
		$settings->set(
			'keyharbor_encryption_profiles',
			'profile-a',
			[
				'label' => 'Test profile',
				'method' => 'xchacha20poly1305-v1',
				'key_id' => 'key-2026',
				'keys' => ['key-2026' => $definition]
			]
		);
		return $settings;
	}

	private function service(
		EncryptionTestSettingsStore $settings,
		mixed $resolved = 'ssssssssssssssssssssssssssssssssssssssss'
	): EncryptionProfileService {
		$config = $this->createStub(IConfiguration::class);
		$config->method('getValue')->willReturn(base64_encode(str_repeat('m', 32)));
		$resolver = $this->createStub(IConfigValueResolver::class);
		$resolver->method('resolve')->willReturn($resolved);
		$cipher = new CredentialSecretCipher($config, $resolver);
		$crypt = $this->createStub(ICrypt::class);
		$crypt->method('getMethod')->willReturn('xchacha20poly1305-v1');
		$classMap = new EncryptionTestClassMap(
			[
				ICrypt::class => [$crypt]
			]
		);
		$identity = $this->createStub(IUsermanager::class);
		$user = new User();
		$user->id = 42;
		$identity->method('getUser')->willReturn($user);
		$authorization = $this->createStub(IAuthorizationService::class);
		$authorization->method('getDefaultAuthority')->willReturn('test');
		$authorization->method('decide')->willReturn(AuthorizationDecision::allow());
		$management = new CredentialManagementService(
			$identity,
			$authorization,
			$this->createStub(ICredentialRepository::class),
			new CredentialTokenService(),
			new CredentialServiceCatalog($classMap),
			$cipher
		);
		return new EncryptionProfileService($settings, $resolver, $classMap, $cipher, $management);
	}
}

require_once __DIR__ . '/EncryptionTestSettingsStore.php';
require_once __DIR__ . '/EncryptionTestClassMap.php';
