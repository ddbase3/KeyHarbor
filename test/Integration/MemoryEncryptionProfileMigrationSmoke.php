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

// XRM integration smoke: real JSON SettingsStore and cryptography, test DB/authority boundaries.
if (PHP_SAPI !== 'cli' || realpath($_SERVER['SCRIPT_FILENAME'] ?? '') !== __FILE__) return;

use Base3\Core\Configuration\ConfigFile\ConfigFile;
use Base3\Core\Crypt\Sodium\SodiumCrypt;
use Base3\Core\Settings\Json\JsonSettingsStore;
use Base3\Core\MvcView;
use Base3\Core\AssetResolver;
use Base3\Core\Language\SingleLang\SingleLang;
use Base3\Core\LinkTarget\Standard\StandardLinkTargetService;
use Base3\Core\Logger\FileLogger\FileLogger;
use Base3\CoreFoundation\Authorization\Dto\AuthorizationDecision;
use Base3\CoreFoundation\Crypt\Api\ICrypt;
use Base3\CoreFoundation\Migration\Exception\MigrationException;
use Base3\CoreFoundation\Usermanager\User;
use Base3\KeyHarbor\Display\EncryptionProfilesDisplay;
use Base3\KeyHarbor\Security\CredentialSecretCipher;
use Base3\KeyHarbor\Security\CredentialTokenService;
use Base3\KeyHarbor\Service\CredentialManagementService;
use Base3\KeyHarbor\Service\CredentialServiceCatalog;
use Base3\KeyHarbor\Service\EncryptionProfileService;
use Base3\KeyHarbor\Test\Service\EncryptionTestClassMap;
use Base3\KeyHarbor\Test\Service\ManagementTestConfigValueResolver;
use Base3\KeyHarbor\Test\Service\ManagementTestRepository;
use Base3\KeyHarbor\Test\Service\ManagementTestUsermanager;
use Base3\MissionBay\Context\AgentContext;
use Base3\MissionBay\Migration\Migration002MemoryEncryptionProfileReference;
use Base3\MissionBay\Orchestrator\Validation\JsonSchemaValidator;
use Base3\MissionBay\Resource\AgentMemory\Database\DatabaseMemoryAgentResource;
use Base3\MissionBay\Service\AgentComponentPresetRepository;
use Base3\MissionBay\Service\AgentComponentPresetFlowExpander;
use Base3\MissionBay\Service\ConversationContentCipher;
use Base3\MissionBay\Test\Display\Fixture\AgentAdminHitlAuthorization;
use Base3\MissionBay\Test\Display\Fixture\AgentAdminHitlRequest;
use Base3\MissionBay\Test\Display\Fixture\AgentAdminHitlTranslation;
use Base3\MissionBay\Test\Resource\ConversationDatabaseStub;
use Base3\MissionBay\Test\Resource\DatabaseMemoryConfigResolverStub;

$root = dirname(__DIR__, 4) . '/';
$directory = sys_get_temp_dir() . '/keyharbor-encryption-smoke-' . bin2hex(random_bytes(12));
mkdir($directory, 0700);
mkdir($directory . '/cnf', 0700);
// Never use the application's actual configuration or storage.
define('DIR_ROOT', $root);
define('DIR_PLUGIN', $root . 'plugin/');
define('DIR_CNF', $directory . '/cnf/');
define('DIR_LOCAL', $directory . '/');
putenv('CONFIG_FILE=' . DIR_CNF . 'config.ini');
require $root . 'bootstrap/Autoloader.php';
Base3\Bootstrap\Autoloader::register();

$checks = 0;
function check(bool $condition, string $message): void {
	global $checks;
	if (!$condition) throw new RuntimeException($message);
	$checks++;
}
function reject(callable $operation, string $exceptionType): void {
	try { $operation(); } catch (Throwable $exception) {
		check(
			$exception instanceof $exceptionType,
			'Unexpected rejection type: ' . get_class($exception) . ': ' . $exception->getMessage()
		);
		return;
	}
	throw new RuntimeException('Expected rejection: ' . $exceptionType);
}
try {
	$config = new ConfigFile();
	$config->setValue('directories', 'data', $directory);
	$config->setValue('keyharbor', 'hmac_master_key', base64_encode(str_repeat('k', 32)));
	$store = new JsonSettingsStore($config);
	$presets = new AgentComponentPresetRepository(
		$store,
		new \Base3\MissionBay\Test\Display\Fixture\ConnectionConfigTestClassMap([]),
		new \Base3\CoreFoundation\Settings\FixedSettingsDefinitionAvailability()
	);
	$migration = new Migration002MemoryEncryptionProfileReference($store, $presets);
	$user = User::fromArray(['id' => 42, 'userid' => 'fixture', 'lang' => 'en']);
	$identity = new ManagementTestUsermanager($user, true);
	$authority = new AgentAdminHitlAuthorization();
	$authority->decision = AuthorizationDecision::allow();
	$map = new EncryptionTestClassMap([ICrypt::class => [new SodiumCrypt()]]);
	$resolver = new ManagementTestConfigValueResolver();
	$secretCipher = new CredentialSecretCipher($config, $resolver);
	$management = new CredentialManagementService(
		$identity,
		$authority,
		new ManagementTestRepository(),
		new CredentialTokenService(),
		new CredentialServiceCatalog($map),
		$secretCipher
	);
	$service = new EncryptionProfileService($store, $resolver, $map, $secretCipher, $management);
	$method = 'xchacha20poly1305-v1';
	$profile = static fn (string $id): array => [
		'id' => $id,
		'label' => $id,
		'method' => $method,
		'key_id' => '',
		'keys' => []
	];
	foreach (['profile-a', 'profile-b'] as $id) $service->saveProfileForAdmin($profile($id));
	$profileSnapshot = $store->getGroup('keyharbor_encryption_profiles');
	$oldKey = $service->getWriteKey('profile-a')->getKeyId();
	$cipher = new ConversationContentCipher($service, $map);
	$historical = $cipher->encode('Historical conversation content', $method, $oldKey);
	check($historical !== 'Historical conversation content', 'Ciphertext not encrypted.');
	$initial = [
		'a-b' => [
			'id' => 'a-b',
			'type' => 'databasememoryagentresource',
			'enabled' => false,
			'config' => [
				'namespace' => 'default',
				'max' => 20,
				'custom' => ['keep' => true]
			]
		],
		'b' => [
			'id' => 'b',
			'type' => 'databasememoryagentresource',
			'enabled' => true,
			'config' => ['priority' => 80]
		],
		'none' => ['id' => 'none', 'type' => 'databasememoryagentresource', 'config' => []],
		'retrieval' => [
			'id' => 'retrieval',
			'type' => 'retrievalagenttool',
			'config' => ['collectionkey' => 'docs']
		]
	];
	$targets = [];
	foreach ($initial as $id => $preset) $presets->savePreset($id, $preset);
	foreach (['a-b' => 'profile-a', 'b' => 'profile-b'] as $id => $profileId) {
		$targets['missionbay:' . AgentComponentPresetFlowExpander::getResourceIdForPreset($id)] = ['profile_id' => $profileId];
	}
	foreach ($targets as $id => $assignment) $store->set('keyharbor_encryption_targets', $id, $assignment);
	$store->save();
	$file = $directory . '/cnf/settings.json';
	$backup = file_get_contents($file);
	$read = static fn (): array => json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
	$before = $read();
	// Preflight conflicts must leave all persisted data intact, including the valid first assignment.
	$cases = [
		static function(array &$data): void { $data['agent-component-preset']['b']['config']['encryptionprofile'] = ''; },
		static function(array &$data): void { $data['keyharbor_encryption_targets']['missionbay:preset_orphan'] = ['profile_id' => 'profile-a']; },
		static function(array &$data): void { $data['agent-component-preset']['a_b'] = [
			'type' => 'databasememoryagentresource',
			'config' => []
		]; },
		static function(array &$data): void { unset($data['keyharbor_encryption_profiles']['profile-b']); },
		static function(array &$data): void { $data['keyharbor_encryption_targets']['missionbay:preset_b']['unknown'] = true; }
	];
	foreach ($cases as $mutate) {
		$data = $before;
		$mutate($data);
		file_put_contents($file, json_encode($data, JSON_THROW_ON_ERROR));
		$store->reload();
		reject($migration->up(...), MigrationException::class);
		check($read() === $data, 'Failed migration changed persisted data.');
	}
	// Resume from a partial write-through copy and from partial legacy removal.
	$expected = $before;
	$expected['agent-component-preset']['a-b']['config']['encryptionprofile'] = 'profile-a';
	$expected['agent-component-preset']['b']['config']['encryptionprofile'] = 'profile-b';
	unset($expected['keyharbor_encryption_targets']);
	$partial = $before;
	$partial['agent-component-preset']['a-b']['config']['encryptionprofile'] = 'profile-a';
	$removing = $expected;
	$removing['keyharbor_encryption_targets'] = ['missionbay:preset_b' => ['profile_id' => 'profile-b']];
	foreach ([$before, $partial, $removing] as $data) {
		file_put_contents($file, json_encode($data, JSON_THROW_ON_ERROR));
		$store->reload();
		$migration->up();
		check($read() === $expected, 'Migration did not retain exact preset/profile data.');
		$migration->up();
		check($read() === $expected, 'Repeated migration was not idempotent.');
	}
	$migration->down();
	check($read() == $before, 'Down did not restore legacy assignments and preset fields.');
	$migration->down();
	check($read() == $before, 'Repeated downgrade was not idempotent.');
	$migration->up();
	check($read() == $expected, 'Second upgrade did not restore expected selections.');
	check(
		$store->getGroup('keyharbor_encryption_profiles') === $profileSnapshot,
		'Key definitions changed during migration.'
	);
	check(
		$cipher->decode(
			$historical,
			$method,
			$oldKey
		) === 'Historical conversation content',
		'Historical content no longer readable.'
	);
	// Existing actual memory resource consumes the migrated config and writes encrypted rows.
	$db = new ConversationDatabaseStub();
	$memory = new DatabaseMemoryAgentResource(
		$db,
		new DatabaseMemoryConfigResolverStub(),
		$identity,
		$map,
		new AgentAdminHitlTranslation(),
		$service,
		'preset_a_b'
	);
	$schema = $memory->getSchema()['properties']['encryptionprofile'];
	check($schema['enum'] === ['', 'profile-a', 'profile-b'], 'Incorrect available profile enum.');
	$validator = new JsonSchemaValidator();
	foreach ([
		'',
		'profile-a',
		'profile-b'
	] as $id) check(
		$validator->validate(
			$id,
			$schema
		)['valid'],
		'Valid schema choice rejected.'
	);
	check(!$validator->validate('unknown', $schema)['valid'], 'Unknown ID accepted by schema.');
	$memory->setConfig($presets->getPreset('a-b')['config']);
	$context = new AgentContext();
	$context->setVar('conversation_channel_id', 'memory-smoke');
	$memory->init([], $context);
	$memory->createConversation('conversation-one', 'Private title');
	$memory->appendNodeHistory(
		'assistant',
		[
			'id' => 'message-one',
			'role' => 'user',
			'content' => 'Historical message'
		]
	);
	check(
		$db->conversation['encryption_key_id'] === $oldKey && $db->conversation['title'] !== 'Private title',
		'Migrated resource did not encrypt with selected profile.'
	);
	$newKey = $service->rotateFixedKeyForAdmin('profile-a');
	check(
		$newKey !== $oldKey && $service->getWriteKey('profile-a')->getKeyId() === $newKey,
		'Rotation did not activate new key.'
	);
	$memory->appendNodeHistory(
		'assistant',
		[
			'id' => 'message-two',
			'role' => 'assistant',
			'content' => 'After rotation'
		]
	);
	check(
		array_column(
			$memory->loadNodeHistory('assistant'),
			'content'
		) === [
			'Historical message',
			'After rotation'
		],
		'Mixed historic and rotated messages not readable.'
	);
	check(
		$cipher->decode(
			$historical,
			$method,
			$oldKey
		) === 'Historical conversation content',
		'Historical content lost after rotation.'
	);
	$memory->setConfig(['encryptionprofile' => 'missing']);
	$count = count($db->messages);
	reject(
		fn () => $memory->appendNodeHistory(
			'assistant',
			[
				'id' => 'rejected',
				'content' => 'Do not store'
			]
		),
		RuntimeException::class
	);
	check(count($db->messages) === $count, 'Invalid reference wrote a row.');
	reject(fn () => $memory->setConfig(['encryptionprofile' => null]), InvalidArgumentException::class);
	$memory->setConfig(['encryptionprofile' => '']);
	check($service->getWriteKey(null) === null, 'Explicitly unencrypted selection rejected.');
	check(
		array_column(
			$memory->loadNodeHistory('assistant'),
			'content'
		) === [
			'Historical message',
			'After rotation'
		],
		'Empty selection changed historic reads.'
	);
	// Exercise real display JSON operations and both access checks with existing HTTP fixture.
	$_SERVER['REQUEST_METHOD'] = 'POST';
	$_SERVER['HTTP_X_REQUESTED_WITH'] = 'XMLHttpRequest';
	$_SERVER['CONTENT_TYPE'] = 'application/json';
	$request = new AgentAdminHitlRequest();
	$request->initFromGlobals();
	$display = new EncryptionProfilesDisplay(
		$request,
		new MvcView(new SingleLang($config)),
		new AssetResolver(),
		new StandardLinkTargetService(),
		new FileLogger(),
		$management,
		$service,
		$authority
	);
	$call = static function (array $body) use ($request, $display): array {
		$request->body = $body;
		http_response_code(200);
		$result = $display->getOutput('json');
		return $result === '' ? ['http' => http_response_code()] : json_decode(
			$result,
			true,
			512,
			JSON_THROW_ON_ERROR
		);
	};
	for ($i = 1; $i <= 123; $i++) {
		$id = sprintf('test-%03d', $i);
		$data = $profile($id);
		check(
			($call(
				[
					'mode' => 'save',
					'profile' => $data
				]
			)['ok'] ?? false) === true,
			'Profile creation rejected.'
		);
	}
	$all = [];
	for ($page = 1; $page <= 3; $page++) {
		$result = $call(['mode' => 'list', 'page' => $page, 'pageSize' => 50]);
		check(
			($result['ok'] ?? false) && $result['total'] === 125 && count($result['profiles']) === ($page === 3 ? 25 : 50),
			'Invalid profile page.'
		);
		$all = [...$all, ...array_column($result['profiles'], 'id')];
		check(
			!preg_match(
				'/"(?:ciphertext|nonce|secret)"\s*:/',
				json_encode(
					$result,
					JSON_THROW_ON_ERROR
				)
			),
			'Secret material in list response.'
		);
	}
	check(count(array_unique($all)) === 125, 'Duplicate profile IDs across pages.');
	check(
		$call(
			[
				'mode' => 'list',
				'page' => 4,
				'pageSize' => 50
			]
		)['profiles'] === [],
		'Last page did not terminate.'
	);
	$filtered = $call(['mode' => 'list', 'search' => 'test-123']);
	check(
		$filtered['total'] === 1 && $filtered['profiles'][0]['id'] === 'test-123',
		'Search did not cover full inventory.'
	);
	check($call(['mode' => 'list', 'sort' => 'secret'])['error_code'] === 'validation', 'Invalid sort allowed.');
	check(
		$call(
			[
				'mode' => 'assign',
				'target_id' => 'old',
				'profile_id' => 'profile-a'
			]
		)['error_code'] === 'validation',
		'Obsolete assignment endpoint still accepted.'
	);
	$authority->decision = AuthorizationDecision::deny();
	check($call(['mode' => 'list']) === ['http' => 403], 'Denied feature could read profiles.');
	check($service->getProfileIds() !== [], 'Schema profile catalog requires obsolete profile-admin grant.');
	$authority->decision = AuthorizationDecision::allow();
	// Exact backup restoration includes original profile definitions, not just code.
	file_put_contents($file, $backup);
	$store->reload();
	check($read() === $before, 'Exact settings backup restoration failed.');
	check(
		$cipher->decode(
			$historical,
			$method,
			$oldKey
		) === 'Historical conversation content',
		'Restored historical ciphertext is unreadable.'
	);
	if (($argv[1] ?? '') === '--schema') echo json_encode($schema, JSON_THROW_ON_ERROR) . PHP_EOL;
	else echo 'Memory encryption migration smoke: ' . $checks . ' checks passed (JsonSettingsStore, real SodiumCrypt, conversation SQL and authorization fixtures).' . PHP_EOL;
} finally {
	foreach (glob($directory . '/cnf/*') ?: [] as $path) unlink($path);
	rmdir($directory . '/cnf');
	rmdir($directory);
}
