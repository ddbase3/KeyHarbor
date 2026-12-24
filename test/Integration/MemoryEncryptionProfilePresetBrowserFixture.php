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

namespace Base3\KeyHarbor\Test\Integration;

if (PHP_SAPI !== 'cli' || realpath($_SERVER['SCRIPT_FILENAME'] ?? '') !== __FILE__) return;

final class MemoryEncryptionProfilePresetBrowserFixture {
	public array $_;

	public function __construct(private readonly string $lang, array $property) {
		$property['description'] = parse_ini_file(
			dirname(
				__DIR__,
				3
			) . '/MissionBay/lang/ConversationMemory/' . $lang . '.ini',
			true,
			INI_SCANNER_RAW
		)['database']['encryptionprofile'];
		$this->_ = [
			'resolve' => static fn(string $path): string => 'https://fixture.invalid/' . $path,
			'service' => 'https://fixture.invalid/presets',
			'open_preset_id' => 'memory-main',
			'resource_options' => [
				[
					'id' => 'databasememoryagentresource',
					'label' => 'Database Memory',
					'capabilities' => ['memory'],
					'docks' => [],
					'schema' => [
						'type' => 'object',
						'properties' => [
							'encryptionprofile' => $property,
							'max' => [
								'type' => 'integer',
								'default' => 20
							]
						],
						'required' => []
					]
				],
				[
					'id' => 'retrievalagenttool',
					'label' => 'Retrieval',
					'capabilities' => ['tool'],
					'docks' => [],
					'schema' => [
						'type' => 'object',
						'properties' => [
							'collectionkey' => [
								'type' => 'string',
								'enum' => [
									'docs',
									'knowledge'
								]
							]
						],
						'required' => ['collectionkey']
					]
				]
			],
			'preset_options' => []
		];
	}

	public function loadBricks(string $set): void {
		$this->_['bricks'] = parse_ini_file(
			dirname(
				__DIR__,
				3
			) . '/MissionBay/lang/' . $set . '/' . $this->lang . '.ini',
			true,
			INI_SCANNER_RAW
		);
	}

	public function render(): void {
		include dirname(__DIR__, 3) . '/MissionBay/tpl/Display/AgentComponentPresetAdminDisplay.php';
	}
}
(new MemoryEncryptionProfilePresetBrowserFixture(
	$argv[1],
	json_decode(
		stream_get_contents(STDIN),
		true,
		512,
		JSON_THROW_ON_ERROR
	)
))->render();
