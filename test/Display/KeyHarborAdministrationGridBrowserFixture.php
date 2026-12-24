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

namespace Base3\KeyHarbor\Test\Display;

// CLI-only template fixture; no runtime routes or credentials.
if (PHP_SAPI !== 'cli' || realpath($_SERVER['SCRIPT_FILENAME'] ?? '') !== __FILE__) return;

final class KeyHarborAdministrationGridBrowserFixture {
	public array $_;
	public function __construct(private string $lang, private string $mode) {
		$root = dirname(__DIR__, 3) . '/';
		if ($mode === 'llm') {
			$this->_ = [
				'instanceId' => 'llm-fixture',
				'endpoint' => 'https://fixture.invalid/llms',
				'exportOptions' => ['exporters' => [], 'fields' => [], 'defaultFields' => []],
				'exportEndpoint' => 'https://fixture.invalid/export',
				'exportFilename' => 'fixture',
				'resolve' => fn($p) => 'https://fixture.invalid/' . $p,
				'drivers' => [['driver'=>'fixture','label'=>'Fixture driver']],
				'connections' => [
					[
						'id'=>'fixture',
						'name'=>'Fixture connection',
						'type'=>'openai',
						'enabled'=>true
					]
				]
			];
		} else {
			$this->_ = [
				'error'=>'',
				'errorCode'=>'',
				'methods'=>[
					'aes-256-cbc-legacy-v1',
					'xchacha20poly1305-v1'
				],
				'translations'=>parse_ini_file(
					$root.'KeyHarbor/lang/Display/'.$lang.'.ini',
					true,
					INI_SCANNER_RAW
				)[match ($mode) { 'personal' => 'keyharbor_management_display', 'encryption' => 'keyharbor_encryption_display', default => 'keyharbor_admin_display' }],
				'serviceOnly'=>$mode === 'service',
				'service'=>$mode === 'encryption' ? 'https://fixture.invalid/encryption' : 'https://fixture.invalid/credentials?service='.(int)($mode === 'service').'&personal='.(int)($mode === 'personal'),
				'cssUrl'=>'https://fixture.invalid/plugin/KeyHarbor/assets/keyharbor/keyharbor.css',
				'gridCssUrl'=>'https://fixture.invalid/plugin/ClientStack/assets/modulargrid/styles/modulargrid.css',
				'gridJsUrl'=>'https://fixture.invalid/plugin/ClientStack/assets/modulargrid/index.js',
				'dialogCssUrl'=>'https://fixture.invalid/plugin/ClientStack/assets/modulardialog/styles/modulardialog.css',
				'dialogJsUrl'=>'https://fixture.invalid/plugin/ClientStack/assets/modulardialog/index.js'
			];
		}
	}
	public function loadBricks(string $set): void {
		$this->_['bricks'] = parse_ini_file(
			dirname(
				__DIR__,
				3
			).'/MissionBay/lang/Administration/'.$this->lang.'.ini',
			true,
			INI_SCANNER_RAW
		);
	}
	public function render(): void {
		include dirname(__DIR__, 3) . '/' . match ($this->mode) {
			'llm' => 'MissionBay/tpl/Display/LlmConfigDisplay.php',
			'personal' => 'KeyHarbor/tpl/Display/KeyManagementDisplay.php',
			'encryption' => 'KeyHarbor/tpl/Display/EncryptionProfilesDisplay.php',
			default => 'KeyHarbor/tpl/Display/KeyHarborAdminDisplay.php'
		};
	}
}
(new KeyHarborAdministrationGridBrowserFixture($argv[1], $argv[2]))->render();
