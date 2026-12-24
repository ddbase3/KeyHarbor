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

// CLI-only fixture for the real ClientStack tab-control template.
if (PHP_SAPI !== 'cli' || realpath($_SERVER['SCRIPT_FILENAME'] ?? '') !== __FILE__) return;

final class KeyHarborAdministrationTabBrowserFixture {
	public array $_;

	public function __construct(string $active, bool $initialAjax, string $content) {
		$display = static fn(string $name, string $label): array => [
			'name' => $name,
			'label' => $label,
			'href' => '#tab-' . $name,
			'url' => 'https://fixture.invalid/tabs/' . $name
		];
		$this->_ = [
			'controlId' => 'keyharbor-fixture-tabs',
			'translations' => [
				'primary_navigation' => 'Settings',
				'secondary_navigation' => 'Sections',
				'more_tabs' => 'More',
				'loading' => 'Loading',
				'load_failed' => 'Tab failed'
			],
			'tabs' => [
				['name' => 'provider', 'label' => 'Provider', 'displays' => [$display('llm', 'LLMs')]],
				[
					'name' => 'credentials',
					'label' => 'Credentials',
					'displays' => [
						$display(
							'personal',
							'My API credentials'
						),
						$display(
							'admin',
							'Administration'
						),
						$display(
							'service',
							'Service Credentials'
						),
						$display(
							'encryption',
							'Encryption profiles'
						)
					]
				],
				['name' => 'other', 'label' => 'Other', 'displays' => [$display('other', 'Other')]]
			],
			'activeTab' => $active === 'llm' ? 'provider' : 'credentials',
			'activeDisplay' => $active,
			'defaultDisplay' => $active,
			'activeUrl' => 'https://fixture.invalid/tabs/' . $active,
			'initialLoadViaAjax' => $initialAjax,
			'content' => $content,
			'emptyMessage' => 'Empty'
		];
	}

	public function render(): void {
		include dirname(__DIR__, 3) . '/ClientStack/tpl/Display/TabControlDisplay.php';
	}
}

(new KeyHarborAdministrationTabBrowserFixture($argv[1], $argv[2] === 'ajax', stream_get_contents(STDIN)))->render();
