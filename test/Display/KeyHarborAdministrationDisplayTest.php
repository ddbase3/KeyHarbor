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

use PHPUnit\Framework\TestCase;

final class KeyHarborAdministrationDisplayTest extends TestCase {

	public function testAdminTemplatesAndTranslationsRenderInAllSupportedLanguages(): void {
		$root = dirname(__DIR__, 2);
		$assert = static function(bool $condition, string $message): void {
			self::assertTrue($condition, $message);
		};

		$adminClass = (string)file_get_contents($root . '/src/Display/KeyHarborAdminDisplay.php');
		$serviceClass = (string)file_get_contents($root . '/src/Display/KeyHarborServiceAdminDisplay.php');
		$adminScript = (string)file_get_contents($root . '/tpl/Display/KeyHarborAdminDisplay.php');
		$assert(
			str_contains(
				$serviceClass,
				'extends KeyHarborAdminDisplay'
			),
			'Service display must reuse the existing administrator implementation.'
		);
		$assert(
			str_contains(
				$serviceClass,
				"return 'keyharborserviceadmindisplay'"
			),
			'Service display name is not discoverable.'
		);
		$assert(
			str_contains(
				$adminClass,
				"'name' => static::getName()"
			),
			'AJAX link must resolve for both display names.'
		);
		$assert(
			str_contains(
				$adminClass,
				'$this->managementService->listAllForAdmin(['
			),
			'Both displays must enforce existing admin policy.'
		);
		$assert(
			str_contains(
				$adminClass,
				'\'serviceOnly\' => $this->isServiceOnly()'
			),
			'Dedicated service list must filter user credentials.'
		);
		$assert(
			str_contains(
				$adminClass,
				"'create_service'"
			),
			'Existing technical credential creation is missing.'
		);
		$assert(
			str_contains(
				$adminClass,
				"'update_service'"
			),
			'Existing technical credential editing is missing.'
		);
		$assert(
			str_contains(
				$adminClass,
				"'rotate_service'"
			),
			'Existing technical credential rotation is missing.'
		);
		$assert(
			str_contains(
				$adminScript,
				'dialogModule.createStandardDialog('
			),
			'ClientStack dialogs have been removed.'
		);
		$assert(
			str_contains(
				$adminScript,
				"mode: creating ? 'create_service' : 'update_service'"
			),
			'Service editor does not submit via existing AJAX API.'
		);

		foreach ([
			'InfiniteScrollPlugin',
			'SearchPlugin',
			'FiltersPlugin',
			'RowActionsPlugin',
			'HeaderMenuPlugin',
			'ColumnVisibilityPlugin',
			'ActionStatusPlugin',
			'InfoPlugin',
			'ResetPlugin',
			'mg-admin-table-view',
			'dataMode: \'server\'',
			'features: { paging: false }'
		] as $marker) {
			$assert(str_contains($adminScript, $marker), 'Missing standard grid configuration: ' . $marker);
		}
		$assert(
			!str_contains(
				$adminScript,
				'window.confirm'
			),
			'Native browser confirmations must not be used.'
		);
		$assert(!str_contains($adminScript, 'state.credentials'), 'The grid must own list state.');
		$languages = glob($root . '/lang/Display/*.ini');
		$assert(count($languages) === 12, 'Expected all 12 supported languages.');
		$keys = [
			'service_page_eyebrow',
			'service_page_title',
			'service_page_lead',
			'service_page_help',
			'service_page_empty_title',
			'service_page_empty_text'
		];
		$templates = [
			'KeyManagementDisplay.php' => ['keyharbor_management_display', 'data-keyharbor-user'],
			'KeyHarborAdminDisplay.php' => ['keyharbor_admin_display', 'data-keyharbor-admin'],
			'EncryptionProfilesDisplay.php' => ['keyharbor_encryption_display', 'data-keyharbor-encryption']
		];
		$rendered = 0;
		foreach ($languages as $language) {
			$sections = parse_ini_file($language, true, INI_SCANNER_RAW);
			$assert(is_array($sections), 'Cannot parse language file: ' . basename($language));
			$adminTranslations = $sections['keyharbor_admin_display'] ?? [];
			foreach ($keys as $key) {
				$assert(
					trim((string)($adminTranslations[$key] ?? '')) !== '',
					basename($language) . ': missing ' . $key
				);
			}
			$navigation = parse_ini_file(
				$root . '/lang/Administration/' . basename($language),
				true,
				INI_SCANNER_RAW
			);
			$assert(
				trim((string)($navigation['administration']['base3_admin_subtab_keyharborserviceadmindisplay'] ?? '')) !== '',
				basename($language) . ': missing navigation title.'
			);

			foreach ($templates as $file => [$section, $selector]) {
				foreach ([false, true] as $errorState) {
					foreach ($file === 'KeyHarborAdminDisplay.php' ? [
						false,
						true
					] : [false] as $serviceOnly) {
						$data = [
							'error' => $errorState ? 'Access denied' : '',
							'errorCode' => $errorState ? 'access_denied' : '',
							'profile' => [
								'name' => 'Test User',
								'email' => 'test@example.invalid'
							],
							'translations' => $sections[$section],
							'service' => '/api/credentials',
							'cssUrl' => '/assets/keyharbor.css',
							'scriptUrl' => '/assets/keyharbor.js',
							'gridCssUrl' => '/assets/modulargrid.css',
							'gridJsUrl' => '/assets/modulargrid/index.js',
							'dialogCssUrl' => '/assets/modulardialog.css',
							'dialogJsUrl' => '/assets/modulardialog/index.js',
							'serviceOnly' => $serviceOnly,
							'methods' => ['xchacha20poly1305-v1']
						];
						$html = (new AdminTemplateRenderFixture($data))->render($root . '/tpl/Display/' . $file);
						$assert(str_contains($html, $selector), $file . ': missing page root.');
						$assert(
							str_contains(
								$html,
								'data-dialog-url='
							),
							$file . ': ClientStack module URL missing.'
						);
						if ($file === 'EncryptionProfilesDisplay.php') {
							$assert(
								preg_match_all(
									'/<h[1-6]\b/i',
									$html
								) === 1 && str_contains(
									$html,
									'<h3>'
								),
								'Exactly one standard encryption heading is required.'
							);
							$assert(
								!str_contains(
									$html,
									'keyharbor-hero'
								) && !str_contains(
									$html,
									'<table'
								),
								'Legacy encryption table and hero must not be rendered.'
							);
							if (!$errorState) {
								foreach ([
									'data-grid',
									'data-editor',
									'InfiniteScrollPlugin',
									'createStandardDialog',
									'dataset.ready',
									'data-key-list'
								] as $marker) {
									$assert(
										str_contains(
											$html,
											$marker
										),
										'Missing encryption UI component: ' . $marker
									);
								}
								$assert(
									!str_contains(
										$html,
										'data-targets-body'
									) && !str_contains(
										$html,
										'<script src='
									),
									'Legacy assignment UI and global initialization must not survive.'
								);
							} else {
								$assert(
									!str_contains(
										$html,
										'<script>'
									),
									'Error-only fragment cannot initialize a grid.'
								);
							}
						}
						$assert(
							!str_contains(
								$html,
								'<dialog'
							),
							$file . ': native dialog markup is not allowed.'
						);
						if ($file === 'KeyHarborAdminDisplay.php') {
							$title = $serviceOnly ? $adminTranslations['service_page_title'] : $adminTranslations['title'];
							$escaped = htmlspecialchars(
								(string)$title,
								ENT_QUOTES | ENT_SUBSTITUTE,
								'UTF-8'
							);
							$assert(
								str_contains(
									$html,
									'<h3>' . $escaped . '</h3>'
								),
								basename($language) . ': incorrect service/admin title.'
							);
							$assert(
								preg_match_all(
									'/<h[1-6]\b/i',
									$html
								) === 1,
								'Exactly one page heading is required.'
							);
							$assert(
								!str_contains(
									$html,
									'keyharbor-hero'
								),
								'Legacy hero must not be rendered.'
							);
							$assert(
								str_contains(
									$html,
									'data-service-only="' . ($serviceOnly ? '1' : '0') . '"'
								),
								'Admin display mode not assigned.'
							);
							if (!$errorState) {
								$assert(
									str_contains(
										$html,
										'data-service-editor-content'
									),
									'Service editor is missing.'
								);
								$assert(
									str_contains(
										$html,
										'data-service-token-content'
									),
									'One-time credential dialog is missing.'
								);
								$assert(
									str_contains(
										$html,
										'data-grid-url='
									),
									'ModularGrid module URL is missing.'
								);
								$assert(
									str_contains(
										$html,
										'<div data-grid>'
									),
									'ModularGrid target is missing.'
								);
								$assert(
									str_contains(
										$html,
										'<script>'
									),
									'The AJAX panel must execute its own instance script.'
								);
								$assert(
									!str_contains(
										$html,
										'<script src='
									),
									'Do not load a separate administrator script.'
								);
								$assert(
									!str_contains(
										$html,
										'data-summary'
									),
									'Legacy KPI cards must not be rendered.'
								);
								$assert(
									!str_contains(
										$html,
										'<table'
									),
									'Legacy table must not be rendered.'
								);
							}
						}
						if ($file === 'KeyManagementDisplay.php') {
							$assert(
								preg_match_all(
									'/<h[1-6]\b/i',
									$html
								) === 1,
								'Exactly one personal credential heading is required.'
							);
							$assert(
								str_contains(
									$html,
									'<h3>'
								),
								'Use the standard heading.'
							);
							$assert(
								!str_contains(
									$html,
									'keyharbor-hero'
								),
								'Legacy card layout must not be rendered.'
							);
							if (!$errorState) {
								foreach ([
									'data-grid',
									'data-editor',
									'data-token',
									'InfiniteScrollPlugin',
									'createStandardDialog',
									'data-service-list',
									'data-token-mode-note'
								] as $marker) {
									$assert(
										str_contains(
											$html,
											$marker
										),
										'Missing personal UI component: ' . $marker
									);
								}
								$assert(
									!str_contains(
										$html,
										'<script src='
									),
									'Personal fragment must initialize its own instance.'
								);
								$assert(
									!str_contains(
										$html,
										'window.confirm('
									),
									'Use ModularDialog confirmations.'
								);
							} else {
								$assert(
									!str_contains(
										$html,
										'<script>'
									),
									'Error-only fragment cannot initialize a grid.'
								);
							}
						}
						$rendered++;
					}
				}
			}
		}

		self::assertSame(96, $rendered);
	}
}

require_once __DIR__ . '/AdminTemplateRenderFixture.php';
