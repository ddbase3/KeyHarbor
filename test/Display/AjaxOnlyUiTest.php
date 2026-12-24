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

final class AjaxOnlyUiTest extends TestCase {

	public function testTechnicalCredentialTranslationsExistInAllSupportedLanguages(): void {
		$pluginRoot = dirname(__DIR__, 2);
		$template = (string)file_get_contents($pluginRoot . '/tpl/Display/KeyHarborAdminDisplay.php');
		$javascript = $template;
		preg_match_all('/\bt\(\x27([a-z0-9_]+)\x27/', $javascript, $jsKeys);
		preg_match_all('/\$t\(\x27([a-z0-9_]+)\x27/', $template, $templateKeys);
		$keys = array_unique(
			array_filter(
				array_merge(
					$jsKeys[1],
					$templateKeys[1]
				),
				fn(string $key): bool => !in_array(
					$key,
					[
						'error_',
						'status_'
					],
					true
				)
			)
		);
		$keys = array_unique(
			array_merge(
				$keys,
				[
					'status_active',
					'status_expired',
					'status_revoked',
					'status_all',
					'title',
					'lead',
					'service_page_title',
					'service_page_lead',
					'edit_service_title',
					'service_created',
					'service_updated',
					'rotate_service',
					'revoke',
					'delete',
					'service_confirm_rotate',
					'confirm_delete',
					'confirm_revoke',
					'service_rotated',
					'revoked_success',
					'deleted_success',
					'error_access_denied',
					'error_not_authenticated',
					'cs_grid_searchPlaceholder',
					'cs_grid_reset',
					'cs_grid_clearFilters',
					'cs_grid_columns',
					'cs_grid_resetColumns',
					'cs_grid_autoRefreshDenied',
					'cs_grid_loadedAllRecords',
					'cs_grid_loadedOfRecords',
					'cs_dialog_close'
				]
			)
		);
		$files = glob($pluginRoot . '/lang/Display/*.ini');
		self::assertCount(12, $files);
		foreach ($files as $file) {
			$translations = parse_ini_file($file, true, INI_SCANNER_RAW);
			self::assertIsArray($translations, basename($file));
			$admin = $translations['keyharbor_admin_display'];
			foreach ($keys as $key) {
				self::assertNotEmpty($admin[$key] ?? null, basename($file) . ':' . $key);
			}
		}
	}

	public function testTechnicalCredentialDialogsRenderInAllSupportedLanguages(): void {
		$pluginRoot = dirname(__DIR__, 2);
		foreach (glob($pluginRoot . '/lang/Display/*.ini') as $file) {
			$translations = parse_ini_file($file, true, INI_SCANNER_RAW)['keyharbor_admin_display'];
			$renderer = new AdminTemplateRenderFixture(
				[
					'error' => '',
					'translations' => $translations,
					'service' => '/index.php?name=keyharboradmindisplay',
					'cssUrl' => '/assets/keyharbor.css',
					'gridCssUrl' => '/assets/modulargrid.css',
					'gridJsUrl' => '/assets/modulargrid/index.js',
					'dialogCssUrl' => '/assets/modulardialog.css',
					'dialogJsUrl' => '/assets/modulardialog/index.js',
					'serviceOnly' => false
				]
			);
			$html = $renderer->render($pluginRoot . '/tpl/Display/KeyHarborAdminDisplay.php');
			self::assertStringContainsString('data-service-editor-content', $html, basename($file));
			self::assertStringContainsString('data-service-token-content', $html, basename($file));
			self::assertStringContainsString($translations['service_subject'], $html, basename($file));
		}
	}


	public function testManagementTemplatesContainNoFormsSubmitControlsOrAnchors(): void {
		$pluginRoot = dirname(__DIR__, 2);
		$templates = [
			$pluginRoot . '/tpl/Display/KeyManagementDisplay.php',
			$pluginRoot . '/tpl/Display/KeyHarborAdminDisplay.php',
			$pluginRoot . '/tpl/Display/EncryptionProfilesDisplay.php'
		];

		foreach ($templates as $template) {
			$content = (string)file_get_contents($template);
			$this->assertStringNotContainsString('<form', strtolower($content));
			$this->assertStringNotContainsString('type="submit"', strtolower($content));
			$this->assertDoesNotMatchRegularExpression('/<a\\s/i', $content);
		}
	}

	public function testEveryDialogUsesClientStackInsteadOfNativeDialogMarkup(): void {
		$root = dirname(__DIR__, 2);
		$manifest = json_decode(
			(string)file_get_contents($root . '/base3.json'),
			true,
			512,
			JSON_THROW_ON_ERROR
		);
		self::assertArrayHasKey('ClientStack', $manifest['dependencies']);
		foreach ([
			'KeyManagementDisplay',
			'KeyHarborAdminDisplay',
			'EncryptionProfilesDisplay'
		] as $displayName) {
			$display = (string)file_get_contents($root . '/src/Display/' . $displayName . '.php');
			$template = (string)file_get_contents($root . '/tpl/Display/' . $displayName . '.php');
			self::assertStringContainsString(
				'plugin/ClientStack/assets/modulardialog/styles/modulardialog.css',
				$display
			);
			self::assertStringContainsString('plugin/ClientStack/assets/modulardialog/index.js', $display);
			self::assertStringContainsString('data-dialog-url=', $template);
			self::assertStringNotContainsString('<dialog', $template);
		}
		foreach ([
			'tpl/Display/KeyManagementDisplay.php',
			'tpl/Display/KeyHarborAdminDisplay.php',
			'tpl/Display/EncryptionProfilesDisplay.php'
		] as $scriptPath) {
			$script = (string)file_get_contents($root . '/' . $scriptPath);
			self::assertStringContainsString(
				'await import(new URL(root.dataset.dialogUrl, document.baseURI).href)',
				$script
			);
			self::assertStringContainsString('createStandardDialog(', $script);
			self::assertStringNotContainsString('.showModal(', $script);
		}
		$script = (string)file_get_contents($root . '/tpl/Display/EncryptionProfilesDisplay.php');
		self::assertStringContainsString("editor.addEventListener('click', event =>", $script);
		self::assertStringContainsString("if (action.dataset.action === 'add-key')", $script);
	}

	public function testDeleteActionsRemainAjaxOnly(): void {
		$pluginRoot = dirname(__DIR__, 2);
		$userScript = (string)file_get_contents($pluginRoot . '/tpl/Display/KeyManagementDisplay.php');
		$adminScript = (string)file_get_contents($pluginRoot . '/tpl/Display/KeyHarborAdminDisplay.php');

		$this->assertStringContainsString("confirmAction(row, 'delete')", $userScript);
		$this->assertStringContainsString("confirmAction(row, 'delete')", $adminScript);
		$this->assertStringContainsString(
			'mutate({ mode, credential_id: row.id }, messages[mode])',
			$userScript
		);
		$this->assertStringContainsString('mutate({ mode, credential_id: row.id }, message)', $adminScript);
	}

	public function testDisplaysUseCanonicalAssetNames(): void {
		$pluginRoot = dirname(__DIR__, 2);
		$userDisplay = (string)file_get_contents($pluginRoot . '/src/Display/KeyManagementDisplay.php');
		$adminDisplay = (string)file_get_contents($pluginRoot . '/src/Display/KeyHarborAdminDisplay.php');

		$this->assertStringContainsString('plugin/ClientStack/assets/modulargrid/index.js', $userDisplay);
		$this->assertStringNotContainsString('assets/keyharbor/keymanagement.js', $userDisplay);
		$userTemplate = (string)file_get_contents($pluginRoot . '/tpl/Display/KeyManagementDisplay.php');
		$this->assertStringContainsString('document.getElementById(<?php echo json_encode($id,', $userTemplate);
		$this->assertStringNotContainsString('<script src=', $userTemplate);
		$this->assertStringNotContainsString('assets/keyharbor/keyharboradmin.js', $adminDisplay);
		$adminTemplate = (string)file_get_contents($pluginRoot . '/tpl/Display/KeyHarborAdminDisplay.php');
		$this->assertStringContainsString(
			'document.getElementById(<?php echo json_encode($id,',
			$adminTemplate
		);
		$this->assertStringNotContainsString(
			"document.querySelectorAll('[data-keyharbor-admin]')",
			$adminTemplate
		);
		$this->assertStringNotContainsString('<script src=', $adminTemplate);
		$this->assertStringNotContainsString('-v061.js', $userDisplay . $adminDisplay);
	}

	public function testAjaxClientsSendRequestedWithHeader(): void {
		$pluginRoot = dirname(__DIR__, 2);
		foreach ([
			$pluginRoot . '/tpl/Display/KeyManagementDisplay.php',
			$pluginRoot . '/tpl/Display/KeyHarborAdminDisplay.php',
			$pluginRoot . '/tpl/Display/EncryptionProfilesDisplay.php'
		] as $script) {
			$content = (string)file_get_contents($script);
			$this->assertStringContainsString("'X-Requested-With': 'XMLHttpRequest'", $content);
		}
	}
	public function testEncryptionConfigurationErrorsAreActionableWithinTheEditor(): void {
		$root = dirname(__DIR__, 2);
		$display = (string)file_get_contents($root . '/src/Display/EncryptionProfilesDisplay.php');
		$script = (string)file_get_contents($root . '/tpl/Display/EncryptionProfilesDisplay.php');
		$template = (string)file_get_contents($root . '/tpl/Display/EncryptionProfilesDisplay.php');
		self::assertStringContainsString('catch (CredentialHmacConfigurationException $exception)', $display);
		self::assertStringContainsString("'error_code' => 'hmac_configuration'", $display);
		self::assertStringContainsString("statusPlugin: { renderEmpty: false }", $template);
		self::assertStringContainsString("throw responseError(result)", $script);
		self::assertStringContainsString("translations['error_' + code]", $script);
		foreach (glob($root . '/lang/Display/*.ini') as $languageFile) {
			$translations = (string)file_get_contents($languageFile);
			self::assertStringContainsString('error_hmac_configuration =', $translations);
			self::assertStringContainsString('keyharbor.hmac_master_key', $translations);
		}
	}

	public function testStoredEncryptionProfilesAndKeysHaveNoDeletionEndpoint(): void {
		$root = dirname(__DIR__, 2);
		$display = (string)file_get_contents($root . '/src/Display/EncryptionProfilesDisplay.php');
		$service = (string)file_get_contents($root . '/src/Service/EncryptionProfileService.php');
		$script = (string)file_get_contents($root . '/tpl/Display/EncryptionProfilesDisplay.php');
		self::assertStringNotContainsString("$" . "mode === 'delete'", $display);
		self::assertStringNotContainsString('deleteProfileForAdmin(', $service);
		self::assertStringNotContainsString('removeProfile(', $script);
		self::assertStringNotContainsString("button(t('delete')", $script);
		self::assertStringContainsString('rotateFixedKeyForAdmin', $display);
		self::assertStringContainsString('Persisted encryption keys cannot be removed.', $service);
		self::assertStringContainsString('keyIdInput.readOnly = locked', $script);
		self::assertStringContainsString('select.disabled = locked', $script);
		self::assertStringContainsString("!entry.dataset.persisted", $script);
		self::assertStringNotContainsString("button(t('remove_key')", $script);
	}

	public function testEncryptionAddKeyButtonUsesAvailableTranslationsInEveryLanguage(): void {
		$root = dirname(__DIR__, 2);
		$script = (string)file_get_contents($root . '/tpl/Display/EncryptionProfilesDisplay.php');
		self::assertStringContainsString("if (action.dataset.action === 'add-key')", $script);
		self::assertStringContainsString("discardKey.setAttribute('aria-label', t('cancel')", $script);
		self::assertStringNotContainsString("t('remove_key')", $script);

		preg_match_all("/\\bt\\('([a-z][a-z0-9_]*)'\\)/", $script, $matches);
		foreach (glob($root . '/lang/Display/*.ini') as $languageFile) {
			$sections = parse_ini_file($languageFile, true, INI_SCANNER_RAW);
			self::assertIsArray($sections);
			$translations = $sections['keyharbor_encryption_display'] ?? [];
			foreach (array_unique($matches[1]) as $key) {
				self::assertArrayHasKey($key, $translations, basename($languageFile) . ': ' . $key);
			}
		}
	}

	public function testFixedSecretIsGeneratedOnServerWithoutSecretFormField(): void {
		$root = dirname(__DIR__, 2);
		$script = (string)file_get_contents($root . '/tpl/Display/EncryptionProfilesDisplay.php');
		$service = (string)file_get_contents($root . '/src/Service/EncryptionProfileService.php');
		self::assertStringNotContainsString("field(t('fixed_secret')", $script);
		self::assertStringNotContainsString("data-prop=\"secret\"", $script);
		self::assertStringContainsString("const autoActive = !editing", $script);
		self::assertStringContainsString("$" . "incoming === []", $service);
		self::assertStringContainsString('createEncryptedFixedKey()', $service);
		self::assertStringContainsString('random_bytes(32)', $service);
		foreach (glob($root . '/lang/Display/*.ini') as $file) {
			$translations = parse_ini_file($file, true, INI_SCANNER_RAW)['keyharbor_encryption_display'];
			self::assertNotEmpty($translations['fixed_key_id_hint'] ?? null, basename($file));
			self::assertNotEmpty($translations['validation_fixed_managed'] ?? null, basename($file));
		}
	}

	public function testEncryptionDialogUsesEqualColumnsWithMobileStacking(): void {
		$root = dirname(__DIR__, 2);
		$style = (string)file_get_contents($root . '/assets/keyharbor/keyharbor.css');
		self::assertStringContainsString("grid-template-columns: repeat(2, minmax(0, 1fr));", $style);
		self::assertStringContainsString("@media (max-width: 620px)", $style);
		self::assertStringContainsString(
			'@media (max-width: 620px) { .keyharbor-credential-form fieldset { grid-template-columns: minmax(0, 1fr); } }',
			$style
		);
	}

	public function testEncryptionManagementUsesExactlyOneDedicatedDisplay(): void {
		$root = dirname(__DIR__, 2);
		$display = (string)file_get_contents($root . '/src/Display/EncryptionProfilesDisplay.php');
		$plugin = (string)file_get_contents($root . '/src/KeyHarborPlugin.php');
		self::assertStringContainsString("return 'encryptionprofilesdisplay'", $display);
		self::assertStringContainsString('plugin/ClientStack/assets/modulargrid/index.js', $display);
		self::assertStringNotContainsString('assets/keyharbor/encryptionprofiles.js', $display);
		self::assertStringContainsString('IEncryptionProfileService::class', $plugin);
	}
}

/**
 * Minimal template fixture: templates are rendered by IMvcView in production.
 */
require_once __DIR__ . '/AdminTemplateRenderFixture.php';
