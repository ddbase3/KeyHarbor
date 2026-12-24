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

namespace Base3\KeyHarbor\Display;

use Base3\CoreFoundation\Usermanager\Permission;
use Base3\CoreFoundation\Authorization\Dto\AuthorizationRequest;
use Base3\CoreFoundation\Authorization\Api\IAuthorizationService;
use Base3\CoreFoundation\Api\IAssetResolver;
use Base3\CoreFoundation\Api\IDisplay;
use Base3\CoreFoundation\Api\IMvcView;
use Base3\CoreFoundation\Api\IRequest;
use Base3\CoreFoundation\LinkTarget\Api\ILinkTargetService;
use Base3\CoreFoundation\Logger\Api\ILogger;
use InvalidArgumentException;
use Base3\KeyHarbor\Exception\CredentialHmacConfigurationException;
use Base3\KeyHarbor\Exception\CredentialManagementException;
use Base3\KeyHarbor\Exception\EncryptionProfileValidationException;
use Base3\KeyHarbor\Service\CredentialManagementService;
use Base3\KeyHarbor\Service\EncryptionProfileService;
use Throwable;

/**
 * One standalone BASE3 administration view for encryption profiles.
 */
final class EncryptionProfilesDisplay implements IDisplay {

	public function __construct(
		private readonly IRequest $request,
		private readonly IMvcView $view,
		private readonly IAssetResolver $assets,
		private readonly ILinkTargetService $links,
		private readonly ILogger $logger,
		private readonly CredentialManagementService $management,
		private readonly EncryptionProfileService $encryption,
		private readonly IAuthorizationService $settingsAuthorization
	) {}

	public static function getName(): string {
		return 'encryptionprofilesdisplay';
	}

	public function setData($data) {}

	public function getOutput(string $out = 'html', bool $final = false): string {
		if (!$this->settingsAuthorization->decide(
			new AuthorizationRequest(
				$this->settingsAuthorization->getDefaultAuthority(),
				Permission::for('feature', \Base3\KeyHarbor\SettingsTab\EncryptionprofilesSettingsTab::getName())
			)
		)->isAllowed()) {
			http_response_code(403);
			return '';
		}

		if (strtolower($out) === 'json') {
			return $this->handleJson($final);
		}
		return $this->handleHtml();
	}

	public function getHelp(): string {
		$this->view->setPath(dirname(__DIR__, 2));
		$this->view->loadBricks('Display');
		$translations = $this->view->getBricks('keyharbor_encryption_display');
		return (string)($translations['help'] ?? '');
	}

	private function handleHtml(): string {
		$this->view->setPath(dirname(__DIR__, 2));
		$this->view->loadBricks('Display');
		$translations = $this->view->getBricks('keyharbor_encryption_display');
		$translations = is_array($translations) ? $translations : [];
		$errorCode = '';
		$methods = [];
		try {
			$this->management->assertCurrentUserAdmin();
			$methods = $this->encryption->getMethodsForAdmin();
		} catch (CredentialManagementException $exception) {
			$errorCode = $exception->getReason();
		} catch (Throwable $exception) {
			$this->logger->error(
				'KeyHarbor encryption administration unavailable: ' . $exception->getMessage(),
				['scope' => 'keyharbor']
			);
			$errorCode = 'unavailable';
		}

		$this->view->setTemplate('Display/EncryptionProfilesDisplay.php');
		$this->view->assign('errorCode', $errorCode);
		$this->view->assign('translations', $translations);
		$this->view->assign('service', $this->links->getLink(['name' => self::getName(), 'out' => 'json']));
		$this->view->assign(
			'cssUrl',
			$this->assets->resolve('plugin/KeyHarbor/assets/keyharbor/keyharbor.css')
		);
		$this->view->assign('methods', $methods);
		$this->view->assign(
			'gridCssUrl',
			$this->assets->resolve('plugin/ClientStack/assets/modulargrid/styles/modulargrid.css')
		);
		$this->view->assign(
			'gridJsUrl',
			$this->assets->resolve('plugin/ClientStack/assets/modulargrid/index.js')
		);
		$this->view->assign(
			'dialogCssUrl',
			$this->assets->resolve('plugin/ClientStack/assets/modulardialog/styles/modulardialog.css')
		);
		$this->view->assign(
			'dialogJsUrl',
			$this->assets->resolve('plugin/ClientStack/assets/modulardialog/index.js')
		);
		return $this->view->loadTemplate();
	}

	private function handleJson(bool $final): string {
		try {
			$this->management->assertCurrentUserAdmin();
			$this->assertAjaxJsonRequest();
			$body = $this->request->getJsonBody();
			$mode = $this->readString($body, 'mode');
			if ($mode === 'list') {
				$response = ['ok' => true, 'methods' => $this->encryption->getMethodsForAdmin()]
					+ $this->encryption->listProfilesForAdmin(
						$this->readPositiveInteger($body, 'page', 1),
						$this->readPositiveInteger($body, 'pageSize', 50),
						$this->readQueryString($body, 'search', ''),
						$this->readQueryString($body, 'sort', 'id'),
						$this->readQueryString($body, 'direction', 'asc'),
						$this->readQueryString($body, 'method', '')
					);
			} elseif ($mode === 'save') {
				$data = $body['profile'] ?? null;
				if (!is_array($data)) {
					throw new InvalidArgumentException('Missing profile.');
				}
				$this->encryption->saveProfileForAdmin($data);
				$response = ['ok' => true];
			} elseif ($mode === 'rotate') {
				$keyId = $this->encryption->rotateFixedKeyForAdmin(
					$this->readString(
						$body,
						'profile_id'
					)
				);
				$response = ['ok' => true, 'key_id' => $keyId];
			} else {
				throw new InvalidArgumentException('Unsupported KeyHarbor encryption administration operation.');
			}
		} catch (CredentialHmacConfigurationException $exception) {
			$this->logger->warning(
				'KeyHarbor encryption master key configuration unavailable: ' . $exception->getMessage(),
				[
					'scope' => 'keyharbor'
				]
			);
			$response = ['ok' => false, 'error_code' => 'hmac_configuration'];
		} catch (CredentialManagementException $exception) {
			$response = ['ok' => false, 'error_code' => $exception->getReason()];
		} catch (EncryptionProfileValidationException $exception) {
			$response = [
				'ok' => false,
				'error_code' => 'validation',
				'validation_reason' => $exception->getReason()
			];
		} catch (InvalidArgumentException $exception) {
			$response = ['ok' => false, 'error_code' => 'validation'];
		} catch (Throwable $exception) {
			$errorId = bin2hex(random_bytes(6));
			$this->logger->error(
				'KeyHarbor encryption administration request failed: ' . $exception->getMessage(),
				[
					'scope' => 'keyharbor',
					'error_id' => $errorId
				]
			);
			$response = ['ok' => false, 'error_code' => 'internal_error', 'error_id' => $errorId];
		}
		if ($final && !headers_sent()) {
			header('Content-Type: application/json; charset=utf-8');
			header('Cache-Control: no-store');
		}
		return (string)json_encode($response, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
	}

	/**
	 * @param array<string,mixed> $body
	 */
	private function readString(array $body, string $key): string {
		$value = $body[$key] ?? '';
		return is_string($value) ? trim($value) : '';
	}

	private function readPositiveInteger(array $body, string $key, int $default): int {
		$value = $body[$key] ?? $default;
		if (!is_int($value) || $value < 1) throw new InvalidArgumentException('Invalid list value: ' . $key);
		return $value;
	}

	private function readQueryString(array $body, string $key, string $default): string {
		$value = $body[$key] ?? $default;
		if (!is_string($value)) throw new InvalidArgumentException('Invalid list value: ' . $key);
		return trim($value);
	}

	private function assertAjaxJsonRequest(): void {
		$method = strtoupper(trim((string)$this->request->server('REQUEST_METHOD', '')));
		$requestedWith = strtolower(trim((string)$this->request->server('HTTP_X_REQUESTED_WITH', '')));
		$contentType = strtolower(trim((string)$this->request->server('CONTENT_TYPE', '')));
		if ($method !== 'POST' || $requestedWith !== 'xmlhttprequest' ||
			!str_starts_with($contentType, 'application/json')) {
			throw new InvalidArgumentException('KeyHarbor administration requires an AJAX JSON POST.');
		}
	}
}
