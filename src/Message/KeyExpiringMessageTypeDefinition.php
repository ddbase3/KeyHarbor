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

namespace Base3\KeyHarbor\Message;

use Base3\MessagingFoundation\Base\AbstractMessageTypeDefinition;

final class KeyExpiringMessageTypeDefinition extends AbstractMessageTypeDefinition {

	public function __construct(private readonly \Base3\CoreFoundation\Translation\Api\ITranslation $translation) {}

	public static function getId(): string {
		return 'keyharborexpiring';
	}

	public function getDefaultVariants(): array {
		return [
			'en' => [
				'subject' => $this->getDefaultSubject(),
				'body_text' => $this->getDefaultBodyText(),
				'body_html' => $this->getDefaultBodyHtml(),
				'fallback_flag' => true
			],
			'de' => [
				'subject' => 'API-Schlüssel läuft bald ab: {{key_label}}',
				'body_text' => "Hallo {{user_name}},\n\nder API-Schlüssel „{{key_label}}“ läuft am {{expires_at}} ab.\n\n"
					. "Schlüssel: {{key_public_id}}\nDienste: {{service_labels}}\nSystem: {{system_name}}\n\nSchlüssel verwalten: {{manage_url}}\n",
				'body_html' => '',
				'fallback_flag' => false
			]
		];
	}

	public function getLabel(): string {
		return 'KeyHarbor credential expiry warning';
	}

	public function getDescription(): string {
		return 'Warns a credential owner before an API credential expires.';
	}

	public function getDefaultSubject(): string {
		return 'API credential expires soon: {{key_label}}';
	}

	public function getDefaultBodyText(): string {
		return "Hello {{user_name}},\n\n" .
			"the API credential \"{{key_label}}\" expires on {{expires_at}}.\n\n" .
			"Credential: {{key_public_id}}\n" .
			"Services: {{service_labels}}\n" .
			"System: {{system_name}}\n\n" .
			"Manage credential: {{manage_url}}\n";
	}

	public function getDefaultBodyHtml(): string {
		return '';
	}

	public function getPlaceholders(): array {
		return [
			[
				'name' => 'user_name',
				'label' => 'User name',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'user_name'
				),
				'required' => true,
				'example' => 'Jane Doe'
			],
			[
				'name' => 'key_label',
				'label' => 'Credential label',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'key_label'
				),
				'required' => true,
				'example' => 'Reporting integration'
			],
			[
				'name' => 'key_public_id',
				'label' => 'Credential public id',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'key_public_id'
				),
				'required' => true,
				'example' => '0123456789abcdef0123'
			],
			[
				'name' => 'expires_at',
				'label' => 'Expiration time',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'expires_at'
				),
				'required' => true,
				'example' => '2026-08-03 12:00:00 UTC'
			],
			[
				'name' => 'service_labels',
				'label' => 'Granted services',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'service_labels'
				),
				'required' => true,
				'example' => 'Report read, Report write'
			],
			[
				'name' => 'system_name',
				'label' => 'System name',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'system_name'
				),
				'required' => true,
				'example' => 'ILIAS / BASE3'
			],
			[
				'name' => 'manage_url',
				'label' => 'Management URL',
				'description' => $this->translation->translate(
					'Display',
					'keyharbor_placeholders',
					'manage_url'
				),
				'required' => true,
				'example' => '/keymanagementdisplay.html'
			]
		];
	}

	public function getSchema(): array {
		return [
			'type' => 'object',
			'properties' => [
				'user_name' => ['type' => 'string'],
				'key_label' => ['type' => 'string'],
				'key_public_id' => ['type' => 'string'],
				'expires_at' => ['type' => 'string'],
				'service_labels' => ['type' => 'string'],
				'system_name' => ['type' => 'string'],
				'manage_url' => ['type' => 'string']
			],
			'required' => [
				'user_name',
				'key_label',
				'key_public_id',
				'expires_at',
				'service_labels',
				'system_name',
				'manage_url'
			]
		];
	}
}
