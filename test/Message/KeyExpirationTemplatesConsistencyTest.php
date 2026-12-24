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

namespace Base3\KeyHarbor\Test\Message;

use Base3\KeyHarbor\Message\KeyExpiredMessageTypeDefinition;
use Base3\KeyHarbor\Message\KeyExpiringMessageTypeDefinition;
use PHPUnit\Framework\TestCase;

final class KeyExpirationTemplatesConsistencyTest extends TestCase {

	use MessageTranslationFixture;

	public function testBothMessageTypesExposeExactlyTheSameRequiredContextFields(): void {
		foreach ([
			new KeyExpiredMessageTypeDefinition($this->translation()),
			new KeyExpiringMessageTypeDefinition($this->translation())
		] as $provider) {
			$schema = $provider->getSchema();
			$placeholders = $provider->getPlaceholders();
			$names = array_column($placeholders, 'name');

			self::assertSame($names, $schema['required']);
			self::assertSame($names, array_keys($schema['properties']));
			self::assertSame('object', $schema['type']);
			foreach ($placeholders as $placeholder) {
				self::assertTrue($placeholder['required']);
				self::assertSame(['type' => 'string'], $schema['properties'][$placeholder['name']]);
			}
		}
	}

	public function testDefaultTemplatesUseEachDeclaredRequiredPlaceholder(): void {
		foreach ([
			new KeyExpiredMessageTypeDefinition($this->translation()),
			new KeyExpiringMessageTypeDefinition($this->translation())
		] as $provider) {
			$templates = $provider->getDefaultSubject() . "\n" . $provider->getDefaultBodyText();
			foreach ($provider->getSchema()['required'] as $name) {
				self::assertStringContainsString('{{' . $name . '}}', $templates);
			}
			self::assertSame('', $provider->getDefaultBodyHtml());
		}
	}

	public function testExpiredAndExpiringTemplatesRemainDistinct(): void {
		$expired = new KeyExpiredMessageTypeDefinition($this->translation());
		$expiring = new KeyExpiringMessageTypeDefinition($this->translation());

		self::assertNotSame($expired::getName(), $expiring::getName());
		self::assertNotSame($expired->getDefaultSubject(), $expiring->getDefaultSubject());
		self::assertStringContainsString('expired on', $expired->getDefaultBodyText());
		self::assertStringContainsString('expires on', $expiring->getDefaultBodyText());
	}

	public function testTemplatesDoNotExposeBearerTokensOrSecretFields(): void {
		foreach ([
			new KeyExpiredMessageTypeDefinition($this->translation()),
			new KeyExpiringMessageTypeDefinition($this->translation())
		] as $provider) {
			$combined = $provider->getDefaultSubject() . $provider->getDefaultBodyText();
			self::assertStringNotContainsString('{{secret}}', $combined);
			self::assertStringNotContainsString('{{token}}', $combined);
			self::assertStringNotContainsString('{{secret_hash}}', $combined);
		}
	}
}
