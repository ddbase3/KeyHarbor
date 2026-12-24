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

namespace Base3\KeyHarbor\Test\Repository;

use Base3\KeyHarbor\Repository\DatabaseCredentialRepository;
use PHPUnit\Framework\TestCase;

final class CredentialPrivacyProjectionTest extends TestCase {

	public function testNativeMetadataAndTechnicalIssuerProjection(): void {
		$db = new RepositoryTestDatabase();
		$userId = str_repeat('a', 32);
		$serviceId = str_repeat('b', 32);
		$db->multiResponses = [
			[
				[
					'id' => $userId,
					'public_id' => 'public',
					'owner_userid' => 'alice',
					'owner_name' => 'Alice',
					'notification_address' => '',
					'notification_language' => 'en',
					'label' => 'personal',
					'hmac_enabled' => 1,
					'created_at' => 1,
					'expires_at' => null,
					'revoked_at' => null,
					'warning_notified_at' => null,
					'expiry_notified_at' => null,
					'subject_type' => 'user'
				],
				[
					'id' => $serviceId,
					'owner_userid' => 'alice',
					'owner_name' => 'Alice',
					'created_at' => 2,
					'subject_type' => 'service',
					'notification_address' => 'other@example.test',
					'label' => 'unrelated service'
				]
			],
			[
				[
					'credential_id' => $userId,
					'service_id' => 'read',
					'operations_json' => null,
					'constraints_json' => null
				]
			]
		];
		$records = (new DatabaseCredentialRepository($db))->privacyPage('42', '', 20, false);
		self::assertSame('personal_credential', $records[0]['kind']);
		self::assertSame(['read'], $records[0]['grants']['service_ids']);
		self::assertSame('technical_issuer', $records[1]['kind']);
		self::assertArrayNotHasKey('notification_address', $records[1]);
		self::assertArrayNotHasKey('label', $records[1]);
		self::assertStringContainsString("BINARY owner_user_id='42'", $db->multiQueries[0]);
		self::assertStringNotContainsString('secret_hash', $db->multiQueries[0]);
		self::assertStringNotContainsString('secret_ciphertext', $db->multiQueries[0]);
		self::assertStringNotContainsString($serviceId, $db->multiQueries[1]);
	}

	public function testRectificationDoesNotTouchCredentialOrGrantMaterial(): void {
		$db = new RepositoryTestDatabase();
		(new DatabaseCredentialRepository($db))->refreshPrivacyIdentity('42', 'alice-new', 'Alice');
		self::assertCount(1, $db->queries);
		self::assertStringContainsString("BINARY owner_user_id='42'", $db->queries[0]);
		self::assertStringContainsString("owner_userid='alice-new'", $db->queries[0]);
		self::assertStringNotContainsString('secret_', $db->queries[0]);
		self::assertStringNotContainsString('subject_id', $db->queries[0]);
	}
}
