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

use Base3\Core\Configuration\ArrayConfiguration;
use Base3\Core\Database\Mysql\MysqlDatabase;
use Base3\KeyHarbor\Migration\Migration001CreateCredentialTables;
use Base3\KeyHarbor\Migration\Migration002CredentialSubjects;
use Base3\KeyHarbor\Migration\Migration003ResourceConstraints;
use Base3\KeyHarbor\Repository\DatabaseCredentialRepository;
use PHPUnit\Framework\TestCase;

/**
 * Run against a dedicated, empty base3_test_* MySQL/MariaDB database only.
 */
final class PersonalCredentialErasureDatabaseTest extends TestCase {

	public function testScopedErasureIncludesActiveCredentialsAndGrantsAndRollsBackOnFailure(): void {
		$name = getenv('BASE3_KEYHARBOR_TEST_DB');
		if (!$name) self::markTestSkipped('Provide an empty BASE3_KEYHARBOR_TEST_DB.');
		self::assertStringStartsWith('base3_test_', $name);
		$db = new MysqlDatabase(
			new ArrayConfiguration(
				[
					'database'=>[
						'host'=>getenv('BASE3_TEST_DB_HOST') ?: '127.0.0.1',
						'user'=>getenv('BASE3_TEST_DB_USER') ?: 'base3test',
						'pass'=>getenv('BASE3_TEST_DB_PASSWORD'),
						'name'=>$name
					]
				]
			)
		);
		$db->connect();
		self::assertTrue($db->connected());
		self::assertSame(
			0,
			(int)$db->scalarQuery('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()'),
			'Test database must be empty.'
		);
		(new Migration001CreateCredentialTables($db))->up();
		(new Migration002CredentialSubjects($db))->up();
		(new Migration003ResourceConstraints($db))->up();
		foreach ([
			[
				'active',
				'42',
				'user'
			],
			[
				'revoked',
				'42',
				'user'
			],
			[
				'other',
				'43',
				'user'
			],
			[
				'technical',
				'42',
				'service'
			]
		] as [
			$id,
			$owner,
			$type
		]) {
			$db->nonQuery(
				"INSERT INTO base3_keyharbor_key (id,public_id,owner_user_id,label,secret_hash,created_at,subject_type,subject_id,revoked_at)
				VALUES ('$id','$id','$owner','Fixture',REPEAT('a',64),1,'$type','$owner'," . ($id === 'revoked' ? '1' : 'NULL') . ')'
			);
			$db->nonQuery("INSERT INTO base3_keyharbor_grant (credential_id,service_id,created_at) VALUES ('$id','example',1)");
		}
		$repository = new DatabaseCredentialRepository($db);
		$records = $repository->privacyPage('42', '', 20, false);
		self::assertSame(['active', 'revoked', 'technical'], array_column($records, 'id'));
		self::assertSame('technical_issuer', $records[2]['kind']);
		self::assertArrayNotHasKey('notification_address', $records[2]);
		self::assertArrayNotHasKey('secret_hash', $records[0]);
		$records = $repository->privacyPage('42', 'active', 1, true);
		self::assertSame(['revoked'], array_column($records, 'id'));
		$repository->refreshPrivacyIdentity('42', 'new-login', 'New name');
		self::assertSame(
			'new-login',
			$db->scalarQuery("SELECT owner_userid FROM base3_keyharbor_key WHERE id='technical'")
		);
		self::assertSame('', $db->scalarQuery("SELECT owner_userid FROM base3_keyharbor_key WHERE id='other'"));

		$db->nonQuery("CREATE TRIGGER fail_credential_delete BEFORE DELETE ON base3_keyharbor_key FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='test rollback'");
		try {
			$repository->erasePersonalForOwner('42');
			self::fail('Failed erasure must roll back.');
		} catch (\RuntimeException|\mysqli_sql_exception) {
			self::assertSame(4, (int)$db->scalarQuery('SELECT COUNT(*) FROM base3_keyharbor_key'));
			self::assertSame(4, (int)$db->scalarQuery('SELECT COUNT(*) FROM base3_keyharbor_grant'));
		}
		$db->nonQuery('DROP TRIGGER fail_credential_delete');
		$repository->erasePersonalForOwner(42);
		$repository->erasePersonalForOwner(42);
		self::assertNull($repository->getByPublicId('active'));
		self::assertNull($repository->getByPublicId('revoked'));
		self::assertSame(
			[
				'other',
				'technical'
			],
			$db->listQuery('SELECT id FROM base3_keyharbor_key ORDER BY id')
		);
		self::assertSame(
			[
				'other',
				'technical'
			],
			$db->listQuery('SELECT credential_id FROM base3_keyharbor_grant ORDER BY credential_id')
		);
		$id = str_repeat('c', 32);
		$publicId = str_repeat('d', 20);
		$db->nonQuery(
			"INSERT INTO base3_keyharbor_key (id,public_id,owner_user_id,label,secret_hash,created_at,subject_type,subject_id,revoked_at)
			VALUES ('$id','$publicId','Alice','Fixture',REPEAT('a',64),1,'user','Alice',1)"
		);
		$db->nonQuery("INSERT INTO base3_keyharbor_grant (credential_id,service_id,created_at) VALUES ('$id','example',1)");
		self::assertFalse($repository->deleteRevokedForOwner($id, 'alice'));
		self::assertSame(
			1,
			(int)$db->scalarQuery("SELECT COUNT(*) FROM base3_keyharbor_grant WHERE credential_id='$id'")
		);
		$db->nonQuery("CREATE TRIGGER fail_revoked_delete BEFORE DELETE ON base3_keyharbor_key FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='test rollback'");
		try {
			$repository->deleteRevokedForOwner($id, 'Alice');
			self::fail('Failed scoped credential deletion must roll back.');
		} catch (\RuntimeException|\mysqli_sql_exception) {
			self::assertSame(
				1,
				(int)$db->scalarQuery("SELECT COUNT(*) FROM base3_keyharbor_grant WHERE credential_id='$id'")
			);
			self::assertNotNull($repository->getByOwner($id, 'Alice'));
		}
		$db->nonQuery('DROP TRIGGER fail_revoked_delete');
		self::assertTrue($repository->deleteRevokedForOwner($id, 'Alice'));
		self::assertFalse($repository->deleteRevokedForOwner($id, 'Alice'));
		self::assertSame(
			0,
			(int)$db->scalarQuery("SELECT COUNT(*) FROM base3_keyharbor_grant WHERE credential_id='$id'")
		);
		$db->disconnect();
	}
}
