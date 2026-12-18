<?php declare(strict_types=1);

namespace Base3\KeyHarbor\Test\Integration;

use Base3\Core\Configuration\ArrayConfiguration;
use Base3\Core\Database\Mysql\MysqlDatabase;
use Base3\KeyHarbor\Migration\Migration001CreateCredentialTables;
use Base3\KeyHarbor\Migration\Migration002CredentialSubjects;
use Base3\KeyHarbor\Migration\Migration003ResourceConstraints;
use Base3\KeyHarbor\Repository\DatabaseCredentialRepository;
use PHPUnit\Framework\TestCase;

/** Run against a dedicated, empty base3_test_* MySQL/MariaDB database only. */
final class PersonalCredentialErasureDatabaseTest extends TestCase {

	public function testScopedErasureIncludesActiveCredentialsAndGrantsAndRollsBackOnFailure(): void {
		$name = getenv('BASE3_KEYHARBOR_TEST_DB');
		if (!$name) self::markTestSkipped('Provide an empty BASE3_KEYHARBOR_TEST_DB.');
		self::assertStringStartsWith('base3_test_', $name);
		$db = new MysqlDatabase(new ArrayConfiguration(['database'=>[
			'host'=>getenv('BASE3_TEST_DB_HOST') ?: '127.0.0.1',
			'user'=>getenv('BASE3_TEST_DB_USER') ?: 'base3test',
			'pass'=>getenv('BASE3_TEST_DB_PASSWORD'), 'name'=>$name
		]]));
		$db->connect();
		self::assertTrue($db->connected());
		self::assertSame(0, (int)$db->scalarQuery('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()'), 'Test database must be empty.');
		(new Migration001CreateCredentialTables($db))->up();
		(new Migration002CredentialSubjects($db))->up();
		(new Migration003ResourceConstraints($db))->up();
		foreach ([['active','42','user'], ['revoked','42','user'], ['other','43','user'], ['technical','42','service']] as [$id,$owner,$type]) {
			$db->nonQuery("INSERT INTO base3_keyharbor_key (id,public_id,owner_user_id,label,secret_hash,created_at,subject_type,subject_id,revoked_at)
				VALUES ('$id','$id','$owner','Fixture',REPEAT('a',64),1,'$type','$owner'," . ($id === 'revoked' ? '1' : 'NULL') . ')');
			$db->nonQuery("INSERT INTO base3_keyharbor_grant (credential_id,service_id,created_at) VALUES ('$id','example',1)");
		}
		$repository = new DatabaseCredentialRepository($db);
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
		self::assertSame(['other','technical'], $db->listQuery('SELECT id FROM base3_keyharbor_key ORDER BY id'));
		self::assertSame(['other','technical'], $db->listQuery('SELECT credential_id FROM base3_keyharbor_grant ORDER BY credential_id'));
		$db->disconnect();
	}
}
