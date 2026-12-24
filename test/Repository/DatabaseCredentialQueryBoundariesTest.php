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

final class DatabaseCredentialQueryBoundariesTest extends TestCase {

	public function testExpiringWindowUsesExclusiveStartInclusiveEndAndMissingWarningMarker(): void {
		$database = new RepositoryTestDatabase();
		$credentials = (new DatabaseCredentialRepository($database))->findExpiring(1700, 1900);
		self::assertSame([], $credentials);
		self::assertTrue($database->connected());
		self::assertCount(1, $database->multiQueries);
		$query = $database->multiQueries[0];
		self::assertStringContainsString('expires_at > 1700', $query);
		self::assertStringContainsString('expires_at <= 1900', $query);
		self::assertStringContainsString('revoked_at IS NULL', $query);
		self::assertStringContainsString('warning_notified_at IS NULL', $query);
		self::assertStringContainsString('ORDER BY expires_at ASC, id ASC', $query);
		self::assertStringNotContainsString('expiry_notified_at IS NULL', $query);
	}

	public function testExpiredWindowIncludesBoundaryButExcludesRevokedAndAlreadyNotified(): void {
		$database = new RepositoryTestDatabase();
		self::assertSame([], (new DatabaseCredentialRepository($database))->findExpired(1900));
		self::assertCount(1, $database->multiQueries);
		$query = $database->multiQueries[0];
		self::assertStringContainsString('expires_at <= 1900', $query);
		self::assertStringContainsString('revoked_at IS NULL', $query);
		self::assertStringContainsString('expiry_notified_at IS NULL', $query);
		self::assertStringNotContainsString('warning_notified_at IS NULL', $query);
		self::assertStringContainsString('ORDER BY expires_at ASC, id ASC', $query);
	}

	public function testExpiringWindowRejectsInvalidBoundsWithoutQueryingDatabase(): void {
		foreach ([[0, 100], [-1, 100], [100, 0], [100, -5]] as [$start, $end]) {
			$database = new RepositoryTestDatabase();
			try {
				(new DatabaseCredentialRepository($database))->findExpiring($start, $end);
				self::fail('Non-positive expiry window bounds must be rejected.');
			} catch (\InvalidArgumentException $exception) {
				self::assertSame(
					'Credential query timestamps must be positive.',
					$exception->getMessage()
				);
			}
			self::assertSame([], $database->multiQueries);
			self::assertFalse($database->connected());
		}
	}

	public function testOwnerListQueryOnlyIncludesUserSubjectsAndStableSort(): void {
		$database = new RepositoryTestDatabase();
		$repository = new DatabaseCredentialRepository($database);
		self::assertSame([], $repository->listByOwner('42'));
		$query = $database->multiQueries[0];
		self::assertStringContainsString("subject_type='user'", $query);
		self::assertStringContainsString("owner_user_id='42'", $query);
		self::assertStringContainsString('ORDER BY created_at DESC, id ASC', $query);
	}

	public function testOwnerListQueryUsesDatabaseEscapingForOwnerIdentifiers(): void {
		$database = new RepositoryTestDatabase();
		(new DatabaseCredentialRepository($database))->listByOwner("actor'42");
		self::assertStringContainsString("owner_user_id='actor\\'42'", $database->multiQueries[0]);
	}

	public function testAllCredentialQueryDoesNotImplicitlyRemoveTechnicalSubjects(): void {
		$database = new RepositoryTestDatabase();
		self::assertSame([], (new DatabaseCredentialRepository($database))->listAll());
		self::assertSame(
			'SELECT * FROM base3_keyharbor_key ORDER BY created_at DESC, id ASC',
			$database->multiQueries[0]
		);
	}

	public function testAdminPageUsesIdenticalSqlFiltersForCountAndBoundedRows(): void {
		$database = new RepositoryTestDatabase();
		$database->scalarResponses = ['137'];
		$id = str_repeat('a', 32);
		$row = $this->row($id, str_repeat('b', 20), '42', 'service', 'technical');
		$row['hmac_enabled'] = 1;
		$row['secret_ciphertext'] = 'encrypted';
		$row['secret_cipher_nonce'] = 'nonce';
		$database->multiResponses = [
			[$row],
			[
				[
					'credential_id' => $id,
					'service_id' => 'example:read',
					'operations_json' => '["getEntries"]',
					'constraints_json' => null
				]
			]
		];
		$total = null;
		$records = (new DatabaseCredentialRepository($database))->listAll(
			[
				'page' => 3,
				'pageSize' => 50,
				'search' => "x%'_",
				'status' => 'expired',
				'sort' => 'owner_login',
				'direction' => 'desc',
				'serviceOnly' => true,
				'now' => 1900
			],
			$total
		);
		self::assertSame(137, $total);
		self::assertCount(1, $records);
		self::assertSame($id, $records[0]->getId());
		self::assertCount(1, $database->scalarQueries);
		self::assertCount(2, $database->multiQueries);
		$count = $database->scalarQueries[0];
		$query = $database->multiQueries[0];
		self::assertStringContainsString("subject_type='service'", $count);
		self::assertStringContainsString('expires_at <= 1900', $count);
		self::assertStringContainsString('revoked_at IS NOT NULL', $count);
		self::assertStringContainsString('LOCATE(', $count);
		self::assertStringContainsString('EXISTS (SELECT 1 FROM base3_keyharbor_grant', $count);
		self::assertSame(
			str_replace(
				'SELECT COUNT(*)',
				'SELECT *',
				$count
			) . ' ORDER BY owner_userid DESC, id ASC LIMIT 50 OFFSET 100',
			$query
		);
		self::assertStringContainsString("credential_id IN ('$id')", $database->multiQueries[1]);
		self::assertSame([], $database->queries);
	}

	public function testAdminPageRejectsInvalidQueryWithoutExecutingSql(): void {
		$valid = [
			'page' => 1,
			'pageSize' => 50,
			'search' => '',
			'status' => '',
			'sort' => 'label',
			'direction' => 'asc',
			'serviceOnly' => false,
			'now' => 1900
		];
		foreach ([
			['page' => 0],
			['pageSize' => 101],
			['now' => '1900 OR 1=1'],
			['sort' => 'label; DROP TABLE x'],
			['direction' => 'invalid'],
			['status' => 'invalid']
		] as $invalid) {
			$database = new RepositoryTestDatabase();
			try {
				(new DatabaseCredentialRepository($database))->listAll(array_replace($valid, $invalid));
				self::fail('Invalid admin query must be rejected.');
			} catch (\InvalidArgumentException $exception) {
				self::assertSame([], $database->scalarQueries);
				self::assertSame([], $database->multiQueries);
			}
		}
	}

	public function testPersonalPageConstrainsBothCountAndRowsToTheTrustedOwner(): void {
		$database = new RepositoryTestDatabase();
		$database->scalarResponses = ['123'];
		$repository = new DatabaseCredentialRepository($database);
		$total = null;
		$query = [
			'page' => 3,
			'pageSize' => 50,
			'search' => '0',
			'status' => 'active',
			'sort' => 'auth_mode',
			'direction' => 'asc',
			'serviceOnly' => false,
			'now' => 1900
		];
		self::assertSame([], $repository->listByOwner('42', $query, $total));
		self::assertSame(123, $total);
		$count = $database->scalarQueries[0];
		self::assertStringContainsString("subject_type='user' AND BINARY owner_user_id='42'", $count);
		self::assertStringContainsString("LOCATE(LOWER('0')", $count);
		self::assertStringContainsString(")='active'", $count);
		self::assertSame(
			str_replace(
				'SELECT COUNT(*)',
				'SELECT *',
				$count
			) . ' ORDER BY hmac_enabled ASC, id ASC LIMIT 50 OFFSET 100',
			$database->multiQueries[0]
		);
	}

	public function testPersonalQueryCannotSelectServiceSubjectsOrInvalidPages(): void {
		$query = [
			'page' => 1,
			'pageSize' => 50,
			'search' => '',
			'status' => '',
			'sort' => 'label',
			'direction' => 'asc',
			'serviceOnly' => false,
			'now' => 1900
		];
		foreach ([
			['serviceOnly' => true],
			['pageSize' => 101],
			['sort' => 'secret_hash'],
			['status' => 'invalid']
		] as $invalid) {
			$database = new RepositoryTestDatabase();
			try {
				(new DatabaseCredentialRepository($database))->listByOwner(
					'42',
					array_replace(
						$query,
						$invalid
					)
				);
				self::fail('Invalid personal credential page must be rejected.');
			} catch (\InvalidArgumentException $exception) {
				self::assertSame([], $database->scalarQueries);
				self::assertSame([], $database->multiQueries);
			}
		}
	}

	public function testMissingCredentialsAreNotRehydratedOrMutated(): void {
		$database = new RepositoryTestDatabase();
		$repository = new DatabaseCredentialRepository($database);
		$id = str_repeat('a', 32);
		self::assertNull($repository->getById($id));
		self::assertNull($repository->getByPublicId(str_repeat('b', 20)));
		self::assertFalse($repository->deleteRevoked($id));
		self::assertFalse($repository->deleteRevokedForOwner($id, '42'));
		self::assertSame([], $database->queries);
		self::assertSame([], $database->multiQueries);
		self::assertCount(4, $database->singleQueries);
	}

	public function testNotificationMarkerRequiresTheExactPersistedTimestamp(): void {
		$database = new RepositoryTestDatabase();
		$database->scalarResponses = [null, 1234, 'not-a-time'];
		$repository = new DatabaseCredentialRepository($database);
		self::assertFalse($repository->markWarningNotified(str_repeat('a', 32), 3000));
		self::assertFalse($repository->markExpiryNotified(str_repeat('a', 32), 3000));
		self::assertFalse($repository->markWarningNotified(str_repeat('a', 32), 3000));
		self::assertCount(3, $database->queries);
		self::assertCount(3, $database->scalarQueries);
		self::assertSame(0, $database->affectedRowsCount);
	}

	public function testListByOwnerLoadsBothCredentialsAndTheirGrantsInOneBatch(): void {
		$id1 = str_repeat('a', 32);
		$id2 = str_repeat('d', 32);
		$database = new RepositoryTestDatabase();
		$database->multiResponses[] = [
			$this->row($id1, str_repeat('b', 20), '42', 'user', '42'),
			$this->row($id2, str_repeat('e', 20), '42', 'user', '42')
		];
		$database->multiResponses[] = [
			[
				'credential_id' => $id1,
				'service_id' => 'example:read',
				'operations_json' => '["getEntry"]',
				'constraints_json' => null
			],
			[
				'credential_id' => $id2,
				'service_id' => 'example:write',
				'operations_json' => '["deleteEntry"]',
				'constraints_json' => null
			]
		];
		$credentials = (new DatabaseCredentialRepository($database))->listByOwner('42');
		self::assertCount(2, $credentials);
		self::assertSame($id1, $credentials[0]->getId());
		self::assertSame(['example:read'], $credentials[0]->getServiceIds());
		self::assertSame(['getEntry'], $credentials[0]->getOperationGrants()['example:read']);
		self::assertSame($id2, $credentials[1]->getId());
		self::assertSame(['example:write'], $credentials[1]->getServiceIds());
		self::assertCount(2, $database->multiQueries);
		self::assertStringContainsString("credential_id IN ('$id1', '$id2')", $database->multiQueries[1]);
	}

	public function testListAllPreservesTechnicalCredentialSubjectWithoutOwnerImpersonation(): void {
		$id = str_repeat('a', 32);
		$database = new RepositoryTestDatabase();
		$row = $this->row($id, str_repeat('b', 20), '42', 'service', 'contourz');
		$row['hmac_enabled'] = 1;
		$row['secret_ciphertext'] = 'encrypted';
		$row['secret_cipher_nonce'] = 'nonce';
		$database->multiResponses[] = [$row];
		$database->multiResponses[] = [
			[
				'credential_id' => $id,
				'service_id' => 'example:read',
				'operations_json' => '["getEntries"]',
				'constraints_json' => null
			]
		];
		$credentials = (new DatabaseCredentialRepository($database))->listAll();
		self::assertCount(1, $credentials);
		self::assertSame('service', $credentials[0]->getSubject()->getType());
		self::assertSame('contourz', $credentials[0]->getSubject()->getId());
		self::assertSame('42', $credentials[0]->getOwnerUserId());
		self::assertSame(['example:read'], $credentials[0]->getServiceIds());
		self::assertTrue($credentials[0]->isHmacEnabled());
	}

	/**
	 * @return array<string,mixed>
	 */
	private function row(string $id, string $publicId, string $ownerId, string $type, string $subjectId): array {
		return [
			'id' => $id,
			'public_id' => $publicId,
			'owner_user_id' => $ownerId,
			'owner_userid' => 'demo',
			'owner_name' => 'Demo User',
			'notification_address' => 'demo@example.test',
			'notification_language' => 'en',
			'label' => 'Credential',
			'secret_hash' => str_repeat('c', 64),
			'hmac_enabled' => 0,
			'secret_ciphertext' => null,
			'secret_cipher_nonce' => null,
			'created_at' => 1000,
			'expires_at' => 1500,
			'revoked_at' => null,
			'warning_notified_at' => null,
			'expiry_notified_at' => null,
			'subject_type' => $type,
			'subject_id' => $subjectId
		];
	}
}

require_once __DIR__ . '/RepositoryTestDatabase.php';
