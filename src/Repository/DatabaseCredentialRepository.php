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

namespace Base3\KeyHarbor\Repository;

use Base3\CoreFoundation\Database\Api\IDatabase;
use Base3\CredentialFoundation\Dto\CredentialSubject;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Model\ApiCredential;

/**
 * Database-backed credential repository.
 *
 * Schema creation is owned by KeyHarbor migrations. This repository never
 * creates or alters tables during normal runtime operations.
 */
final class DatabaseCredentialRepository implements ICredentialRepository {

	private const TABLE_KEY = 'base3_keyharbor_key';
	private const TABLE_GRANT = 'base3_keyharbor_grant';

	public function __construct(
		private readonly IDatabase $database
	) {}

	public function insert(ApiCredential $credential): void {
		$this->database->connect();
		$this->database->nonQuery(
			'INSERT INTO ' . self::TABLE_KEY . ' (' .
				'id, public_id, owner_user_id, owner_userid, owner_name, notification_address, notification_language, label, ' .
				'secret_hash, hmac_enabled, secret_ciphertext, secret_cipher_nonce, created_at, expires_at, revoked_at, ' .
				'warning_notified_at, expiry_notified_at, subject_type, subject_id' .
				') VALUES (' . $this->credentialValues($credential) . ')'
		);
		$this->insertGrants($credential);
	}

	public function erasePersonalForOwner(int|string $ownerUserId): void {
		$id = (string)$ownerUserId;
		if (trim($id) === '' || $id === 'internal') {
			throw new \InvalidArgumentException('Invalid native user identity.');
		}
		$this->database->connect();
		$where = "subject_type='user' AND BINARY owner_user_id=" . $this->quote($id);
		$this->database->beginTransaction();
		try {
			$this->database->nonQuery(
				'DELETE FROM ' . self::TABLE_GRANT
				. ' WHERE credential_id IN (SELECT id FROM ' . self::TABLE_KEY . ' WHERE ' . $where . ')'
			);
			if ($this->database->isError()) throw new \RuntimeException('Credential grant erasure failed.');
			$this->database->nonQuery('DELETE FROM ' . self::TABLE_KEY . ' WHERE ' . $where);
			if ($this->database->isError()) throw new \RuntimeException('Personal credential erasure failed.');
			$this->database->commit();
		} catch (\Throwable $error) {
			$this->database->rollback();
			throw $error;
		}
	}

	/**
	 * Read an exact native account's credential metadata and technical issuer
	 * associations, excluding hashes, ciphertext, nonces and usable secrets.
	 * @param string $ownerUserId Verified native ID
	 * @param string $after Exclusive credential ID
	 * @param int $limit Maximum rows, 1 to 101
	 * @param bool $portable Limit projection to supplied personal metadata
	 * @return list<array<string,mixed>> Ordered owner metadata
	 * @throws \Throwable On invalid scope or storage failure
	 */
	public function privacyPage(string $ownerUserId, string $after, int $limit, bool $portable): array {
		if (trim($ownerUserId) === '' || $ownerUserId === 'internal' || $limit < 1 || $limit > 101) {
			throw new \InvalidArgumentException('Invalid credential privacy scope.');
		}
		$this->database->connect();
		$rows = $this->database->multiQuery(
			'SELECT id, public_id, owner_userid, owner_name, notification_address, notification_language, label, '
			. 'hmac_enabled, created_at, expires_at, revoked_at, warning_notified_at, expiry_notified_at, subject_type '
			. 'FROM ' . self::TABLE_KEY . ' WHERE BINARY owner_user_id=' . $this->quote($ownerUserId)
			. ($portable ? " AND subject_type='user'" : '')
			. ' AND id>' . $this->quote($after) . ' ORDER BY id ASC LIMIT ' . $limit
		);
		if ($this->database->isError()) {
			throw new \RuntimeException('Credential privacy read failed.');
		}
		$ids = [];
		foreach ($rows as $row) {
			if ($row['subject_type'] === 'user') {
				$ids[] = (string)$row['id'];
			}
		}
		$grants = $portable ? [] : $this->loadGrants($ids);
		if ($this->database->isError()) {
			throw new \RuntimeException('Credential grant privacy read failed.');
		}
		$records = [];
		foreach ($rows as $row) {
			$id = (string)$row['id'];
			if ($row['subject_type'] === 'service') {
				$records[] = [
					'id' => $id,
					'kind' => 'technical_issuer',
					'owner_login' => $row['owner_userid'],
					'owner_name' => $row['owner_name'],
					'created_at' => $row['created_at']
				];
				continue;
			}
			if ($row['subject_type'] !== 'user') {
				throw new \RuntimeException('Unknown credential subject.');
			}
			if ($portable) {
				$records[] = [
					'id' => $id,
					'kind' => 'personal_credential',
					'label' => $row['label'],
					'notification_language' => $row['notification_language']
				];
				continue;
			}
			$metadata = array_intersect_key(
				$row,
				array_flip(
					[
						'id',
						'public_id',
						'owner_userid',
						'owner_name',
						'notification_address',
						'notification_language',
						'label',
						'hmac_enabled',
						'created_at',
						'expires_at',
						'revoked_at',
						'warning_notified_at',
						'expiry_notified_at',
						'subject_type'
					]
				)
			);
			$records[] = ['kind' => 'personal_credential'] + $metadata + ['grants' => $grants[$id] ?? []];
		}
		return $records;
	}

	/**
	 * Refresh personal and service-issuer display metadata from the verified
	 * native account. Do not change credential subject, token or operation grants.
	 * @param string $ownerUserId Exact native account ID
	 * @param string $login Current trusted native login
	 * @param string $name Current trusted display name
	 * @return void
	 * @throws \Throwable On invalid identity or storage failure
	 */
	public function refreshPrivacyIdentity(string $ownerUserId, string $login, string $name): void {
		if (trim($ownerUserId) === '' || $ownerUserId === 'internal' || trim($login) === '') {
			throw new \InvalidArgumentException('Invalid credential owner identity.');
		}
		$this->database->connect();
		$this->database->nonQuery(
			'UPDATE ' . self::TABLE_KEY
			. ' SET owner_userid=' . $this->quote($login) . ', owner_name=' . $this->quote($name)
			. ' WHERE BINARY owner_user_id=' . $this->quote($ownerUserId)
		);
		if ($this->database->isError()) {
			throw new \RuntimeException('Credential identity rectification failed.');
		}
	}


	public function getById(string $id): ?ApiCredential {
		return $this->getOne('id=' . $this->quote($id));
	}

	public function getByPublicId(string $publicId): ?ApiCredential {
		return $this->getOne('public_id=' . $this->quote($publicId));
	}

	public function getByOwner(string $id, int|string $ownerUserId): ?ApiCredential {
		return $this->getOne(
			'id=' . $this->quote($id) .
			' AND subject_type=\'user\' AND BINARY owner_user_id=' . $this->quote((string)$ownerUserId)
		);
	}

	public function listByOwner(int|string $ownerUserId, ?array $query = null, ?int &$total = null): array {
		if ($query !== null && ($query['serviceOnly'] ?? null) !== false) {
			throw new \InvalidArgumentException('Owner queries cannot select service subjects.');
		}
		return $this->listCredentials($query, $total, (string)$ownerUserId);
	}

	public function listAll(?array $query = null, ?int &$total = null): array {
		return $this->listCredentials($query, $total, null);
	}

	private function listCredentials(?array $query, ?int &$total, ?string $ownerUserId): array {
		$this->database->connect();
		$conditions = $ownerUserId === null ? [] : [
			"subject_type='user'",
			'BINARY owner_user_id=' . $this->quote($ownerUserId)
		];
		$where = $conditions === [] ? '' : ' WHERE ' . implode(' AND ', $conditions);
		$order = 'created_at DESC, id ASC';
		$limit = '';
		if ($query !== null) {
			$page = $query['page'] ?? null;
			$pageSize = $query['pageSize'] ?? null;
			$now = $query['now'] ?? null;
			if (!is_int($page) || !is_int($pageSize) || !is_int($now) ||
				$page < 1 || $pageSize < 1 || $pageSize > 100 || $page > intdiv(
					PHP_INT_MAX,
					$pageSize
				) || $now < 1) {
				throw new \InvalidArgumentException('Invalid credential page or timestamp.');
			}
			if (!is_bool($query['serviceOnly'] ?? null) || !is_string($query['search'] ?? null) ||
				!is_string($query['status'] ?? null) || !is_string($query['sort'] ?? null) || !is_string($query['direction'] ?? null)) {
				throw new \InvalidArgumentException('Invalid credential query options.');
			}
			$status = "CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at IS NOT NULL AND expires_at <= " . $now . " THEN 'expired' ELSE 'active' END";
			if ($query['serviceOnly']) {
				$conditions[] = "subject_type='service'";
			}
			if ($query['status'] !== '') {
				if (!in_array($query['status'], ['active', 'expired', 'revoked'], true)) {
					throw new \InvalidArgumentException('Invalid credential status.');
				}
				$conditions[] = '(' . $status . ')=' . $this->quote($query['status']);
			}
			if ($query['search'] !== '') {
				$needle = 'LOWER(' . $this->quote($query['search']) . ')';
				$conditions[] = '(LOCATE(' . $needle . ", LOWER(CONCAT_WS(' ', label, public_id, owner_user_id, owner_userid, owner_name, notification_address, subject_type, subject_id))) > 0" .
					' OR EXISTS (SELECT 1 FROM ' . self::TABLE_GRANT . ' g WHERE g.credential_id=' . self::TABLE_KEY . '.id AND LOCATE(' . $needle . ', LOWER(g.service_id)) > 0))';
			}
			$sortFields = [
				'created_at' => 'created_at',
				'label' => 'label',
				'public_id' => 'public_id',
				'subject_id' => 'subject_id',
				'owner_name' => 'owner_name',
				'owner_login' => 'owner_userid',
				'owner_user_id' => 'owner_user_id',
				'notification_address' => 'notification_address',
				'status' => $status,
				'expires_at' => 'expires_at',
				'auth_mode' => 'hmac_enabled',
				'service_ids' => '(SELECT MIN(g.service_id) FROM ' . self::TABLE_GRANT . ' g WHERE g.credential_id=' . self::TABLE_KEY . '.id)'
			];
			if (!isset($sortFields[$query['sort']]) || !in_array(
				$query['direction'],
				[
					'asc',
					'desc'
				],
				true
			)) {
				throw new \InvalidArgumentException('Invalid credential sort order.');
			}
			$where = $conditions === [] ? '' : ' WHERE ' . implode(' AND ', $conditions);
			$order = $sortFields[$query['sort']] . ' ' . strtoupper($query['direction']) . ', id ASC';
			$limit = ' LIMIT ' . $pageSize . ' OFFSET ' . (($page - 1) * $pageSize);
			$count = $this->database->scalarQuery('SELECT COUNT(*) FROM ' . self::TABLE_KEY . $where);
			if (!is_numeric($count) || (int)$count < 0) {
				throw new \UnexpectedValueException('Invalid credential count.');
			}
			$total = (int)$count;
		}
		$rows = $this->getMany('SELECT * FROM ' . self::TABLE_KEY . $where . ' ORDER BY ' . $order . $limit);
		if ($query === null) {
			$total = count($rows);
		}
		return $rows;
	}

	public function update(ApiCredential $credential): bool {
		if ($this->getById($credential->getId()) === null) {
			return false;
		}

		return $this->performUpdate($credential, 'id=' . $this->quote($credential->getId()));
	}

	public function updateForOwner(ApiCredential $credential, int|string $ownerUserId): bool {
		$ownerUserId = (string)$ownerUserId;
		if ($this->getByOwner($credential->getId(), $ownerUserId) === null) {
			return false;
		}

		return $this->performUpdate(
			$credential,
			'id=' . $this->quote($credential->getId()) .
			' AND subject_type=\'user\' AND BINARY owner_user_id=' . $this->quote($ownerUserId)
		);
	}

	public function deleteRevoked(string $id): bool {
		$credential = $this->getById($id);
		if ($credential === null || !$credential->isRevoked()) {
			return false;
		}

		return $this->performDelete(
			$id,
			'id=' . $this->quote($id) . ' AND revoked_at IS NOT NULL'
		);
	}

	public function deleteRevokedForOwner(string $id, int|string $ownerUserId): bool {
		$ownerUserId = (string)$ownerUserId;
		$credential = $this->getByOwner($id, $ownerUserId);
		if ($credential === null || !$credential->isRevoked()) {
			return false;
		}

		return $this->performDelete(
			$id,
			'id=' . $this->quote($id) .
			' AND subject_type=\'user\' AND BINARY owner_user_id=' . $this->quote($ownerUserId) .
			' AND revoked_at IS NOT NULL'
		);
	}

	public function findExpiring(int $fromExclusive, int $toInclusive): array {
		$this->assertPositiveTimestamp($fromExclusive);
		$this->assertPositiveTimestamp($toInclusive);

		return $this->getMany(
			'SELECT * FROM ' . self::TABLE_KEY .
			' WHERE expires_at IS NOT NULL' .
			' AND expires_at > ' . $fromExclusive .
			' AND expires_at <= ' . $toInclusive .
			' AND revoked_at IS NULL' .
			' AND warning_notified_at IS NULL' .
			' ORDER BY expires_at ASC, id ASC'
		);
	}

	public function findExpired(int $now): array {
		$this->assertPositiveTimestamp($now);

		return $this->getMany(
			'SELECT * FROM ' . self::TABLE_KEY .
			' WHERE expires_at IS NOT NULL' .
			' AND expires_at <= ' . $now .
			' AND revoked_at IS NULL' .
			' AND expiry_notified_at IS NULL' .
			' ORDER BY expires_at ASC, id ASC'
		);
	}


	public function markWarningNotified(string $id, int $notifiedAt): bool {
		return $this->markNotification($id, 'warning_notified_at', $notifiedAt);
	}

	public function markExpiryNotified(string $id, int $notifiedAt): bool {
		return $this->markNotification($id, 'expiry_notified_at', $notifiedAt);
	}

	private function markNotification(string $id, string $column, int $notifiedAt): bool {
		if (!in_array($column, ['warning_notified_at', 'expiry_notified_at'], true)) {
			throw new \InvalidArgumentException('Unsupported credential notification column.');
		}
		$this->assertPositiveTimestamp($notifiedAt);
		$this->database->connect();
		$this->database->nonQuery(
			'UPDATE ' . self::TABLE_KEY . ' SET ' . $column . '=' . $notifiedAt .
			' WHERE id=' . $this->quote($id) .
			' AND ' . $column . ' IS NULL LIMIT 1'
		);

		$storedValue = $this->database->scalarQuery(
			'SELECT ' . $column . ' FROM ' . self::TABLE_KEY .
			' WHERE id=' . $this->quote($id) . ' LIMIT 1'
		);

		return is_numeric($storedValue) && (int)$storedValue === $notifiedAt;
	}

	private function getOne(string $where): ?ApiCredential {
		$this->database->connect();
		$row = $this->database->singleQuery(
			'SELECT * FROM ' . self::TABLE_KEY . ' WHERE ' . $where . ' LIMIT 1'
		);
		if ($this->database->isError()) {
			throw new \RuntimeException('Credential lookup failed.');
		}
		if (!is_array($row)) {
			return null;
		}

		$grants = $this->loadGrants([(string)$row['id']]);
		return $this->fromRow($row, $grants[(string)$row['id']] ?? []);
	}

	/**
	 * @return array<int,ApiCredential>
	 */
	private function getMany(string $query): array {
		$this->database->connect();
		$rows = $this->database->multiQuery($query);
		if ($rows === []) {
			return [];
		}

		$ids = array_map(fn(array $row): string => (string)$row['id'], $rows);
		$grants = $this->loadGrants($ids);

		return array_map(
			fn(array $row): ApiCredential => $this->fromRow(
				$row,
				$grants[(string)$row['id']] ?? []
			),
			$rows
		);
	}

	private function performUpdate(ApiCredential $credential, string $where): bool {
		$this->database->connect();
		$this->database->nonQuery(
			'UPDATE ' . self::TABLE_KEY . ' SET ' .
				'public_id=' . $this->quote($credential->getPublicId()) . ', ' .
				'owner_userid=' . $this->quote($credential->getOwnerLogin()) . ', ' .
				'owner_name=' . $this->quote($credential->getOwnerName()) . ', ' .
				'notification_address=' . $this->quote($credential->getNotificationAddress()) . ', ' .
				'notification_language=' . $this->quote($credential->getNotificationLanguage()) . ', ' .
				'label=' . $this->quote($credential->getLabel()) . ', ' .
				'secret_hash=' . $this->quote($credential->getSecretHash()) . ', ' .
				'hmac_enabled=' . ($credential->isHmacEnabled() ? '1' : '0') . ', ' .
				'secret_ciphertext=' . $this->quoteNullable($credential->getSecretCiphertext()) . ', ' .
				'secret_cipher_nonce=' . $this->quoteNullable($credential->getSecretCipherNonce()) . ', ' .
				'expires_at=' . $this->intNullable($credential->getExpiresAt()) . ', ' .
				'revoked_at=' . $this->intNullable($credential->getRevokedAt()) . ', ' .
				'warning_notified_at=' . $this->intNullable($credential->getWarningNotifiedAt()) . ', ' .
				'expiry_notified_at=' . $this->intNullable($credential->getExpiryNotifiedAt()) . ', ' .
				'subject_type=' . $this->quote($credential->getSubject()->getType()) . ', ' .
				'subject_id=' . $this->quote($credential->getSubject()->getId()) .
				' WHERE ' . $where . ' LIMIT 1'
		);
		$this->database->nonQuery(
			'DELETE FROM ' . self::TABLE_GRANT .
				' WHERE credential_id=' . $this->quote($credential->getId())
		);
		$this->insertGrants($credential);
		return true;
	}

	private function performDelete(string $id, string $where): bool {
		$this->database->connect();
		$this->database->beginTransaction();
		try {
			$row = $this->database->singleQuery('SELECT id FROM ' . self::TABLE_KEY . ' WHERE ' . $where . ' FOR UPDATE');
			if ($this->database->isError()) {
				throw new \RuntimeException('Credential deletion scope lookup failed.');
			}
			if ($row === null) {
				$this->database->rollback();
				return false;
			}
			$this->database->nonQuery('DELETE FROM ' . self::TABLE_GRANT . ' WHERE credential_id=' . $this->quote($id));
			if ($this->database->isError()) {
				throw new \RuntimeException('Credential grant deletion failed.');
			}
			$this->database->nonQuery('DELETE FROM ' . self::TABLE_KEY . ' WHERE ' . $where . ' LIMIT 1');
			if ($this->database->isError() || $this->database->affectedRows() !== 1) {
				throw new \RuntimeException('Credential deletion failed.');
			}
			$this->database->commit();
			return true;
		} catch (\Throwable $error) {
			$this->database->rollback();
			throw $error;
		}
	}

	private function credentialValues(ApiCredential $credential): string {
		return implode(
			', ',
			[
				$this->quote($credential->getId()),
				$this->quote($credential->getPublicId()),
				$this->quote($credential->getOwnerUserId()),
				$this->quote($credential->getOwnerLogin()),
				$this->quote($credential->getOwnerName()),
				$this->quote($credential->getNotificationAddress()),
				$this->quote($credential->getNotificationLanguage()),
				$this->quote($credential->getLabel()),
				$this->quote($credential->getSecretHash()),
				$credential->isHmacEnabled() ? '1' : '0',
				$this->quoteNullable($credential->getSecretCiphertext()),
				$this->quoteNullable($credential->getSecretCipherNonce()),
				(string)$credential->getCreatedAt(),
				$this->intNullable($credential->getExpiresAt()),
				$this->intNullable($credential->getRevokedAt()),
				$this->intNullable($credential->getWarningNotifiedAt()),
				$this->intNullable($credential->getExpiryNotifiedAt()),
				$this->quote($credential->getSubject()->getType()),
				$this->quote($credential->getSubject()->getId())
			]
		);
	}

	private function insertGrants(ApiCredential $credential): void {
		foreach ($credential->getServiceIds() as $serviceId) {
			$operations = $credential->getOperationGrants();
			$constraints = $credential->getResourceConstraints();
			$constraintsJson = isset($constraints[$serviceId])
				? $this->quote((string)json_encode($constraints[$serviceId], JSON_THROW_ON_ERROR))
				: 'NULL';
			$json = isset($operations[$serviceId])
				? $this->quote((string)json_encode($operations[$serviceId], JSON_THROW_ON_ERROR))
				: 'NULL';
			$this->database->nonQuery(
				'INSERT INTO ' . self::TABLE_GRANT . ' (credential_id, service_id, created_at, operations_json, constraints_json) VALUES (' .
				$this->quote($credential->getId()) . ', ' .
				$this->quote($serviceId) . ', ' .
				$credential->getCreatedAt() . ', ' . $json . ', ' . $constraintsJson . ')'
			);
		}
	}

	/**
	 * @param array<int,string> $credentialIds
	 * @return array<string,array{service_ids:array<int,string>,operation_grants?:array<string,array<int,string>>}>
	 */
	private function loadGrants(array $credentialIds): array {
		if ($credentialIds === []) {
			return [];
		}

		$quotedIds = array_map(fn(string $id): string => $this->quote($id), $credentialIds);
		$rows = $this->database->multiQuery(
			'SELECT credential_id, service_id, operations_json, constraints_json FROM ' . self::TABLE_GRANT .
			' WHERE credential_id IN (' . implode(', ', $quotedIds) . ')' .
			' ORDER BY service_id ASC'
		);

		$grants = [];
		foreach ($rows as $row) {
			$credentialId = (string)$row['credential_id'];
			$serviceId = (string)$row['service_id'];
			$grants[$credentialId]['service_ids'][] = $serviceId;
			if (isset($row['operations_json']) && $row['operations_json'] !== null) {
				$operations = json_decode(
					(string)$row['operations_json'],
					true,
					512,
					JSON_THROW_ON_ERROR
				);
				if (!is_array($operations) || !array_is_list($operations)) {
					throw new \UnexpectedValueException('Stored operation grants must be JSON lists.');
				}
				$grants[$credentialId]['operation_grants'][$serviceId] = $operations;
			}
			if (isset($row['constraints_json']) && $row['constraints_json'] !== null) {
				$constraints = json_decode(
					(string)$row['constraints_json'],
					true,
					512,
					JSON_THROW_ON_ERROR
				);
				if (!is_array($constraints) || array_is_list($constraints)) {
					throw new \UnexpectedValueException('Stored resource constraints must be keyed objects.');
				}
				$grants[$credentialId]['resource_constraints'][$serviceId] = $constraints;
			}
		}
		return $grants;
	}

	/**
	 * @param array<int,string> $serviceIds
	 */
	private function fromRow(array $row, array $grants): ApiCredential {
		$subjectType = (string)($row['subject_type'] ?? CredentialSubject::TYPE_USER);
		$subjectId = (string)($row['subject_id'] ?? '');
		if ($subjectType === CredentialSubject::TYPE_USER && $subjectId === '') {
			$subjectId = (string)$row['owner_user_id'];
		}
		return new ApiCredential(
			(string)$row['id'],
			(string)$row['public_id'],
			(string)$row['owner_user_id'],
			(string)($row['owner_userid'] ?? ''),
			(string)($row['owner_name'] ?? ''),
			(string)($row['notification_address'] ?? ''),
			(string)($row['notification_language'] ?? ''),
			(string)$row['label'],
			(string)$row['secret_hash'],
			((int)($row['hmac_enabled'] ?? 0)) === 1,
			$this->nullableString($row['secret_ciphertext'] ?? null),
			$this->nullableString($row['secret_cipher_nonce'] ?? null),
			(int)$row['created_at'],
			$this->nullableInt($row['expires_at'] ?? null),
			$this->nullableInt($row['revoked_at'] ?? null),
			$this->nullableInt($row['warning_notified_at'] ?? null),
			$this->nullableInt($row['expiry_notified_at'] ?? null),
			$grants['service_ids'] ?? [],
			new CredentialSubject($subjectType, $subjectId),
			$grants['operation_grants'] ?? [],
			$grants['resource_constraints'] ?? []
		);
	}

	private function quote(string $value): string {
		return "'" . $this->database->escape($value) . "'";
	}

	private function quoteNullable(?string $value): string {
		return $value === null ? 'NULL' : $this->quote($value);
	}

	private function intNullable(?int $value): string {
		return $value === null ? 'NULL' : (string)$value;
	}

	private function nullableString(mixed $value): ?string {
		return $value === null ? null : (string)$value;
	}

	private function nullableInt(mixed $value): ?int {
		return $value === null ? null : (int)$value;
	}

	private function assertPositiveTimestamp(int $timestamp): void {
		if ($timestamp <= 0) {
			throw new \InvalidArgumentException('Credential query timestamps must be positive.');
		}
	}
}
