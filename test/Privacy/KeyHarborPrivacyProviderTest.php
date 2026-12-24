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

namespace Base3\KeyHarbor\Test\Privacy;

use Base3\CoreFoundation\Authorization\Api\IAuthorizationService;
use Base3\CoreFoundation\Authorization\Dto\SubjectReference;
use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\Privacy\Dto\PrivacyOperation;
use Base3\CoreFoundation\Privacy\Dto\PrivacyOutcome;
use Base3\CoreFoundation\Privacy\Dto\PrivacyProviderRequest;
use Base3\CoreFoundation\Privacy\Dto\PrivacyRequest;
use Base3\CoreFoundation\Privacy\Dto\PrivacySubject;
use Base3\CoreFoundation\Translation\Api\ITranslation;
use Base3\CoreFoundation\Usermanager\Api\IUsermanager;
use Base3\KeyHarbor\Privacy\KeyHarborPrivacyProvider;
use Base3\KeyHarbor\Repository\DatabaseCredentialRepository;
use Base3\KeyHarbor\Test\Repository\RepositoryTestDatabase;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class KeyHarborPrivacyProviderTest extends TestCase {

	private function provider(RepositoryTestDatabase $db): KeyHarborPrivacyProvider {
		$configuration = $this->createStub(IConfiguration::class);
		$configuration->method('getString')->willReturn('instance');
		$authorization = $this->createStub(IAuthorizationService::class);
		$authorization->method('getDefaultAuthority')->willReturn('native');
		return new KeyHarborPrivacyProvider(
			$configuration,
			$authorization,
			$this->createStub(ITranslation::class),
			$this->createStub(IUsermanager::class),
			new DatabaseCredentialRepository($db)
		);
	}

	private function request(string $instance, PrivacyOperation $operation): PrivacyProviderRequest {
		$actor = new SubjectReference('native', 'user', '42');
		return new PrivacyProviderRequest(
			new PrivacyRequest(
				'request',
				$actor,
				new PrivacySubject('native', $instance, $actor),
				$operation
			),
			'owner-operation',
			1
		);
	}

	public function testWrongInstanceFailsBeforeRepositoryRead(): void {
		$db = new RepositoryTestDatabase();
		try {
			$this->provider($db)->execute($this->request('other', PrivacyOperation::ACCESS));
			self::fail('Wrong instance must be rejected.');
		} catch (RuntimeException) {
			self::assertSame([], $db->multiQueries);
			self::assertSame([], $db->queries);
		}
	}

	public function testUnscopedErasureDoesNotDeleteAnything(): void {
		$db = new RepositoryTestDatabase();
		$result = $this->provider($db)->execute($this->request('instance', PrivacyOperation::ERASURE));
		self::assertSame(PrivacyOutcome::UNSUPPORTED, $result->outcome);
		self::assertSame([], $db->queries);
	}

	public function testPortabilityReturnsBoundedPersonalPageAndContinuation(): void {
		$db = new RepositoryTestDatabase();
		$first = str_repeat('a', 32);
		$db->multiResponses[] = [
			['id' => $first, 'subject_type' => 'user', 'label' => 'first', 'notification_language' => 'en'],
			[
				'id' => str_repeat(
					'b',
					32
				),
				'subject_type' => 'user',
				'label' => 'second',
				'notification_language' => 'de'
			]
		];
		$result = $this->provider($db)->execute($this->request('instance', PrivacyOperation::PORTABILITY));
		self::assertSame(PrivacyOutcome::PARTIAL, $result->outcome);
		self::assertCount(1, $result->records);
		self::assertSame($first, $result->nextCursor);
		self::assertStringContainsString("subject_type='user'", $db->multiQueries[0]);
	}
}
