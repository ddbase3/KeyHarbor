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

namespace Base3\KeyHarbor\Test\Accesscontrol;

use Base3\CoreFoundation\Api\IRequest;
use Base3\CredentialFoundation\Api\ICredentialAccess;
use Base3\CredentialFoundation\Dto\CredentialAuthenticationResult;
use Base3\CredentialFoundation\Dto\CredentialIdentityResult;
use Base3\CredentialFoundation\Dto\HmacAuthenticationRequest;
use Base3\KeyHarbor\Accesscontrol\KeyHarborAuthentication;
use PHPUnit\Framework\TestCase;

final class KeyHarborAuthenticationTest extends TestCase {

	public function testIgnoresRequestsWithoutCredentialHeaders(): void {
		$access = new AuthenticationTestCredentialAccess();
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertNull($authentication->login());
		self::assertSame(1, $access->resets);
		self::assertSame(0, $access->identifications);
	}

	public function testReturnsBearerCredentialOwnerWithoutServiceDecision(): void {
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::success('credential-1', '28038')
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(
				[
					'HTTP_AUTHORIZATION' => 'Bearer b3k_public_secret'
				]
			),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertSame('user_28038', $authentication->login());
		self::assertSame('b3k_public_secret', $access->bearerToken);
		self::assertSame(0, $access->serviceAuthorizations);
	}

	public function testExplicitCredentialFailureOverridesOtherAuthentications(): void {
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::failure(
				CredentialIdentityResult::FAILURE_INVALID_CREDENTIAL
			)
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(
				[
					'HTTP_AUTHORIZATION' => 'Bearer invalid'
				]
			),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertSame(0, $authentication->login());
	}

	public function testAuthenticatedServiceSubjectNeverBecomesHumanSession(): void {
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::success(
				'credential-service',
				null,
				null,
				new \Base3\CredentialFoundation\Dto\CredentialSubject('service', 'contourz')
			)
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(['HTTP_AUTHORIZATION' => 'Bearer b3k_fake_token']),
			$access,
			new AuthenticationTestUsermanager()
		);
		self::assertSame(0, $authentication->login());
		self::assertSame(0, $access->serviceAuthorizations);
	}

	public function testBuildsHmacRequestFromHttpRequest(): void {
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::success('credential-1', 42)
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(
				[
					'HTTP_AUTHORIZATION' => 'Bearer b3k_public_secret',
					'HTTP_X_BASE3_TIMESTAMP' => '1785163584',
					'HTTP_X_BASE3_NONCE' => 'nonce-1',
					'HTTP_X_BASE3_SIGNATURE' => str_repeat('a', 64),
					'REQUEST_METHOD' => 'POST',
					'REQUEST_URI' => '/api/example?mode=write',
					'QUERY_STRING' => 'name=api&out=example&mode=write'
				]
			),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertSame('user_42', $authentication->login());
		self::assertInstanceOf(HmacAuthenticationRequest::class, $access->hmacRequest);
		self::assertSame('POST', $access->hmacRequest?->getMethod());
		self::assertSame('/api/example', $access->hmacRequest?->getPath());
		self::assertSame('mode=write', $access->hmacRequest?->getQueryString());
		self::assertSame(1785163584, $access->hmacRequest?->getTimestamp());
		self::assertSame('nonce-1', $access->hmacRequest?->getNonce());
		self::assertSame(0, $access->serviceAuthorizations);
	}

	public function testHmacIgnoresInternalRewriteQueryForUrlWithoutQuery(): void {
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::success('credential-1', 42)
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(
				[
					'HTTP_AUTHORIZATION' => 'Bearer b3k_public_secret',
					'HTTP_X_BASE3_TIMESTAMP' => '1785163584',
					'HTTP_X_BASE3_NONCE' => 'nonce-1',
					'HTTP_X_BASE3_SIGNATURE' => str_repeat('a', 64),
					'REQUEST_METHOD' => 'POST',
					'REQUEST_URI' => '/entitydatamicroservice.json',
					'QUERY_STRING' => 'name=entitydatamicroservice&out=json&name=index&out=php'
				]
			),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertSame('user_42', $authentication->login());
		self::assertInstanceOf(HmacAuthenticationRequest::class, $access->hmacRequest);
		self::assertSame('/entitydatamicroservice.json', $access->hmacRequest?->getPath());
		self::assertSame('', $access->hmacRequest?->getQueryString());
	}

	public function testHmacPreservesRawQueryEncodingAndRepeatedParameters(): void {
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::success('credential-1', 42)
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(
				[
					'HTTP_AUTHORIZATION' => 'Bearer b3k_public_secret',
					'HTTP_X_BASE3_TIMESTAMP' => '1785163584',
					'HTTP_X_BASE3_NONCE' => 'nonce-2',
					'HTTP_X_BASE3_SIGNATURE' => str_repeat('b', 64),
					'REQUEST_METHOD' => 'POST',
					'REQUEST_URI' => '/entitydatamicroservice.json?tag=a%2Bb&tag=two&empty=&flag',
					'QUERY_STRING' => 'name=entitydatamicroservice&out=json&tag=a%2Bb&tag=two&empty=&flag'
				]
			),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertSame('user_42', $authentication->login());
		self::assertSame('tag=a%2Bb&tag=two&empty=&flag', $access->hmacRequest?->getQueryString());
	}

	public function testHmacSignatureVerifiesAgainstExternallyRequestedUri(): void {
		$token = 'b3k_public_secret';
		$timestamp = 1785163584;
		$nonce = 'nonce-rewrite';
		$secret = 'test-secret';
		$signer = new \Base3\CredentialFoundation\Security\HmacRequestSigner();
		$signature = $signer->sign(
			new HmacAuthenticationRequest(
				$token,
				'POST',
				'/entitydatamicroservice.json',
				'',
				$timestamp,
				$nonce,
				str_repeat('0', 64)
			),
			$secret
		);
		$access = new AuthenticationTestCredentialAccess(
			CredentialIdentityResult::success('credential-1', 42)
		);
		$authentication = new KeyHarborAuthentication(
			new AuthenticationTestRequest(
				[
					'HTTP_AUTHORIZATION' => 'Bearer ' . $token,
					'HTTP_X_BASE3_TIMESTAMP' => (string)$timestamp,
					'HTTP_X_BASE3_NONCE' => $nonce,
					'HTTP_X_BASE3_SIGNATURE' => $signature,
					'REQUEST_METHOD' => 'POST',
					'REQUEST_URI' => '/entitydatamicroservice.json',
					'QUERY_STRING' => 'name=entitydatamicroservice&out=json&name=index&out=php'
				]
			),
			$access,
			new AuthenticationTestUsermanager()
		);

		self::assertSame('user_42', $authentication->login());
		self::assertInstanceOf(HmacAuthenticationRequest::class, $access->hmacRequest);
		self::assertTrue($signer->verify($access->hmacRequest, $secret));
	}
}

require_once __DIR__ . '/AuthenticationTestCredentialAccess.php';
require_once __DIR__ . '/AuthenticationTestUsermanager.php';

require_once __DIR__ . '/AuthenticationTestRequest.php';
