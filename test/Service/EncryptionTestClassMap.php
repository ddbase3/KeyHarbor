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

namespace Base3\KeyHarbor\Test\Service;

use Base3\CoreFoundation\Api\IClassMap;
use Base3\CoreFoundation\Authorization\Api\IAuthorizationService;
use Base3\CoreFoundation\Authorization\Dto\AuthorizationDecision;
use Base3\CoreFoundation\Configuration\Api\IConfiguration;
use Base3\CoreFoundation\ConfigValue\Api\IConfigValueResolver;
use Base3\CoreFoundation\Crypt\Api\ICrypt;
use Base3\CoreFoundation\Settings\Api\ISettingsStore;
use Base3\CoreFoundation\Usermanager\Api\IUsermanager;
use Base3\CoreFoundation\Usermanager\User;
use InvalidArgumentException;
use Base3\KeyHarbor\Api\ICredentialRepository;
use Base3\KeyHarbor\Exception\CredentialHmacConfigurationException;
use Base3\KeyHarbor\Security\CredentialSecretCipher;
use Base3\KeyHarbor\Security\CredentialTokenService;
use Base3\KeyHarbor\Service\CredentialManagementService;
use Base3\KeyHarbor\Service\CredentialServiceCatalog;
use Base3\KeyHarbor\Service\EncryptionProfileService;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EncryptionTestClassMap implements IClassMap {
	/**
	 * @var array<string,array<int,object>>
	 */
	private array $instances;
	private array $empty = [];
	/**
	 * @param array<string,array<int,object>> $instances
	 */
	public function __construct(array $instances) { $this->instances = $instances; }
	public function instantiate(string $class) { return null; }
	public function instantiateWith(string $class, array $arguments = []) { return null; }
	public function generate($regenerate = false): void {}
	public function getInterfaces(): array { throw new \LogicException('Interface discovery is not part of this fixture'); }

	public function getClassesByInterface(string $interface): array { throw new \LogicException('Implementation discovery is not part of this fixture'); }

	public function getApps() { return []; }
	public function &getInstances(array $criteria = []) { return $this->empty; }
	public function &getInstancesByInterface($interface) {
		if (!isset($this->instances[$interface])) { return $this->empty; }
		return $this->instances[$interface];
	}
	public function &getInstancesByAppInterface($app, $interface, $retry = false) { return $this->empty; }
	public function &getInstanceByAppName($app, $name, $retry = false) { $null = null; return $null; }
	public function getClassByInterfaceName(string $interface, string $name): ?string { return null; }
	public function &getInstanceByInterfaceName($interface, $name, $retry = false) { $null = null; return $null; }
	public function &getInstanceByAppInterfaceName(
		$app,
		$interface,
		$name,
		$retry = false
	) { $null = null; return $null; }
	public function getPlugins(): array { return []; }
}
