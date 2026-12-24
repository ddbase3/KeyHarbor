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

trait MessageTranslationFixture {

	private function translation(): \Base3\CoreFoundation\Translation\Api\ITranslation {
		$translation = $this->createStub(\Base3\CoreFoundation\Translation\Api\ITranslation::class);
		$strings = parse_ini_file(dirname(__DIR__, 2) . '/lang/Display/de.ini', true, INI_SCANNER_RAW);
		$translation->method('translate')->willReturnCallback(
			static fn(
				$set,
				$section,
				$key
			) => $strings[$section][$key]
		);
		return $translation;
	}
}
