<?php declare(strict_types=1);

namespace Base3\KeyHarbor\Test\Message;

trait MessageTranslationFixture {

	private function translation(): \Base3\CoreFoundation\Translation\Api\ITranslation {
		$translation = $this->createStub(\Base3\CoreFoundation\Translation\Api\ITranslation::class);
		$strings = parse_ini_file(dirname(__DIR__, 2) . '/lang/Display/de.ini', true, INI_SCANNER_RAW);
		$translation->method('translate')->willReturnCallback(static fn($set, $section, $key) => $strings[$section][$key]);
		return $translation;
	}
}
