<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\X501\MatchingRule\StringPrepMatchingRule;
use SpomkyLabs\Pki\X501\StringPrep\StringPreparer;

/**
 * caseIgnoreMatch, counting the values it prepares.
 */
final class CountingCaseIgnoreMatch extends StringPrepMatchingRule
{
    public static int $prepared = 0;

    public static int $preparedStrictly = 0;

    public static function create(): self
    {
        return new self(StringPreparer::forStringType(Element::TYPE_UTF8_STRING)->withCaseFolding(true));
    }

    public function prepare(string $value): string
    {
        ++self::$prepared;

        return parent::prepare($value);
    }

    public function prepareStrictly(string $value): string
    {
        ++self::$preparedStrictly;

        return parent::prepareStrictly($value);
    }
}
