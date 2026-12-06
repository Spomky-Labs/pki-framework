<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use function chr;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;

/**
 * The time patterns ended in $, which also matches before a final newline, so a UTCTime or GeneralizedTime with a
 * trailing LF decoded as the same instant as the canonical value while its DER differed.
 *
 * @internal
 */
final class TimeTrailingNewlineTest extends TestCase
{
    /**
     * @return Iterator<string, array{int, string}>
     */
    public static function newlineProvider(): Iterator
    {
        yield 'UTCTime' => [Element::TYPE_UTC_TIME, "260101000000Z\n"];
        yield 'GeneralizedTime' => [Element::TYPE_GENERALIZED_TIME, "20260101000000Z\n"];
        yield 'GeneralizedTime with fraction' => [Element::TYPE_GENERALIZED_TIME, "20260101000000.5Z\n"];
    }

    #[Test]
    #[DataProvider('newlineProvider')]
    public function aTrailingNewlineIsRefused(int $tag, string $value): void
    {
        $this->expectException(DecodeException::class);
        Element::fromDER(chr($tag) . chr(mb_strlen($value, '8bit')) . $value);
    }

    /**
     * @return Iterator<string, array{int, string}>
     */
    public static function canonicalProvider(): Iterator
    {
        yield 'UTCTime' => [Element::TYPE_UTC_TIME, '260101000000Z'];
        yield 'GeneralizedTime' => [Element::TYPE_GENERALIZED_TIME, '20260101000000Z'];
        yield 'GeneralizedTime with fraction' => [Element::TYPE_GENERALIZED_TIME, '20260101000000.5Z'];
    }

    #[Test]
    #[DataProvider('canonicalProvider')]
    public function theCanonicalValueStillDecodes(int $tag, string $value): void
    {
        $der = chr($tag) . chr(mb_strlen($value, '8bit')) . $value;
        static::assertSame($der, Element::fromDER($der)->toDER());
    }
}
