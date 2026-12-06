<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;

/**
 * extnValue holds the DER encoding of exactly one value, but the decoder of a known extension read the first value
 * and ignored whatever followed, so basicConstraints SEQUENCE {} || SEQUENCE { TRUE } decoded as cA FALSE.
 *
 * @internal
 */
final class ExtensionTrailingDataTest extends TestCase
{
    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function trailingProvider(): Iterator
    {
        $bcFalse = Sequence::create()->toDER();
        $bcTrue = Sequence::create(Boolean::create(true))->toDER();
        yield 'second value' => ['2.5.29.19', $bcFalse . $bcTrue];
        yield 'garbage' => ['2.5.29.19', $bcTrue . "\xDE\xAD\xBE\xEF"];
        yield 'keyUsage' => ['2.5.29.15', BitString::create("\x80", 7)->toDER() . BitString::create("\x04", 2)->toDER()];
    }

    #[Test]
    #[DataProvider('trailingProvider')]
    public function aKnownExtensionWithTrailingDataIsRefused(string $oid, string $value): void
    {
        $this->expectException(DecodeException::class);
        Extension::fromASN1(self::extension($oid, $value)->asUnspecified()->asSequence());
    }

    #[Test]
    public function aKnownExtensionWithoutTrailingDataStillDecodes(): void
    {
        $ext = Extension::fromASN1(
            self::extension('2.5.29.19', Sequence::create(Boolean::create(true))->toDER())->asUnspecified()->asSequence()
        );
        static::assertSame('2.5.29.19', $ext->oid());
    }

    #[Test]
    public function anUnknownExtensionKeepsItsRawValue(): void
    {
        $ext = Extension::fromASN1(self::extension('1.2.3.4', "\x05\x00\xAA")->asUnspecified()->asSequence());
        static::assertInstanceOf(UnknownExtension::class, $ext);
    }

    private static function extension(string $oid, string $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create($oid), Boolean::create(true), OctetString::create($value));
    }
}
