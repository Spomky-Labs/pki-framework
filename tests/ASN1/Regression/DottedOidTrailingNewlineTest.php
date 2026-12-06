<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use function bin2hex;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\RelativeOID;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use function sprintf;
use UnexpectedValueException;

/**
 * Each arc of a dotted OID is read by brick/math. Up to 0.17, its number pattern ended with $, which also matches
 * before a final newline, so ObjectIdentifier::create("2.5.4.3\n") succeeded with the lowest dependencies: oid()
 * returned the newline while the DER was that of 2.5.4.3. The later versions refuse such an arc, and the library now
 * does too, whatever the version.
 *
 * Every other arc is read the same way by all the versions, and stays accepted.
 *
 * @internal
 */
final class DottedOidTrailingNewlineTest extends TestCase
{
    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function objectIdentifierProvider(): Iterator
    {
        yield 'last arc' => ["2.5.4.3\n", "3\n"];
        yield 'inner arc' => ["2.5\n.4.3", "5\n"];
        yield 'signed arc' => ["2.5.4.+3\n", "+3\n"];
        yield 'arc with an exponent' => ["2.5.4.1e3\n", "1e3\n"];
    }

    #[Test]
    #[DataProvider('objectIdentifierProvider')]
    public function anObjectIdentifierArcEndingWithANewlineIsRefused(string $oid, string $arc): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage(sprintf('"%s" is not a number.', $arc));
        ObjectIdentifier::create($oid);
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function relativeOidProvider(): Iterator
    {
        yield 'single arc' => ["3\n", "3\n"];
        yield 'last arc' => ["4.3\n", "3\n"];
        yield 'inner arc' => ["4\n.3", "4\n"];
    }

    #[Test]
    #[DataProvider('relativeOidProvider')]
    public function aRelativeOidArcEndingWithANewlineIsRefused(string $oid, string $arc): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage(sprintf('"%s" is not a number.', $arc));
        RelativeOID::create($oid);
    }

    #[Test]
    public function anAttributeTypeNamedWithATrailingNewlineIsNotEncoded(): void
    {
        $type = AttributeType::fromName("2.5.4.3\n");

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage("\"3\n\" is not a number.");
        $type->toASN1();
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function acceptedDottedOidProvider(): Iterator
    {
        yield 'empty' => [''];
        yield 'common name' => ['2.5.4.3'];
        yield 'arc of PHP_INT_MAX' => ['2.25.9223372036854775807'];
        yield 'UUID arc' => ['2.25.329800735698586629295641978511506172918'];
        yield 'leading zeros' => ['2.005.4.3'];
        yield 'plus sign' => ['2.+5.4.3'];
        yield 'minus sign' => ['2.-5.4.3'];
        yield 'exponent' => ['2.5.4.1e3'];
        yield 'rational' => ['2.5.4.4/2'];
    }

    #[Test]
    #[DataProvider('acceptedDottedOidProvider')]
    public function anObjectIdentifierAcceptedBeforeIsStillAccepted(string $oid): void
    {
        static::assertSame($oid, ObjectIdentifier::create($oid)->oid());
    }

    #[Test]
    #[DataProvider('acceptedDottedOidProvider')]
    public function aRelativeOidAcceptedBeforeIsStillAccepted(string $oid): void
    {
        static::assertSame($oid, RelativeOID::create($oid)->oid());
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function objectIdentifierEncodingProvider(): Iterator
    {
        yield 'empty' => ['', '0600'];
        yield 'common name' => ['2.5.4.3', '0603550403'];
        yield 'sha256WithRSAEncryption' => ['1.2.840.113549.1.1.11', '06092a864886f70d01010b'];
        yield 'arc of PHP_INT_MAX' => ['2.25.9223372036854775807', '060a69ffffffffffffffff7f'];
        yield 'leading zeros' => ['2.005.4.3', '0603550403'];
        yield 'plus sign' => ['2.+5.4.3', '0603550403'];
        yield 'exponent' => ['2.5.4.1e3', '060455048768'];
        yield 'rational' => ['2.5.4.4/2', '0603550402'];
    }

    #[Test]
    #[DataProvider('objectIdentifierEncodingProvider')]
    public function theEncodingOfAnObjectIdentifierIsUnchanged(string $oid, string $der): void
    {
        static::assertSame($der, bin2hex(ObjectIdentifier::create($oid)->toDER()));
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function relativeOidEncodingProvider(): Iterator
    {
        yield 'empty' => ['', '0d00'];
        yield 'single arc' => ['3', '0d0103'];
        yield 'several arcs' => ['4.3', '0d020403'];
        yield 'arc of PHP_INT_MAX' => ['9223372036854775807', '0d09ffffffffffffffff7f'];
        yield 'leading zeros' => ['4.003', '0d020403'];
        yield 'plus sign' => ['4.+3', '0d020403'];
        yield 'exponent' => ['4.1e3', '0d03048768'];
        yield 'rational' => ['4.6/2', '0d020403'];
    }

    #[Test]
    #[DataProvider('relativeOidEncodingProvider')]
    public function theEncodingOfARelativeOidIsUnchanged(string $oid, string $der): void
    {
        static::assertSame($der, bin2hex(RelativeOID::create($oid)->toDER()));
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function attributeNameProvider(): Iterator
    {
        yield 'short name' => ['cn'];
        yield 'long name' => ['commonName'];
        yield 'dotted OID' => ['2.5.4.3'];
    }

    #[Test]
    #[DataProvider('attributeNameProvider')]
    public function anAttributeTypeStillEncodes(string $name): void
    {
        static::assertSame('0603550403', bin2hex(AttributeType::fromName($name)->toASN1()->toDER()));
    }
}
