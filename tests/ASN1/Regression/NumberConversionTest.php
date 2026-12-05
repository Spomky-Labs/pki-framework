<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use Brick\Math\BigInteger;
use const INF;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Enumerated;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Real;
use SpomkyLabs\Pki\ASN1\Util\Flags;
use function sprintf;
use function strlen;

/**
 * brick/math keeps numbers in base 10, so converting octets to a number and back costs more than linear time in
 * their count: without gmp or bcmath, a one kilobyte INTEGER took seconds. Every INTEGER, ENUMERATED and binary REAL
 * was converted while it was decoded, whether anything read it or not, and so was a whole BIT STRING read as flags.
 * Re-encoding a binary REAL normalised its mantissa one bit at a time, each step a shift of the whole number, which
 * was quadratic on every runtime.
 *
 * A decoded number now keeps its content octets: it is converted when its value is read, and re-encoded as it was
 * received.
 *
 * @internal
 */
final class NumberConversionTest extends TestCase
{
    /**
     * @return iterable<string, array{string}>
     */
    public static function decodedNumbers(): iterable
    {
        // a megabyte of content octets, which base 10 digits would take two and a half megabytes to hold
        $content = "\x01" . str_repeat("\x00", 1 << 20);
        $length = "\x83\x10\x00\x01";
        yield 'INTEGER' => ["\x02" . $length . $content];
        yield 'ENUMERATED' => ["\x0a" . $length . $content];
        // base 2, exponent 0, mantissa of a megabyte less two octets
        yield 'binary REAL' => ["\x09" . $length . "\x80\x00" . substr($content, 2)];
    }

    #[Test]
    #[DataProvider('decodedNumbers')]
    public function aDecodedNumberIsNotConvertedUntilItIsRead(string $der): void
    {
        $before = memory_get_usage();
        $element = Element::fromDER($der);
        $used = memory_get_usage() - $before;

        static::assertLessThan(1.5 * strlen($der), $used);
        static::assertSame($der, $element->toDER());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function integers(): iterable
    {
        yield 'zero' => ['020100', '0'];
        yield 'one' => ['020101', '1'];
        yield 'minus one' => ['0201ff', '-1'];
        yield '128' => ['02020080', '128'];
        yield '-129' => ['0202ff7f', '-129'];
        yield 'PHP_INT_MAX' => ['02087fffffffffffffff', '9223372036854775807'];
        yield 'PHP_INT_MIN' => ['02088000000000000000', '-9223372036854775808'];
        yield '2^64' => ['0209010000000000000000', '18446744073709551616'];
        yield '-2^64' => ['0209ff0000000000000000', '-18446744073709551616'];
    }

    #[Test]
    #[DataProvider('integers')]
    public function aDecodedIntegerKeepsItsValueAndItsEncoding(string $hex, string $number): void
    {
        $integer = Integer::fromDER(hex2bin($hex));

        static::assertEquals(Integer::create($number), $integer);
        static::assertSame($number, $integer->number());
        static::assertTrue($integer->getValue()->isEqualTo($number));
        static::assertSame($hex, bin2hex($integer->toDER()));
        static::assertSame($hex, bin2hex(Integer::create($number)->toDER()));
    }

    #[Test]
    public function aDecodedEnumeratedKeepsItsValueAndItsEncoding(): void
    {
        $enumerated = Enumerated::fromDER(hex2bin('0a0103'));

        static::assertInstanceOf(Enumerated::class, $enumerated);
        static::assertEquals(Enumerated::create(3), $enumerated);
        static::assertSame(3, $enumerated->intNumber());
        static::assertSame('0a0103', bin2hex($enumerated->toDER()));
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function intBoundaries(): iterable
    {
        yield 'zero' => ['020100', 0];
        yield 'minus one' => ['0201ff', -1];
        yield 'PHP_INT_MAX' => ['02087fffffffffffffff', PHP_INT_MAX];
        yield 'PHP_INT_MIN' => ['02088000000000000000', PHP_INT_MIN];
    }

    #[Test]
    #[DataProvider('intBoundaries')]
    public function intNumberReadsAnyNumberThatFitsInAnInt(string $hex, int $number): void
    {
        static::assertSame($number, Integer::fromDER(hex2bin($hex))->intNumber());
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function integersBeyondAnInt(): iterable
    {
        yield 'PHP_INT_MAX + 1' => [hex2bin('0209008000000000000000'), 9];
        yield 'PHP_INT_MIN - 1' => [hex2bin('0209ff7fffffffffffffff'), 9];
        yield 'four kilobytes' => ["\x02\x82\x10\x00\x01" . str_repeat("\x00", 4095), 4096];
    }

    #[Test]
    #[DataProvider('integersBeyondAnInt')]
    public function intNumberRefusesANumberBeyondAnIntWithoutConvertingIt(string $der, int $octets): void
    {
        $integer = Integer::fromDER($der);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(sprintf('Integer of %d octets is too large.', $octets));
        $integer->intNumber();
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function binaryReals(): iterable
    {
        // mantissa 2 that DER would write 1 x 2^1
        yield 'unnormalised mantissa' => ['0903800002', '2', '0'];
        // base 8, exponent 0, mantissa 1
        yield 'base 8' => ['0903900001', '1', '0'];
        // base 16, exponent 0, mantissa 16
        yield 'base 16' => ['0903a00010', '16', '0'];
        // base 16, scale factor 3, mantissa 3: 3 x 2^3
        yield 'scale factor' => ['0903ac0003', '24', '0'];
        // negative, mantissa 6
        yield 'negative' => ['0903c00006', '-6', '0'];
        // exponent length in the second octet
        yield 'long form exponent length' => ['0905830102030f', '783', '2'];
        // already in DER form
        yield 'DER' => ['0903800101', '1', '1'];
        yield 'four octet exponent' => ['090783044000000001', '1', '1073741824'];
    }

    #[Test]
    #[DataProvider('binaryReals')]
    public function aDecodedBinaryRealKeepsItsValueAndItsEncoding(string $hex, string $mantissa, string $exponent): void
    {
        $real = Real::fromDER(hex2bin($hex));

        static::assertSame($hex, bin2hex($real->toDER()));
        static::assertSame($mantissa, $real->mantissa()->base10());
        static::assertSame($exponent, $real->exponent()->base10());
        static::assertSame(2, $real->base());
    }

    #[Test]
    public function aLongUnnormalisedMantissaIsReencodedAsReceived(): void
    {
        $der = "\x09\x82\x02\x02\x80\x00\x01" . str_repeat("\x00", 511);

        static::assertSame($der, Real::fromDER($der)->toDER());
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function strictReencodings(): iterable
    {
        yield 'unnormalised mantissa, DER' => ['0903800002', '0903800101', '0903a40001'];
        yield 'base 16' => ['0903a00010', '0903800401', '0903a00101'];
        yield 'scale factor' => ['0903ac0003', '0903800303', '0903ac0003'];
        yield 'negative' => ['0903c00006', '0903c00103', '0903e40003'];
        yield 'long form exponent length' => ['0905830102030f', '09048002030f', '09048002030f'];
    }

    #[Test]
    #[DataProvider('strictReencodings')]
    public function withStrictDERStillNormalisesADecodedReal(string $hex, string $strict, string $lenient): void
    {
        $real = Real::fromDER(hex2bin($hex));

        static::assertSame($strict, bin2hex($real->withStrictDER(true)->toDER()));
        static::assertSame($lenient, bin2hex($real->withStrictDER(false)->toDER()));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function finiteValuesWithTheInfinityExponent(): iterable
    {
        yield '1 x 2^2047' => ['09048107ff01', '1'];
        yield '3 x 2^2047' => ['09048107ff03', '3'];
    }

    #[Test]
    #[DataProvider('finiteValuesWithTheInfinityExponent')]
    public function aFiniteValueWithTheInfinityExponentStaysFinite(string $hex, string $mantissa): void
    {
        $real = Real::fromDER(hex2bin($hex));

        static::assertSame($hex, bin2hex($real->toDER()));
        static::assertSame($hex, bin2hex($real->withStrictDER(true)->toDER()));
        static::assertSame($mantissa, $real->mantissa()->base10());
        static::assertSame((string) Real::INF_EXPONENT, $real->exponent()->base10());
    }

    #[Test]
    public function aDecimalValueWithTheInfinityExponentStaysFinite(): void
    {
        $der = Real::fromString('1E2047')->toDER();
        $real = Real::fromDER($der);

        static::assertSame('1', $real->mantissa()->base10());
        static::assertSame('2047', $real->exponent()->base10());
        static::assertSame(10, $real->base());
        static::assertSame($der, $real->toDER());
    }

    #[Test]
    public function theSpecialValuesStillRoundTrip(): void
    {
        static::assertSame('090140', bin2hex(Real::fromFloat(INF)->toDER()));
        static::assertSame('090141', bin2hex(Real::fromFloat(-INF)->toDER()));
        static::assertSame('090140', bin2hex(Real::fromDER(hex2bin('090140'))->toDER()));
        static::assertSame('090141', bin2hex(Real::fromDER(hex2bin('090141'))->toDER()));
        static::assertSame(INF, Real::fromDER(hex2bin('090140'))->floatVal());
        // a value created from a mantissa and an exponent still takes INF_EXPONENT for infinity
        static::assertSame('090140', bin2hex(Real::create(1, Real::INF_EXPONENT, 2)->toDER()));
    }

    #[Test]
    public function aBinaryRealWithAnEmptyExponentIsRefusedWhenDecoded(): void
    {
        $this->expectException(DecodeException::class);
        Real::fromDER(hex2bin('0904830001ff'));
    }

    /**
     * @return iterable<string, array{BigInteger, int, bool, string}>
     */
    public static function createdReals(): iterable
    {
        yield 'base 2, 8192 trailing zero bits' => [BigInteger::of(1)->shiftedLeft(8192), 0, true, '090481200001'];
        yield 'base 16, 1029 trailing zero bits' => [BigInteger::of(3)->shiftedLeft(1029), 0, false, '0904a5010103'];
        yield 'base 8, 700 trailing zero bits' => [BigInteger::of(5)->shiftedLeft(700), 3, false, '09049500ea05'];
        yield 'negative, odd' => [BigInteger::of(-7), -3, true, '0903c0fd07'];
    }

    #[Test]
    #[DataProvider('createdReals')]
    public function aCreatedRealIsNormalised(BigInteger $mantissa, int $exponent, bool $strict, string $hex): void
    {
        $real = Real::create($mantissa, $exponent, 2)->withStrictDER($strict);

        static::assertSame($hex, bin2hex($real->toDER()));
        $decoded = Real::fromDER($real->toDER())->withStrictDER(true);
        static::assertSame(
            bin2hex(Real::create($mantissa, $exponent, 2)->toDER()),
            bin2hex($decoded->toDER())
        );
    }

    /**
     * @return iterable<string, array{BitString, int, string}>
     */
    public static function bitStrings(): iterable
    {
        yield 'four kilobytes, nine flags' => [BitString::create("\x80\x80" . str_repeat("\xff", 4096)), 9, '257'];
        yield 'three octets with unused bits, nine flags' => [BitString::create("\x80\x00\x01", 1), 9, '256'];
        yield 'three octets, sixteen flags' => [BitString::create("\xab\xcd\xef"), 16, '43981'];
        yield 'two octets with unused bits, nine flags' => [BitString::create("\x05\xa0", 5), 9, '11'];
        yield 'one octet, nine flags' => [BitString::create("\x80"), 9, '256'];
        yield 'empty' => [BitString::create(''), 9, '0'];
        yield 'no flags' => [BitString::create("\xff\xff"), 0, '0'];
    }

    #[Test]
    #[DataProvider('bitStrings')]
    public function flagsAreReadFromTheLeadingBits(BitString $bits, int $width, string $number): void
    {
        static::assertSame($number, Flags::fromBitString($bits, $width)->number());
    }
}
