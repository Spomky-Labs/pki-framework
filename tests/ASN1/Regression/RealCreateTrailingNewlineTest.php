<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use function bin2hex;
use Brick\Math\BigInteger;
use InvalidArgumentException;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Real;

/**
 * Real::create() hands a mantissa or an exponent given as a string to brick/math. Up to 0.17, its number pattern
 * ended with $, which also matches before a final newline, so Real::create("5\n", "0") succeeded with the lowest
 * dependencies while the later versions refuse it. It is now refused whatever the version.
 *
 * Real::fromString() parses its own patterns and only hands digits to brick/math: it is not concerned.
 *
 * @internal
 */
final class RealCreateTrailingNewlineTest extends TestCase
{
    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function newlineProvider(): Iterator
    {
        yield 'mantissa' => ["5\n", '0'];
        yield 'negative mantissa' => ["-5\n", '0'];
        yield 'exponent' => ['5', "0\n"];
        yield 'mantissa with an exponent' => ["1e3\n", '0'];
    }

    #[Test]
    #[DataProvider('newlineProvider')]
    public function aNumberEndingWithANewlineIsRefused(string $mantissa, string $exponent): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Unable to convert to integer.');
        Real::create($mantissa, $exponent);
    }

    #[Test]
    public function aNumberEndingWithANewlineIsRefusedInBase2(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Unable to convert to integer.');
        Real::create("5\n", '0', 2);
    }

    /**
     * @return Iterator<string, array{BigInteger|int|string, BigInteger|int|string, string, string}>
     */
    public static function acceptedProvider(): Iterator
    {
        yield 'string' => ['5', '0', '5', '0'];
        yield 'negative' => ['-5', '-2', '-5', '-2'];
        yield 'plus sign' => ['+5', '+2', '5', '2'];
        yield 'leading zeros' => ['005', '02', '5', '2'];
        yield 'exponent' => ['1e3', '0', '1000', '0'];
        yield 'rational' => ['4/2', '0', '2', '0'];
        yield 'big mantissa' => ['340282366920938463463374607431768211456', '0', '340282366920938463463374607431768211456', '0'];
        yield 'int' => [5, 0, '5', '0'];
        yield 'BigInteger' => [BigInteger::of(5), BigInteger::of(0), '5', '0'];
    }

    #[Test]
    #[DataProvider('acceptedProvider')]
    public function aNumberAcceptedBeforeIsStillAccepted(
        BigInteger|int|string $mantissa,
        BigInteger|int|string $exponent,
        string $expectedMantissa,
        string $expectedExponent
    ): void {
        $real = Real::create($mantissa, $exponent);

        static::assertSame($expectedMantissa, $real->mantissa()->base10());
        static::assertSame($expectedExponent, $real->exponent()->base10());
    }

    #[Test]
    public function fromStringIsUnchanged(): void
    {
        static::assertSame(
            bin2hex(Real::fromString('1.5')->toDER()),
            bin2hex(Real::fromString("1.5\n")->toDER())
        );
    }
}
