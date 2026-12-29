<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Util;

use Brick\Math\BigInteger;
use Brick\Math\Exception\IntegerOverflowException;
use InvalidArgumentException;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Util\BigInt;
use function strval;

/**
 * @internal
 */
final class BigIntTest extends TestCase
{
    #[Test]
    public function maxInt(): void
    {
        $int = BigInt::create(BigInteger::of(PHP_INT_MAX));
        static::assertEquals(PHP_INT_MAX, $int->toInt());
    }

    #[Test]
    public function minInt(): void
    {
        $int = BigInt::create(BigInteger::of(PHP_INT_MIN));
        static::assertEquals(PHP_INT_MIN, $int->toInt());
    }

    #[Test]
    public function overflow(): void
    {
        $int = BigInt::create(BigInteger::of(PHP_INT_MAX)->plus(1));
        $this->expectException(IntegerOverflowException::class);
        $int->toInt();
    }

    #[Test]
    public function underflow(): void
    {
        $int = BigInt::create(BigInteger::of(PHP_INT_MIN)->minus(1));
        $this->expectException(IntegerOverflowException::class);
        $int->toInt();
    }

    #[Test]
    public function toStringMethod(): void
    {
        $int = BigInt::create(1);
        static::assertSame('1', strval($int));
    }

    #[Test]
    public function getBigIntegerObject(): void
    {
        $int = BigInt::create(1);
        static::assertInstanceOf(BigInteger::class, $int->getValue());
    }

    #[Test]
    public function invalidNumber(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Unable to convert');
        BigInt::create('fail');
    }

    #[Test]
    public function fromUnsignedOctets(): void
    {
        $int = BigInt::fromUnsignedOctets(hex2bin('ff'));
        static::assertSame(255, $int->toInt());
    }

    #[Test]
    public function fromUnsignedOctetsEmpty(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Empty octets');
        BigInt::fromUnsignedOctets('');
    }

    #[Test]
    public function fromSignedOctets(): void
    {
        $int = BigInt::fromSignedOctets(hex2bin('80'));
        static::assertSame(-128, $int->toInt());
    }

    #[Test]
    public function fromSignedOctetsEmpty(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Empty octets');
        BigInt::fromSignedOctets('');
    }

    #[Test]
    public function toUnsignedOctets(): void
    {
        $int = BigInt::create(255);
        static::assertEquals(hex2bin('ff'), $int->unsignedOctets());
    }

    #[Test]
    public function toSignedPositiveOctets(): void
    {
        $int = BigInt::create(127);
        static::assertEquals(hex2bin('7f'), $int->signedOctets());
    }

    #[Test]
    public function toSignedPositiveOctetsPrepend(): void
    {
        $int = BigInt::create(128);
        static::assertEquals(hex2bin('0080'), $int->signedOctets());
    }

    #[Test]
    public function toSignedNegativeOctets(): void
    {
        $int = BigInt::create(-128);
        static::assertEquals(hex2bin('80'), $int->signedOctets());
    }

    #[Test]
    public function toSignedNegativeOctetsPrepend(): void
    {
        $int = BigInt::create(-32769);
        static::assertEquals(hex2bin('ff7fff'), $int->signedOctets());
    }

    #[Test]
    public function toSignedZeroOctets(): void
    {
        $int = BigInt::create(0);
        static::assertEquals(hex2bin('00'), $int->signedOctets());
    }
}
