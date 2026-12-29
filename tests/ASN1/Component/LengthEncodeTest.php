<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Component;

use Brick\Math\BigInteger;
use DomainException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Length;

/**
 * @internal
 */
final class LengthEncodeTest extends TestCase
{
    #[Test]
    public function definite(): void
    {
        $length = Length::create(0, false);
        static::assertSame("\x0", $length->toDER());
    }

    #[Test]
    public function indefinite(): void
    {
        $length = Length::create(0, true);
        static::assertSame("\x80", $length->toDER());
    }

    #[Test]
    public function short(): void
    {
        $length = Length::create(0x7F);
        static::assertSame("\x7f", $length->toDER());
    }

    #[Test]
    public function long(): void
    {
        $length = Length::create(0xFF);
        static::assertSame("\x81\xff", $length->toDER());
    }

    #[Test]
    public function long2(): void
    {
        $length = Length::create(0xCAFE);
        static::assertSame("\x82\xca\xfe", $length->toDER());
    }

    #[Test]
    public function hugeLength(): void
    {
        $largenum = BigInteger::fromBase(str_repeat('ff', 126), 16);
        $length = Length::create($largenum);
        $expected = "\xfe" . str_repeat("\xff", 126);
        static::assertSame($expected, $length->toDER());
    }

    #[Test]
    public function tooLong(): void
    {
        $largenum = BigInteger::fromBase(str_repeat('ff', 127), 16);
        $length = Length::create($largenum);
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('Too many length octets');
        $length->toDER();
    }

    #[Test]
    public function tooLong2(): void
    {
        $largenum = BigInteger::fromBase(str_repeat('ff', 128), 16);
        $length = Length::create($largenum);
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('Too many length octets');
        $length->toDER();
    }
}
