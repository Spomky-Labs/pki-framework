<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Component;

use Brick\Math\BigInteger;
use LogicException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Length;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;

/**
 * @internal
 */
final class LengthDecodeTest extends TestCase
{
    #[Test]
    public function type(): void
    {
        $length = Length::fromDER("\x0");
        static::assertInstanceOf(Length::class, $length);
    }

    #[Test]
    public function definite(): void
    {
        $length = Length::fromDER("\x00");
        static::assertFalse($length->isIndefinite());
    }

    #[Test]
    public function indefinite(): void
    {
        $length = Length::fromDER("\x80");
        static::assertTrue($length->isIndefinite());
    }

    #[Test]
    public function lengthFailsBecauseIndefinite(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Length is indefinite');
        Length::fromDER("\x80")->length();
    }

    #[Test]
    public function intLengthFailsBecauseIndefinite(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Length is indefinite');
        Length::fromDER("\x80")->intLength();
    }

    #[Test]
    public function hugeLengthHasNoIntval(): void
    {
        // A length that does not fit in an int can never describe an in-memory string. It is reported as a
        // DecodeException like every other malformed encoding, rather than letting brick/math's
        // IntegerOverflowException escape the decoder's exception contract.
        $der = "\xfe" . str_repeat("\xff", 126);
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('is too large');
        Length::fromDER($der)->intLength();
    }

    #[Test]
    public function shortForm(): void
    {
        $length = Length::fromDER("\x7f");
        static::assertSame((string) 0x7F, $length->length());
        static::assertSame(0x7F, $length->intLength());
    }

    #[Test]
    public function longForm(): void
    {
        $length = Length::fromDER("\x81\xff");
        static::assertSame((string) 0xFF, $length->length());
    }

    #[Test]
    public function longForm2(): void
    {
        $length = Length::fromDER("\x82\xca\xfe");
        static::assertSame((string) 0xCAFE, $length->length());
        static::assertSame(0xCAFE, $length->intLength());
    }

    /**
     * Tests failure when there's too few bytes.
     */
    #[Test]
    public function invalidLongForm(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Unexpected end of data while decoding long form length');
        Length::fromDER("\x82\xff");
    }

    /**
     * Tests failure when first byte is 0xff.
     */
    #[Test]
    public function invalidLength(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Invalid number of length octets');
        Length::fromDER("\xff" . str_repeat("\0", 127));
    }

    #[Test]
    public function hugeLength(): void
    {
        $der = "\xfe" . str_repeat("\xff", 126);
        $length = Length::fromDER($der);
        $num = BigInteger::fromBase(str_repeat('ff', 126), 16);
        static::assertSame($length->length(), $num->toBase(10));
    }

    #[Test]
    public function offsetFail(): void
    {
        $offset = 1;
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Unexpected end of data while decoding length');
        Length::fromDER("\x0", $offset);
    }

    #[Test]
    public function expectFail(): void
    {
        $offset = 0;
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Length 1 overflows data, 0 bytes left');
        Length::expectFromDER("\x01", $offset);
    }

    #[Test]
    public function expectFail2(): void
    {
        $offset = 0;
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Expected length 2, got 1');
        Length::expectFromDER("\x01\x00", $offset, 2);
    }

    #[Test]
    public function expectFailIndefinite(): void
    {
        $offset = 0;
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Expected length 1, got indefinite');
        Length::expectFromDER("\x80", $offset, 1);
    }
}
