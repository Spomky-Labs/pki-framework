<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Component;

use Brick\Math\BigInteger;
use function chr;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;

/**
 * @internal
 */
final class IdentifierDecodeTest extends TestCase
{
    #[Test]
    public function type(): void
    {
        $identifier = Identifier::fromDER("\x0");
        static::assertInstanceOf(Identifier::class, $identifier);
    }

    #[Test]
    public function universal(): void
    {
        $identifier = Identifier::fromDER(chr(0b00000000));
        static::assertTrue($identifier->isUniversal());
    }

    #[Test]
    public function application(): void
    {
        $identifier = Identifier::fromDER(chr(0b01000000));
        static::assertTrue($identifier->isApplication());
    }

    #[Test]
    public function contextSpecific(): void
    {
        $identifier = Identifier::fromDER(chr(0b10000000));
        static::assertTrue($identifier->isContextSpecific());
    }

    #[Test]
    public function private(): void
    {
        $identifier = Identifier::fromDER(chr(0b11000000));
        static::assertTrue($identifier->isPrivate());
    }

    #[Test]
    public function pC(): void
    {
        $identifier = Identifier::fromDER(chr(0b00000000));
        static::assertSame(Identifier::PRIMITIVE, $identifier->pc());
    }

    #[Test]
    public function primitive(): void
    {
        $identifier = Identifier::fromDER(chr(0b00000000));
        static::assertTrue($identifier->isPrimitive());
    }

    #[Test]
    public function constructed(): void
    {
        $identifier = Identifier::fromDER(chr(0b00100000));
        static::assertTrue($identifier->isConstructed());
    }

    #[Test]
    public function tag(): void
    {
        $identifier = Identifier::fromDER(chr(0b00001111));
        static::assertSame((string) 0b1111, $identifier->tag());
    }

    #[Test]
    public function intTag(): void
    {
        $identifier = Identifier::fromDER(chr(0b00001111));
        static::assertSame(0b1111, $identifier->intTag());
    }

    #[Test]
    public function longTag(): void
    {
        $identifier = Identifier::fromDER(chr(0b00011111) . "\x7f");
        static::assertSame((string) 0x7F, $identifier->tag());
    }

    #[Test]
    public function longTag2(): void
    {
        $identifier = Identifier::fromDER(chr(0b00011111) . "\xff\x7f");
        static::assertSame((string) ((0x7F << 7) + 0x7F), $identifier->tag());
    }

    #[Test]
    public function largeTag(): void
    {
        // eight continuation octets plus the terminating one, the widest tag a PHP integer can still hold
        $der = "\x1f" . str_repeat("\xff", 8) . "\x7f";
        $identifier = Identifier::fromDER($der);
        $num = BigInteger::fromBase(str_repeat('1111111', 8) . '1111111', 2);
        static::assertSame($num->toBase(10), $identifier->tag());
    }

    #[Test]
    public function aTagTooLongToNameATypeIsRefused(): void
    {
        // The accumulator is a BigInteger rebuilt on every step, so an unbounded run of continuation octets costs
        // work quadratic in its length, spent before any signature is checked. Refusing the run also pre-empts the
        // math error that intTag() used to let escape: nine octets of seven bits already reach PHP_INT_MAX, so a
        // tag this decoder accepts always fits in an int.
        $der = "\x1f" . str_repeat("\xff", 100) . "\x7f";
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Long form identifier is too long.');
        Identifier::fromDER($der);
    }

    #[Test]
    public function invalidOffset(): void
    {
        $offset = 1;
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Invalid offset');
        Identifier::fromDER("\x0", $offset);
    }

    #[Test]
    public function unexpectedTagEnd(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Unexpected end of data while decoding long form identifier');
        Identifier::fromDER("\x1f\xff");
    }
}
