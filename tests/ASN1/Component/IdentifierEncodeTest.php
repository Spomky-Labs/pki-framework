<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Component;

use Brick\Math\BigInteger;
use function chr;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;

/**
 * @internal
 */
final class IdentifierEncodeTest extends TestCase
{
    #[Test]
    public function universal(): void
    {
        $identifier = Identifier::create(Identifier::CLASS_UNIVERSAL, Identifier::PRIMITIVE, Element::TYPE_BOOLEAN);
        static::assertSame(chr(0b00000001), $identifier->toDER());
    }

    #[Test]
    public function application(): void
    {
        $identifier = Identifier::create(Identifier::CLASS_APPLICATION, Identifier::PRIMITIVE, Element::TYPE_BOOLEAN);
        static::assertSame(chr(0b01000001), $identifier->toDER());
    }

    #[Test]
    public function contextSpecific(): void
    {
        $identifier = Identifier::create(
            Identifier::CLASS_CONTEXT_SPECIFIC,
            Identifier::PRIMITIVE,
            Element::TYPE_BOOLEAN
        );
        static::assertSame(chr(0b10000001), $identifier->toDER());
    }

    #[Test]
    public function private(): void
    {
        $identifier = Identifier::create(Identifier::CLASS_PRIVATE, Identifier::PRIMITIVE, Element::TYPE_BOOLEAN);
        static::assertSame(chr(0b11000001), $identifier->toDER());
    }

    #[Test]
    public function constructed(): void
    {
        $identifier = Identifier::create(Identifier::CLASS_UNIVERSAL, Identifier::CONSTRUCTED, Element::TYPE_SEQUENCE);
        static::assertSame(chr(0b00110000), $identifier->toDER());
    }

    #[Test]
    public function longTag(): void
    {
        $identifier = Identifier::create(Identifier::CLASS_APPLICATION, Identifier::CONSTRUCTED, (0x7F << 7) + 0x7F);
        static::assertSame(chr(0b01111111) . "\xff\x7f", $identifier->toDER());
    }

    #[Test]
    public function hugeTag(): void
    {
        $num = BigInteger::fromBase(str_repeat('1111111', 100) . '1111111', 2);
        $identifier = Identifier::create(Identifier::CLASS_APPLICATION, Identifier::CONSTRUCTED, $num);
        static::assertSame(chr(0b01111111) . str_repeat("\xff", 100) . "\x7f", $identifier->toDER());
    }
}
