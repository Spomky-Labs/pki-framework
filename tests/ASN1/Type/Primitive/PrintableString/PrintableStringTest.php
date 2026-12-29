<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Type\Primitive\PrintableString;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use UnexpectedValueException;

/**
 * @internal
 */
final class PrintableStringTest extends TestCase
{
    #[Test]
    public function create(): PrintableString
    {
        $el = PrintableString::create('');
        static::assertInstanceOf(PrintableString::class, $el);
        return $el;
    }

    #[Test]
    #[Depends('create')]
    public function tag(Element $el): void
    {
        static::assertSame(Element::TYPE_PRINTABLE_STRING, $el->tag());
    }

    #[Test]
    #[Depends('create')]
    public function encode(Element $el): string
    {
        $der = $el->toDER();
        static::assertIsString($der);
        return $der;
    }

    #[Test]
    #[Depends('encode')]
    public function decode(string $data): PrintableString
    {
        $el = PrintableString::fromDER($data);
        static::assertInstanceOf(PrintableString::class, $el);
        return $el;
    }

    #[Test]
    #[Depends('create')]
    #[Depends('decode')]
    public function recoded(Element $ref, Element $el): void
    {
        static::assertEquals($ref, $el);
    }

    #[Test]
    #[Depends('create')]
    public function wrapped(Element $el): void
    {
        $wrap = UnspecifiedType::create($el);
        static::assertInstanceOf(PrintableString::class, $wrap->asPrintableString());
    }

    #[Test]
    public function wrappedFail(): void
    {
        $wrap = UnspecifiedType::create(NullType::create());
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('PrintableString expected, got primitive NULL');
        $wrap->asPrintableString();
    }
}
