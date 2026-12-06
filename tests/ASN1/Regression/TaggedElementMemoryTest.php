<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use Brick\Math\BigInteger;
use Brick\Math\Exception\MathException;
use const PHP_INT_MAX;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Tagged\DERTaggedType;
use function str_repeat;

/**
 * Every decoded tagged element keeps its identifier, and the identifier kept its tag number as a BigInt wrapping a
 * brick/math BigInteger: about 180 bytes on top of the 96 of the identifier. A flat SEQUENCE of empty context
 * specific elements, `80 00` repeated, took about 340 bytes of memory per input byte, so 440 KB of input exhausted
 * a 128M memory limit with a fatal error. The tag number is now an int, as it always fits in one once decoded.
 *
 * @internal
 */
final class TaggedElementMemoryTest extends TestCase
{
    #[Test]
    public function aDecodedIdentifierTakesNoMoreThanItsOwnObject(): void
    {
        $count = 2048;
        $identifiers = array_fill(0, $count, null);
        $before = memory_get_usage();
        for ($i = 0; $i < $count; ++$i) {
            $identifiers[$i] = Identifier::fromDER("\x80");
        }
        $perIdentifier = (memory_get_usage() - $before) / $count;

        static::assertCount($count, $identifiers);
        static::assertLessThan(160, $perIdentifier);
    }

    #[Test]
    public function aDecodedTaggedElementTakesLessMemory(): void
    {
        $count = 4096;
        $der = "\x30\x82\x20\x00" . str_repeat("\x80\x00", $count);
        $before = memory_get_usage();
        $sequence = Element::fromDER($der);
        $perElement = (memory_get_usage() - $before) / $count;

        static::assertCount($count, $sequence);
        static::assertLessThan(400, $perElement);
    }

    #[Test]
    public function theWidestLongFormTagIsDecodedAsAnInt(): void
    {
        $der = "\x9f" . str_repeat("\xff", 8) . "\x7f\x00";
        $element = Element::fromDER($der);

        static::assertInstanceOf(DERTaggedType::class, $element);
        static::assertSame(PHP_INT_MAX, $element->tag());
        static::assertSame($der, $element->toDER());
        $identifier = Identifier::fromDER($der);
        static::assertSame((string) PHP_INT_MAX, $identifier->tag());
        static::assertSame(PHP_INT_MAX, $identifier->intTag());
    }

    /**
     * Without the leading 0x80, the same octets name tag 128: the refusal must not rely on another check.
     */
    #[Test]
    public function aLeadingZeroOctetInALongFormTagIsStillRefused(): void
    {
        static::assertSame('128', Identifier::fromDER("\x9f\x81\x00")->tag());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Leading zero octet in a long form tag number.');
        Identifier::fromDER("\x9f\x80\x81\x00");
    }

    #[Test]
    public function aBigIntegerTagWithinTheIntRangeBehavesAsAnInt(): void
    {
        $fromBigInteger = Identifier::create(Identifier::CLASS_CONTEXT_SPECIFIC, Identifier::PRIMITIVE, BigInteger::of(5));
        $fromInt = Identifier::create(Identifier::CLASS_CONTEXT_SPECIFIC, Identifier::PRIMITIVE, 5);

        static::assertSame('5', $fromBigInteger->tag());
        static::assertSame(5, $fromBigInteger->intTag());
        static::assertSame("\x85", $fromBigInteger->toDER());
        static::assertSame($fromInt->toDER(), $fromBigInteger->toDER());
    }

    #[Test]
    public function aTagBeyondTheIntRangeGivenToCreateIsKept(): void
    {
        $tag = BigInteger::of(PHP_INT_MAX)->plus(1);
        $identifier = Identifier::create(Identifier::CLASS_APPLICATION, Identifier::CONSTRUCTED, $tag);

        static::assertSame('9223372036854775808', $identifier->tag());
        static::assertSame("\x7f\x81" . str_repeat("\x80", 8) . "\x00", $identifier->toDER());
        static::assertSame(3, $identifier->withTag(3)->intTag());
        static::assertSame('9223372036854775808', $identifier->tag());

        try {
            $identifier->intTag();
            static::fail('A tag beyond the int range has no int value.');
        } catch (DecodeException $e) {
            static::assertSame('Tag number 9223372036854775808 is too large.', $e->getMessage());
            static::assertInstanceOf(MathException::class, $e->getPrevious());
        }
    }

    #[Test]
    public function aTaggedElementKeepsItsTagThroughImplicitDecoding(): void
    {
        $der = "\x30\x06\x80\x01\xff\x9f\x1f\x00";
        $sequence = Element::fromDER($der)->asUnspecified()->asSequence();

        static::assertCount(2, $sequence);
        static::assertSame(0, $sequence->at(0)->tag());
        static::assertSame(31, $sequence->at(1)->tag());
        static::assertTrue($sequence->getTagged(0)->asImplicit(Element::TYPE_BOOLEAN)->asBoolean()->value());
        static::assertSame($der, $sequence->toDER());
    }
}
