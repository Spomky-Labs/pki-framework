<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use Brick\Math\BigInteger;
use Brick\Math\Exception\MathException;
use function chr;
use Iterator;
use const PHP_INT_MAX;
use const PHP_INT_SIZE;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Tagged\DERTaggedType;
use function sprintf;
use function str_repeat;

/**
 * Every decoded tagged element keeps its identifier, and the identifier kept its tag number as a BigInt wrapping a
 * brick/math BigInteger: about 180 bytes on top of the 96 of the identifier. A flat SEQUENCE of empty context
 * specific elements, `80 00` repeated, took about 340 bytes of memory per input byte, so 440 KB of input exhausted
 * a 128M memory limit with a fatal error. The tag number is now an int whenever it fits in one, as every decoded tag
 * number does on a 64-bit platform.
 *
 * @internal
 */
final class TaggedElementMemoryTest extends TestCase
{
    /**
     * As many identifiers are decoded and freed before the measure, which loads the classes as well: without opcache,
     * compiling them would be counted. Every object takes a slot in a table of the engine that doubles when it is
     * full: a doubling in the measure, which the tests run before this one can bring about, would add 256 bytes per
     * identifier. The identifiers freed first leave a free slot for each of the measured ones.
     */
    #[Test]
    public function aDecodedIdentifierTakesNoMoreThanItsOwnObject(): void
    {
        $count = 2048;
        $freed = array_map(static fn (): Identifier => Identifier::fromDER("\x80"), range(1, $count));
        unset($freed);
        $identifiers = array_fill(0, $count, null);
        $before = memory_get_usage();
        for ($i = 0; $i < $count; ++$i) {
            $identifiers[$i] = Identifier::fromDER("\x80");
        }
        $perIdentifier = (memory_get_usage() - $before) / $count;

        static::assertCount($count, $identifiers);
        static::assertLessThan(160, $perIdentifier);
    }

    /**
     * The input is decoded and freed once before the measure, which loads the classes as well: without opcache,
     * compiling them would be counted. Every object takes a slot in a table of the engine that doubles when it is
     * full, and after the tests run before this one, the doubling from 64K to 128K slots fell in the measure, adding
     * 128 bytes per element. The first decoding leaves a free slot for each object of the second.
     */
    #[Test]
    public function aDecodedTaggedElementTakesLessMemory(): void
    {
        $count = 4096;
        $der = "\x30\x82\x20\x00" . str_repeat("\x80\x00", $count);
        Element::fromDER($der);
        $before = memory_get_usage();
        $sequence = Element::fromDER($der);
        $perElement = (memory_get_usage() - $before) / $count;

        static::assertCount($count, $sequence);
        static::assertLessThan(400, $perElement);
    }

    #[Test]
    public function theLargestIntTagNumberIsDecodedAsAnInt(): void
    {
        $der = "\x9f" . self::base128(BigInteger::of(PHP_INT_MAX)) . "\x00";
        $element = Element::fromDER($der);

        static::assertSame(
            PHP_INT_SIZE === 8 ? "\x9f" . str_repeat("\xff", 8) . "\x7f\x00" : "\x9f\x87\xff\xff\xff\x7f\x00",
            $der
        );
        static::assertInstanceOf(DERTaggedType::class, $element);
        static::assertSame(PHP_INT_MAX, $element->tag());
        static::assertSame($der, $element->toDER());
        $identifier = Identifier::fromDER($der);
        static::assertSame((string) PHP_INT_MAX, $identifier->tag());
        static::assertSame(PHP_INT_MAX, $identifier->intTag());
    }

    /**
     * The tag number is accumulated as an int only while the next seven bits fit. On a 32-bit platform, the five
     * octets of 9f 90 80 80 80 3f wrapped around to tag 63, and those of 9f 88 80 80 80 00 to a negative number.
     */
    #[Test]
    #[DataProvider('longFormTagNumberProvider')]
    public function aLongFormTagNumberNeverWrapsAround(string $number): void
    {
        $tag = BigInteger::of($number);
        $der = "\x9f" . self::base128($tag);
        $identifier = Identifier::fromDER($der);

        static::assertSame($number, $identifier->tag());
        static::assertSame($der, $identifier->toDER());
        if ($tag->isGreaterThan(PHP_INT_MAX)) {
            $this->expectException(DecodeException::class);
            $this->expectExceptionMessage(sprintf('Tag number %s is too large.', $number));
        }
        $element = Element::fromDER($der . "\x00");
        static::assertSame($tag->toInt(), $element->tag());
        static::assertSame($der . "\x00", $element->toDER());
    }

    /**
     * Every number fits in the nine octets the decoder reads. Beyond PHP_INT_MAX, only on a 32-bit platform, the
     * identifier keeps the number and the element is refused.
     *
     * @return Iterator<string, array{string}>
     */
    public static function longFormTagNumberProvider(): Iterator
    {
        yield 'PHP_INT_MAX >> 7' => [(string) (PHP_INT_MAX >> 7)];
        yield '(PHP_INT_MAX >> 7) + 1' => [(string) ((PHP_INT_MAX >> 7) + 1)];
        yield 'PHP_INT_MAX - 127, shifted from PHP_INT_MAX >> 7' => [(string) (PHP_INT_MAX - 127)];
        yield 'PHP_INT_MAX, shifted from PHP_INT_MAX >> 7' => [(string) PHP_INT_MAX];
        yield '2^31' => ['2147483648'];
        yield '2^32 + 63' => ['4294967359'];
        yield '2^35 - 1, five octets' => ['34359738367'];
        yield '2^56' => ['72057594037927936'];
        yield '2^63 - 1, nine octets' => ['9223372036854775807'];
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

        static::assertSame((string) $tag, $identifier->tag());
        static::assertSame("\x7f" . self::base128($tag), $identifier->toDER());
        static::assertSame(3, $identifier->withTag(3)->intTag());
        static::assertSame((string) $tag, $identifier->tag());

        try {
            $identifier->intTag();
            static::fail('A tag beyond the int range has no int value.');
        } catch (DecodeException $e) {
            static::assertSame(sprintf('Tag number %s is too large.', $tag), $e->getMessage());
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

    private static function base128(BigInteger $number): string
    {
        $octets = chr($number->and(0x7F)->toInt());
        for ($rest = $number->shiftedRight(7); $rest->isGreaterThan(0); $rest = $rest->shiftedRight(7)) {
            $octets = chr(0x80 | $rest->and(0x7F)->toInt()) . $octets;
        }
        return $octets;
    }
}
