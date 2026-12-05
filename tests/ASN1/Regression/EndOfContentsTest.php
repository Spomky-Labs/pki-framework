<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use function hex2bin;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\ConstructedString;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\EOC;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ApplicationType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ContextSpecificType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\PrivateType;
use function strlen;
use UnexpectedValueException;

/**
 * An indefinite length content ends at its end-of-contents octets, and nowhere else.
 *
 * The end-of-contents marker is the universal, primitive, empty element of tag 0 (X.690 sect. 8.1.5). The walkers of
 * indefinite length content used to recognise it with a type test that compared the tag number alone for the
 * application and private classes, so `[APPLICATION 0]` and `[PRIVATE 0]`, primitive or constructed, empty or not,
 * closed the enclosing structure early. Whatever followed was then read one level up, as siblings of the structure it
 * belongs to, while every other BER decoder reads it inside. One input, two trees: a signature checked by one decoder
 * then vouched for content read from different bytes by this one.
 *
 * @internal
 */
final class EndOfContentsTest extends TestCase
{
    /**
     * @return Iterator<string, array{string}>
     */
    public static function tagZeroOfAnotherClassProvider(): Iterator
    {
        yield '[APPLICATION 0], primitive, empty' => ['4000'];
        yield '[PRIVATE 0], primitive, empty' => ['c000'];
        yield '[APPLICATION 0], primitive, with content' => ['4003aabbcc'];
        yield '[APPLICATION 0], constructed, empty' => ['6000'];
        yield '[PRIVATE 0], constructed, empty' => ['e000'];
        yield '[APPLICATION 0], constructed, indefinite' => ['60800000'];
        yield '[0], primitive, empty' => ['8000'];
    }

    #[Test]
    #[DataProvider('tagZeroOfAnotherClassProvider')]
    public function aTagZeroOfAnotherClassIsNotAnEndOfContents(string $hex): void
    {
        $element = Element::fromDER(hex2bin($hex));

        static::assertFalse($element->isType(Element::TYPE_EOC));
    }

    #[Test]
    public function theEndOfContentsIsAnEndOfContents(): void
    {
        $element = Element::fromDER("\x00\x00");

        static::assertInstanceOf(EOC::class, $element);
        static::assertTrue($element->isType(Element::TYPE_EOC));
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function tagNumberOfAnotherClassProvider(): Iterator
    {
        yield '[APPLICATION 2] is not an INTEGER' => ['420101', Element::TYPE_INTEGER];
        yield '[PRIVATE 2] is not an INTEGER' => ['c20101', Element::TYPE_INTEGER];
        yield '[APPLICATION 16] is not a SEQUENCE' => ['7003020101', Element::TYPE_SEQUENCE];
        yield '[PRIVATE 4] is not an OCTET STRING' => ['c40100', Element::TYPE_OCTET_STRING];
    }

    #[Test]
    #[DataProvider('tagNumberOfAnotherClassProvider')]
    public function aUniversalTypeTestDoesNotMatchAnotherClass(string $hex, int $tag): void
    {
        $element = Element::fromDER(hex2bin($hex));

        static::assertFalse($element->isType($tag));
        $sequence = Sequence::create($element);
        static::assertFalse($sequence->has(0, $tag));
        $this->expectException(UnexpectedValueException::class);
        $element->expectType($tag);
    }

    #[Test]
    public function aUniversalTypeTestStillMatchesItsUniversalType(): void
    {
        $sequence = Sequence::fromDER(hex2bin('3006020101040100'));

        static::assertTrue($sequence->has(0, Element::TYPE_INTEGER));
        static::assertTrue($sequence->has(1, Element::TYPE_OCTET_STRING));
        static::assertFalse($sequence->has(0, Element::TYPE_OCTET_STRING));
    }

    #[Test]
    public function anImplicitlyTaggedApplicationElementIsStillUnwrapped(): void
    {
        // [5] IMPLICIT [APPLICATION 1] IMPLICIT INTEGER, built by the application
        $inner = Element::fromDER("\x41\x01\x2a");
        $tagged = ImplicitlyTaggedType::create(5, $inner);

        $unwrapped = $tagged->implicit(1, Identifier::CLASS_APPLICATION)
            ->asApplication();

        static::assertSame(42, $unwrapped->implicit(Element::TYPE_INTEGER)->asInteger()->intNumber());
        $this->expectException(UnexpectedValueException::class);
        $tagged->implicit(2, Identifier::CLASS_APPLICATION);
    }

    /**
     * Each input nests a tag zero element of the application or private class in an indefinite length structure,
     * followed by a sibling. A conforming decoder reads the sibling inside, and the outer structure holds one element.
     *
     * @return Iterator<string, array{string, int}>
     */
    public static function nestedTagZeroProvider(): Iterator
    {
        yield 'SEQUENCE, [APPLICATION 0]' => ['30803080020101400002010200000000', 3];
        yield 'SEQUENCE, [PRIVATE 0] with content' => ['308030800201014003aabbcc02010200000000', 3];
        yield 'SEQUENCE, [PRIVATE 0]' => ['30803080020101c00002010200000000', 3];
        yield 'SEQUENCE, constructed [APPLICATION 0]' => ['30803080020101600002010200000000', 3];
        yield 'SET, [PRIVATE 0]' => ['31803180020101c00002010200000000', 3];
    }

    #[Test]
    #[DataProvider('nestedTagZeroProvider')]
    public function aTagZeroOfAnotherClassDoesNotCloseAStructure(string $hex, int $innerCount): void
    {
        $der = hex2bin($hex);
        $offset = 0;
        $outer = Element::fromDER($der, $offset);

        static::assertSame(strlen($der), $offset);
        static::assertTrue($outer instanceof Sequence || $outer instanceof Set);
        static::assertCount(1, $outer);
        $inner = $outer->at(0)
            ->asElement();
        static::assertTrue($inner instanceof Sequence || $inner instanceof Set);
        static::assertCount($innerCount, $inner);
        static::assertSame($der, $outer->toDER());
    }

    #[Test]
    public function aTagZeroOfAnotherClassDoesNotCloseATaggedContent(): void
    {
        // SEQUENCE (indefinite) { [0] (indefinite) { INTEGER 1, [APPLICATION 0], INTEGER 2 } }
        $der = hex2bin('3080a080020101400002010200000000');
        $offset = 0;
        $outer = Sequence::fromDER($der, $offset);

        static::assertSame(strlen($der), $offset);
        static::assertCount(1, $outer);
        $tagged = $outer->at(0)
            ->asTagged();
        static::assertInstanceOf(ContextSpecificType::class, $tagged);
        $content = $tagged->implicit(Element::TYPE_SEQUENCE)
            ->asSequence();
        static::assertCount(3, $content);
        static::assertInstanceOf(ApplicationType::class, $content->at(1)->asElement());
        static::assertSame('2', $content->at(2)->asInteger()->number());
    }

    #[Test]
    public function aTagZeroOfAnotherClassIsNotAStringSegment(): void
    {
        // a constructed OCTET STRING whose segments are "a", [APPLICATION 0] and "b"
        $this->expectException(DecodeException::class);
        Element::fromDER(hex2bin('308024800401614000040162000000000000'));
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function missingEndOfContentsProvider(): Iterator
    {
        yield 'SEQUENCE closed by [APPLICATION 0]' => ['30800201014000'];
        yield 'SET closed by [PRIVATE 0]' => ['3180020101c000'];
        yield 'constructed OCTET STRING closed by [APPLICATION 0]' => ['24800401614000'];
        yield '[0] closed by [PRIVATE 0]' => ['a080020101c000'];
        yield '[0] closed by a constructed [APPLICATION 0]' => ['a0800201016000'];
    }

    #[Test]
    #[DataProvider('missingEndOfContentsProvider')]
    public function aStructureWithoutItsEndOfContentsIsRejected(string $hex): void
    {
        $this->expectException(DecodeException::class);
        Element::fromDER(hex2bin($hex));
    }

    /**
     * The shape of an unsigned envelope, such as the outer layers of a CMS SignedData: the second element carries
     * opaque parameters, the third is the content the signature covers. The parameters hide another content behind
     * tag zero elements of the application class.
     */
    #[Test]
    public function contentHiddenInOpaqueParametersIsNotReadAsASibling(): void
    {
        $hidden = Sequence::create(OctetString::create('hidden'))->toDER();
        $genuine = Sequence::create(OctetString::create('genuine'))->toDER();
        $parameters = "\x60\x80\x40\x00\x40\x00" . $hidden . "\x31\x00\x40\x00\x00\x00";
        $algorithm = "\x30\x80\x06\x03\x55\x1d\x13" . $parameters . "\x00\x00";
        $der = "\x30\x80\x02\x01\x03\x31\x80" . $algorithm . "\x00\x00" . $genuine . "\x31\x00\x00\x00";

        $offset = 0;
        $envelope = Sequence::fromDER($der, $offset);

        static::assertSame(strlen($der), $offset);
        static::assertCount(4, $envelope);
        static::assertSame('genuine', $envelope->at(2)->asSequence()->at(0)->asOctetString()->string());
        $algorithms = $envelope->at(1)
            ->asSet();
        static::assertCount(1, $algorithms);
        static::assertCount(2, $algorithms->at(0)->asSequence());
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function endOfContentsInDefiniteLengthProvider(): Iterator
    {
        yield 'SEQUENCE' => ['30050201010000'];
        yield 'SEQUENCE, alone' => ['30020000'];
        yield 'SET' => ['31050201010000'];
        yield 'SEQUENCE inside an indefinite SEQUENCE' => ['3080300200000000'];
        yield 'constructed OCTET STRING' => ['24050401610000'];
    }

    #[Test]
    #[DataProvider('endOfContentsInDefiniteLengthProvider')]
    public function anEndOfContentsInsideADefiniteLengthIsRejected(string $hex): void
    {
        $this->expectException(DecodeException::class);
        Element::fromDER(hex2bin($hex));
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function indefiniteLengthProvider(): Iterator
    {
        yield 'empty SEQUENCE' => ['30800000', 0];
        yield 'SEQUENCE of one INTEGER' => ['30800201010000', 1];
        yield 'nested SEQUENCEs' => ['3080308002010100000201020000', 2];
        yield 'SET of two INTEGERs' => ['31800201010201020000', 2];
        yield 'SEQUENCE holding [APPLICATION 1] and [PRIVATE 1]' => ['308041012ac1012b0000', 2];
        yield 'SEQUENCE holding a definite SEQUENCE' => ['308030030201010000', 1];
    }

    #[Test]
    #[DataProvider('indefiniteLengthProvider')]
    public function anIndefiniteLengthStructureIsStillDecoded(string $hex, int $count): void
    {
        $der = hex2bin($hex);
        $offset = 0;
        $structure = Element::fromDER($der, $offset);

        static::assertSame(strlen($der), $offset);
        static::assertTrue($structure->hasIndefiniteLength());
        static::assertCount($count, $structure);
        static::assertSame($der, $structure->toDER());
    }

    #[Test]
    public function anIndefiniteLengthConstructedStringIsStillDecoded(): void
    {
        $string = Element::fromDER(hex2bin('24800401610401620000'));

        static::assertInstanceOf(ConstructedString::class, $string);
        static::assertSame('ab', $string->string());
    }

    #[Test]
    public function anIndefiniteLengthTaggedContentIsStillWalked(): void
    {
        // SEQUENCE { [0] (indefinite) { INTEGER 1 }, INTEGER 2 }
        $der = hex2bin('300aa0800201010000020102');
        $sequence = Sequence::fromDER($der);

        static::assertCount(2, $sequence);
        static::assertSame(1, $sequence->at(0)->asTagged()->asExplicit()->asInteger()->intNumber());
        static::assertSame(2, $sequence->at(1)->asInteger()->intNumber());
    }

    #[Test]
    public function aDefiniteLengthStructureIsStillDecoded(): void
    {
        $sequence = Sequence::fromDER(hex2bin('30070201014000c100'));

        static::assertCount(3, $sequence);
        static::assertInstanceOf(Integer::class, $sequence->at(0)->asElement());
        static::assertInstanceOf(ApplicationType::class, $sequence->at(1)->asElement());
        static::assertInstanceOf(PrivateType::class, $sequence->at(2)->asElement());
        static::assertCount(3, $sequence->elements());
    }
}
