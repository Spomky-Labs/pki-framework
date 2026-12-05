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
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Real;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\TaggedType;

/**
 * The content of a tag is read in full, and only as what the tag says it holds.
 *
 * An explicit tag wraps exactly one element (X.690 sect. 8.14.2): it is constructed, and that element fills it.
 * explicit() used to decode the first element it found and to ignore the rest of the tag, so a second element was
 * invisible to this decoder while every other decoder saw it; it also read an element out of a primitive tag, and let
 * the inner element run past the end of the tag into the bytes that follow. An end-of-contents is not a value: it only
 * terminates an indefinite length, and was accepted as an ordinary element of a definite length structure.
 *
 * implicit() decodes the content as the type the caller names, which is decoding like any other, so a malformed
 * content is reported as a DecodeException there too.
 *
 * @internal
 */
final class TaggedContentTest extends TestCase
{
    /**
     * @return Iterator<string, array{string}>
     */
    public static function malformedExplicitTagProvider(): Iterator
    {
        yield 'two elements in a definite length tag' => ['a006020101020102'];
        yield 'two elements in an indefinite length tag' => ['a0800201010201020000'];
        yield 'a primitive tag' => ['8003020101'];
        yield 'an end-of-contents' => ['a0020000'];
        yield 'an end-of-contents in an indefinite length tag' => ['a08000000000'];
        yield 'trailing octets that are not an element' => ['a004020101ff'];
        yield 'an empty tag' => ['a000'];
        yield 'a [APPLICATION 1] holding two elements' => ['6106020101020102'];
    }

    #[Test]
    #[DataProvider('malformedExplicitTagProvider')]
    public function aMalformedExplicitTagIsRejected(string $hex): void
    {
        $tagged = Element::fromDER(hex2bin($hex));

        static::assertInstanceOf(TaggedType::class, $tagged);
        $this->expectException(DecodeException::class);
        $tagged->expectExplicit()
            ->explicit();
    }

    #[Test]
    public function anInnerElementDoesNotRunPastItsTag(): void
    {
        // SEQUENCE { [0] { 02 03 01 }, OCTET STRING ff }: the INTEGER inside [0] claims three octets, two of which
        // belong to the OCTET STRING that follows the tag
        $sequence = Sequence::fromDER(hex2bin('3008a0030203010401ff'));

        static::assertCount(2, $sequence);
        $this->expectException(DecodeException::class);
        $sequence->at(0)
            ->asTagged()
            ->asExplicit();
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function explicitTagProvider(): Iterator
    {
        yield 'definite length' => ['a00302012a', '42'];
        yield 'indefinite length' => ['a08002012a0000', '42'];
        yield 'a constructed [APPLICATION 1]' => ['610302012a', '42'];
        yield 'a constructed [PRIVATE 1]' => ['e10302012a', '42'];
        yield 'a long INTEGER' => ['a00a02080102030405060708', '72623859790382856'];
    }

    #[Test]
    #[DataProvider('explicitTagProvider')]
    public function anExplicitTagHoldingOneElementIsUnwrapped(string $hex, string $number): void
    {
        $der = hex2bin($hex);
        $tagged = Element::fromDER($der);

        static::assertSame($number, $tagged->expectExplicit()->explicit()->asInteger()->number());
        static::assertSame($der, $tagged->toDER());
    }

    #[Test]
    public function nestedExplicitTagsAreUnwrapped(): void
    {
        // [0] { [1] { SEQUENCE { INTEGER 1, NULL } } }
        $tagged = Element::fromDER(hex2bin('a009a10730050201010500'));

        $sequence = $tagged->expectExplicit()
            ->explicit()
            ->asTagged()
            ->asExplicit(1)
            ->asSequence();
        static::assertCount(2, $sequence);
        static::assertInstanceOf(NullType::class, $sequence->at(1)->asElement());
    }

    #[Test]
    public function anExplicitTagBuiltByTheLibraryRoundTrips(): void
    {
        $der = ExplicitlyTaggedType::create(3, Sequence::create(Integer::create(7)), Identifier::CLASS_CONTEXT_SPECIFIC)
            ->toDER();

        $decoded = Element::fromDER($der);

        static::assertSame(7, $decoded->expectExplicit(3)->explicit()->asSequence()->at(0)->asInteger()->intNumber());
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function malformedImplicitContentProvider(): Iterator
    {
        // the content decoders of these types signal a malformed content with exceptions of their own
        yield 'REAL with a decimal content that is not a number' => ['80020341', Element::TYPE_REAL];
        yield 'REAL with an exponent and no mantissa' => ['800483000101', Element::TYPE_REAL];
        yield 'a universal tag that has no implementation' => ['8000', Element::TYPE_EXTERNAL];
        yield 'INTEGER with no content' => ['8000', Element::TYPE_INTEGER];
        yield 'SEQUENCE from a primitive tag' => ['800100', Element::TYPE_SEQUENCE];
    }

    #[Test]
    #[DataProvider('malformedImplicitContentProvider')]
    public function aMalformedImplicitContentIsADecodeException(string $hex, int $tag): void
    {
        $tagged = Element::fromDER(hex2bin($hex));

        $this->expectException(DecodeException::class);
        $tagged->expectImplicit()
            ->implicit($tag);
    }

    /**
     * @return Iterator<string, array{string, int, string}>
     */
    public static function implicitContentProvider(): Iterator
    {
        yield 'INTEGER' => ['80012a', Element::TYPE_INTEGER, '42'];
        yield 'SEQUENCE, definite length' => ['a003020107', Element::TYPE_SEQUENCE, '1'];
        yield 'SEQUENCE, indefinite length' => ['a0800201070000', Element::TYPE_SEQUENCE, '1'];
        yield 'REAL, decimal' => ['800403314530', Element::TYPE_REAL, '1'];
    }

    #[Test]
    #[DataProvider('implicitContentProvider')]
    public function anImplicitContentIsDecodedAsTheNamedType(string $hex, int $tag, string $expected): void
    {
        $unwrapped = Element::fromDER(hex2bin($hex))->expectImplicit()
            ->implicit($tag);

        $actual = match ($tag) {
            Element::TYPE_INTEGER => $unwrapped->asInteger()
                ->number(),
            Element::TYPE_SEQUENCE => (string) $unwrapped->asSequence()
                ->count(),
            Element::TYPE_REAL => (string) $unwrapped->asReal()
                ->floatVal(),
        };
        static::assertSame($expected, $actual);
    }

    #[Test]
    public function anImplicitContentOfTheApplicationClassIsDecoded(): void
    {
        // [0] IMPLICIT [APPLICATION 1] IMPLICIT INTEGER
        $tagged = Element::fromDER(hex2bin('80012a'));

        $application = $tagged->expectImplicit()
            ->implicit(1, Identifier::CLASS_APPLICATION)
            ->asApplication();

        static::assertSame(42, $application->implicit(Element::TYPE_INTEGER)->asInteger()->intNumber());
    }

    #[Test]
    public function aRealInsideAnImplicitTagStillDecodes(): void
    {
        $real = Element::fromDER("\x80\x03\x80\x00\x05")->expectImplicit()
            ->implicit(Element::TYPE_REAL)
            ->asReal();

        static::assertInstanceOf(Real::class, $real);
        static::assertSame(5.0, $real->floatVal());
    }
}
