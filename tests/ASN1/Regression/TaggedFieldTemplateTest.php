<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use UnexpectedValueException;

/**
 * The lookups of tagged fields are documented as context specific, yet they matched an APPLICATION or PRIVATE
 * element carrying the same tag number, so `[PRIVATE 0]` was read as a version and `[APPLICATION 1]` as the
 * excluded subtrees of a name constraint. Explicit tagging wraps exactly one element, yet the decoder read the first
 * one and ignored whatever followed it inside the tag. Templates whose fields are all OPTIONAL and tagged also need a
 * way to refuse an element they do not define, a field given twice or fields out of order.
 *
 * @internal
 */
final class TaggedFieldTemplateTest extends TestCase
{
    #[Test]
    public function hasTaggedOnlySeesContextSpecificElements(): void
    {
        // [APPLICATION 0] NULL, [PRIVATE 1] NULL
        $seq = Sequence::fromDER("\x30\x04\x40\x00\xc1\x00");

        static::assertFalse($seq->hasTagged(0));
        static::assertFalse($seq->hasTagged(1));
    }

    #[Test]
    public function getTaggedReturnsTheContextSpecificElementNextToAnotherClass(): void
    {
        // [1] INTEGER 1, [APPLICATION 1] INTEGER 2: the lookup used to keep the last one
        $seq = Sequence::fromDER("\x30\x06\x81\x01\x01\x41\x01\x02");

        static::assertSame(1, $seq->getTagged(1)->asImplicit(Element::TYPE_INTEGER)->asInteger()->intNumber());
    }

    #[Test]
    public function contextSpecificLookupsStillWork(): void
    {
        $seq = Sequence::fromDER("\x30\x05\x80\x01\x05\x81\x00");
        static::assertTrue($seq->hasTagged(0));
        static::assertTrue($seq->hasTagged(1));
        static::assertSame(5, $seq->getTagged(0)->asImplicit(Element::TYPE_INTEGER)->asInteger()->intNumber());
    }

    #[Test]
    public function expectTaggedRefusesAPrivateElement(): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Context specific element expected, got PRIVATE');
        Element::fromDER("\xc2\x00")->expectTagged();
    }

    #[Test]
    public function expectTaggedRefusesAnApplicationElement(): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Context specific element expected, got APPLICATION');
        Element::fromDER("\x42\x00")->asUnspecified()->expectTagged(2);
    }

    #[Test]
    public function expectTaggedAcceptsAContextSpecificElement(): void
    {
        static::assertSame(2, Element::fromDER("\x82\x00")->expectTagged(2)->tag());
        static::assertSame(
            Identifier::CLASS_CONTEXT_SPECIFIC,
            ImplicitlyTaggedType::create(2, NullType::create())->expectTagged(2)->typeClass()
        );
    }

    #[Test]
    public function aRepeatedContextTagIsStillReported(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('X has more than one [0] element.');
        Sequence::fromDER("\x30\x04\x80\x00\x80\x00")->assertUniqueTaggedElements('X');
    }

    #[Test]
    public function anotherClassIsNotAContextTagDuplicate(): void
    {
        Sequence::fromDER("\x30\x04\x80\x00\xc0\x00")->assertUniqueTaggedElements('X');
        $this->addToAssertionCount(1);
    }

    #[Test]
    public function taggedFieldsInOrderAreAccepted(): void
    {
        // INTEGER 1, [0] NULL, [2] NULL
        $seq = Sequence::fromDER("\x30\x07\x02\x01\x01\x80\x00\x82\x00");
        $seq->assertTaggedFields('X', 1, 0, 1, 2);
        // nothing past the offset at all
        Sequence::fromDER("\x30\x03\x02\x01\x01")->assertTaggedFields('X', 1, 0, 1, 2);
        $this->addToAssertionCount(2);
    }

    #[Test]
    public function aRepeatedTaggedFieldIsRefused(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('X has an unexpected element at index 1.');
        Sequence::fromDER("\x30\x04\x81\x00\x81\x00")->assertTaggedFields('X', 0, 0, 1);
    }

    #[Test]
    public function taggedFieldsOutOfOrderAreRefused(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('X has an unexpected element at index 1.');
        Sequence::fromDER("\x30\x04\x81\x00\x80\x00")->assertTaggedFields('X', 0, 0, 1);
    }

    #[Test]
    public function aTagTheTemplateDoesNotDefineIsRefused(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('X has an unexpected element at index 0.');
        Sequence::fromDER("\x30\x02\x82\x00")->assertTaggedFields('X', 0, 0, 1);
    }

    #[Test]
    public function anotherClassIsRefusedAsATaggedField(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('X has an unexpected element at index 1.');
        Sequence::fromDER("\x30\x04\x80\x00\x41\x00")->assertTaggedFields('X', 0, 0, 1);
    }

    #[Test]
    public function anUntaggedElementIsRefusedAsATaggedField(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('X has an unexpected element at index 0.');
        Sequence::fromDER("\x30\x02\x05\x00")->assertTaggedFields('X', 0, 0, 1);
    }

    #[Test]
    public function explicitTaggingWithASecondElementIsRefused(): void
    {
        // [0] { INTEGER 1, INTEGER 2 }
        $tagged = Element::fromDER("\xa0\x06\x02\x01\x01\x02\x01\x02")->asUnspecified()->asTagged();
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Explicitly tagged element must hold exactly one element.');
        $tagged->asExplicit();
    }

    #[Test]
    public function explicitTaggingWithOneElementIsRead(): void
    {
        // [0] { INTEGER 1 }
        static::assertSame(
            1,
            Element::fromDER("\xa0\x03\x02\x01\x01")->asUnspecified()->asTagged()->asExplicit()->asInteger()->intNumber()
        );
        // [0] { INTEGER 1 } in the indefinite length form
        static::assertSame(
            1,
            Element::fromDER("\xa0\x80\x02\x01\x01\x00\x00")->asUnspecified()->asTagged()->asExplicit()->asInteger()->intNumber()
        );
        static::assertSame(
            1,
            Sequence::create(ImplicitlyTaggedType::create(0, Integer::create(1)))
                ->getTagged(0)
                ->asImplicit(Element::TYPE_INTEGER)
                ->asInteger()
                ->intNumber()
        );
    }

    #[Test]
    public function explicitTaggingWithASecondElementInTheIndefiniteFormIsRefused(): void
    {
        // [0] { INTEGER 1, INTEGER 2 } in the indefinite length form
        $tagged = Element::fromDER("\xa0\x80\x02\x01\x01\x02\x01\x02\x00\x00")->asUnspecified()->asTagged();
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Explicitly tagged element must hold exactly one element.');
        $tagged->asExplicit();
    }
}
