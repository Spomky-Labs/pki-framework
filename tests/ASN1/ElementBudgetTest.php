<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1;

use function array_fill;
use function base64_encode;
use function chr;
use function chunk_split;
use function count;
use const E_USER_DEPRECATED;
use function gc_collect_cycles;
use InvalidArgumentException;
use LogicException;
use function mb_strlen;
use const PHP_INT_MAX;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function preg_replace_callback;
use ReflectionProperty;
use function restore_error_handler;
use function serialize;
use function set_error_handler;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Exception\TooManyElementsException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ContextSpecificType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\DERTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\TaggedType;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\ASN1\Util\ElementBudget;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use function sprintf;
use function str_repeat;
use function str_replace;
use function unserialize;
use WeakReference;

/**
 * Decoding builds the whole tree before any template looks at it, a few hundred bytes of memory per element. A flat
 * SEQUENCE of 440 KB of `80 00` ended the request with a fatal error under a 128M memory limit, out of reach of the
 * caller. A budget on the number of elements decoded from one input turns it into a DecodeException. The content of
 * a tagged element is only decoded when the template asks for it: it is charged to the input the element comes from,
 * so that spreading the elements over many tagged elements does not escape the budget.
 *
 * @internal
 */
final class ElementBudgetTest extends TestCase
{
    protected function tearDown(): void
    {
        parent::tearDown();
        Element::setMaxElements(null);
    }

    #[Test]
    public function noLimitIsChosenByDefault(): void
    {
        static::assertNull(Element::maxElements());
    }

    #[Test]
    public function anInputWithinTheDefaultIsDecodedWithoutNotice(): void
    {
        [$sequence, $notices] = self::collectNotices(
            static fn (): Sequence => Sequence::fromDER(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS - 1))
        );

        static::assertCount(Element::DEFAULT_MAX_ELEMENTS - 1, $sequence);
        static::assertSame([], $notices);
    }

    #[Test]
    public function anInputBeyondTheDefaultIsDecodedWithOneNotice(): void
    {
        [$sequence, $notices] = self::collectNotices(
            static fn (): Sequence => Sequence::fromDER(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS))
        );

        static::assertCount(Element::DEFAULT_MAX_ELEMENTS, $sequence);
        static::assertSame([self::notice()], $notices);
    }

    #[Test]
    public function aChosenLimitReplacesTheNotice(): void
    {
        Element::setMaxElements(PHP_INT_MAX);
        [$sequence, $notices] = self::collectNotices(
            static fn (): Sequence => Sequence::fromDER(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS + 1))
        );

        static::assertCount(Element::DEFAULT_MAX_ELEMENTS + 1, $sequence);
        static::assertSame([], $notices);
    }

    #[Test]
    public function maxElementsIsConfigurable(): void
    {
        Element::setMaxElements(10);
        static::assertSame(10, Element::maxElements());
        static::assertCount(9, Element::fromDER(self::flatSequence(9)));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 10 elements exceeded while decoding.');
        Element::fromDER(self::flatSequence(10));
    }

    #[Test]
    public function nestedElementsCount(): void
    {
        Element::setMaxElements(3);
        static::assertTrue(Element::fromDER("\x30\x04\x30\x02\x05\x00")->isType(Element::TYPE_SEQUENCE));

        $this->expectException(DecodeException::class);
        Element::fromDER("\x30\x06\x30\x04\x30\x02\x05\x00");
    }

    #[Test]
    public function theEndOfContentsMarkerCounts(): void
    {
        Element::setMaxElements(3);
        static::assertCount(1, Element::fromDER("\x30\x80\x05\x00\x00\x00"));

        $this->expectException(DecodeException::class);
        Element::fromDER("\x30\x80\x05\x00\x05\x00\x00\x00");
    }

    #[Test]
    public function theContentWalkedPastByAnIndefiniteLengthTaggedElementCounts(): void
    {
        Element::setMaxElements(4);
        static::assertCount(1, Element::fromDER("\x30\x80\xa0\x80\x00\x00\x00\x00"));

        $this->expectException(DecodeException::class);
        Element::fromDER("\x30\x80\xa0\x80\x05\x00\x00\x00\x00\x00");
    }

    #[Test]
    public function eachInputHasABudgetOfItsOwn(): void
    {
        Element::setMaxElements(10);
        for ($i = 0; $i < 3; ++$i) {
            static::assertCount(9, Element::fromDER(self::flatSequence(9)));
        }
    }

    /**
     * A refused input must not leave its count to the next one.
     */
    #[Test]
    public function theCountIsRestartedAfterFailure(): void
    {
        Element::setMaxElements(10);
        for ($i = 0; $i < 3; ++$i) {
            try {
                Element::fromDER(self::flatSequence(100));
                static::fail('An input beyond the budget should have been refused.');
            } catch (DecodeException) {
            }
            static::assertNull(ElementBudget::current());
        }
        static::assertCount(9, Element::fromDER(self::flatSequence(9)));
    }

    /**
     * The SEQUENCE and the tagged element are decoded with the input, the implicit SEQUENCE and its 20 elements
     * when the template asks for them: 23 elements.
     */
    #[Test]
    public function theContentOfAnImplicitlyTaggedElementIsChargedToItsInput(): void
    {
        $der = self::tlv(0x30, self::tlv(0xA0, str_repeat("\x05\x00", 20)));
        Element::setMaxElements(23);
        static::assertCount(20, self::firstTagged($der)->asImplicit(Element::TYPE_SEQUENCE)->asSequence());

        Element::setMaxElements(22);
        $tagged = self::firstTagged($der);
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessageMatches('/^Maximum allowed number of 22 elements exceeded while decoding\.$/');
        $tagged->asImplicit(Element::TYPE_SEQUENCE);
    }

    #[Test]
    public function theContentOfAnExplicitlyTaggedElementIsChargedToItsInput(): void
    {
        $der = self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, str_repeat("\x05\x00", 20))));
        Element::setMaxElements(23);
        static::assertCount(20, self::firstTagged($der)->asExplicit()->asSequence());

        Element::setMaxElements(22);
        $tagged = self::firstTagged($der);
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 22 elements exceeded while decoding.');
        $tagged->asExplicit();
    }

    /**
     * Two tagged contents of 21 elements each and the 3 elements of the input: reading the first one again and again
     * charges nothing more to the input, so the second one is still within its limit.
     */
    #[Test]
    public function onlyTheFirstDecodingOfAContentIsChargedToItsInput(): void
    {
        $content = str_repeat("\x05\x00", 20);
        $seq = Sequence::fromDER(self::tlv(0x30, self::tlv(0xA0, $content) . self::tlv(0xA1, $content)));
        Element::setMaxElements(3 + 2 * 21);
        $seq = Sequence::fromDER($seq->toDER());
        for ($i = 0; $i < 100; ++$i) {
            static::assertCount(20, $seq->getTagged(0)->asImplicit(Element::TYPE_SEQUENCE)->asSequence());
        }

        static::assertCount(20, $seq->getTagged(1)->asImplicit(Element::TYPE_SEQUENCE)->asSequence());
        static::assertNull(ElementBudget::current());
    }

    /**
     * Content decoded again is a new input: it has a budget of its own, against the limit in force at that time.
     */
    #[Test]
    public function aContentDecodedAgainHasABudgetOfItsOwn(): void
    {
        $tagged = self::firstTagged(self::tlv(0x30, self::tlv(0xA0, str_repeat("\x05\x00", 20))));
        static::assertCount(20, $tagged->asImplicit(Element::TYPE_SEQUENCE)->asSequence());
        Element::setMaxElements(21);
        static::assertCount(20, $tagged->asImplicit(Element::TYPE_SEQUENCE)->asSequence());

        Element::setMaxElements(20);
        $this->expectException(TooManyElementsException::class);
        $this->expectExceptionMessage('Maximum allowed number of 20 elements exceeded while decoding.');
        $tagged->asImplicit(Element::TYPE_SEQUENCE);
    }

    /**
     * Reading a kept element again and again, as a long running process may, never adds up to a notice.
     */
    #[Test]
    public function aContentDecodedAgainAndAgainTriggersNoNotice(): void
    {
        $tagged = self::firstTagged(self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, "\x05\x00"))));
        [$decoded, $notices] = self::collectNotices(static function () use ($tagged): int {
            $decoded = 0;
            for ($i = 0; $i <= Element::DEFAULT_MAX_ELEMENTS / 2; ++$i) {
                $decoded += count($tagged->asExplicit()->asSequence());
            }
            return $decoded;
        });

        static::assertSame(Element::DEFAULT_MAX_ELEMENTS / 2 + 1, $decoded);
        static::assertSame([], $notices);
    }

    /**
     * Holding a budget, or a budget of no input once its content has been decoded, does not keep tagged elements from
     * comparing equal to those made in code from the same data, property by property as == does.
     */
    #[Test]
    public function decodedAndCreatedTaggedElementsCompareEqual(): void
    {
        $der = self::tlv(0xA0, self::tlv(0x30, str_repeat("\x05\x00", 4)));
        $created = ContextSpecificType::create(
            Identifier::create(Identifier::CLASS_CONTEXT_SPECIFIC, Identifier::CONSTRUCTED, 0),
            $der,
            1,
            2,
            mb_strlen($der, '8bit') - 2,
            false
        );
        $read = Element::fromDER($der);
        static::assertInstanceOf(ContextSpecificType::class, $read);
        $read->explicit();

        static::assertEquals($created, Element::fromDER($der));
        static::assertEquals(Element::fromDER($der), $read);
    }

    /**
     * A tagged element serialized by an earlier version holds no budget: its content has a budget of its own.
     */
    #[Test]
    public function aTaggedElementSerializedByAnEarlierVersionCanBeRead(): void
    {
        $data = serialize(Element::fromDER(self::tlv(0xA0, self::tlv(0x30, "\x05\x00"))));
        $property = serialize("\0" . DERTaggedType::class . "\0budget") . serialize(ElementBudget::none());
        static::assertStringContainsString($property, $data);
        $data = preg_replace_callback(
            '/^(O:\d+:"[^"]+":)(\d+)/',
            static fn (array $match): string => $match[1] . ((int) $match[2] - 1),
            str_replace($property, '', $data)
        );
        Element::setMaxElements(3);
        $implicit = unserialize((string) $data);
        static::assertInstanceOf(ContextSpecificType::class, $implicit);
        static::assertCount(1, $implicit->implicit(Element::TYPE_SEQUENCE)->asSequence());
        $explicit = unserialize((string) $data);
        static::assertInstanceOf(ContextSpecificType::class, $explicit);
        static::assertCount(1, $explicit->explicit()->asSequence());
        static::assertNull(ElementBudget::current());

        Element::setMaxElements(1);
        $refused = unserialize((string) $data);
        static::assertInstanceOf(ContextSpecificType::class, $refused);
        $this->expectException(TooManyElementsException::class);
        $refused->explicit();
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function orders(): iterable
    {
        yield 'implicit first' => [true];
        yield 'explicit first' => [false];
    }

    /**
     * Three elements with the input, eleven for each tagged content: the one decoded last goes beyond 24.
     */
    #[Test]
    #[DataProvider('orders')]
    public function theBudgetDoesNotDependOnTheOrderOfTheDecodings(bool $implicitFirst): void
    {
        $der = self::tlv(
            0x30,
            self::tlv(0xA0, str_repeat("\x05\x00", 10)) . self::tlv(0xA1, self::tlv(0x30, str_repeat("\x05\x00", 10)))
        );
        $decodings = [
            static fn (Sequence $seq): UnspecifiedType => $seq->getTagged(0)
                ->asImplicit(Element::TYPE_SEQUENCE),
            static fn (Sequence $seq): UnspecifiedType => $seq->getTagged(1)
                ->asExplicit(),
        ];
        [$first, $last] = $implicitFirst ? $decodings : [$decodings[1], $decodings[0]];

        Element::setMaxElements(25);
        $seq = Sequence::fromDER($der);
        $first($seq);
        $last($seq);

        Element::setMaxElements(24);
        $seq = Sequence::fromDER($der);
        $first($seq);
        $this->expectException(DecodeException::class);
        $last($seq);
    }

    /**
     * The tagged element found in the content of another one comes from the same input.
     */
    #[Test]
    public function nestedTaggedElementsAreChargedToTheSameInput(): void
    {
        $explicit = self::tlv(0x30, self::tlv(0xA0, self::tlv(0xA1, self::tlv(0x30, str_repeat("\x05\x00", 10)))));
        $implicit = self::tlv(0x30, self::tlv(0xA0, self::tlv(0xA1, str_repeat("\x05\x00", 10))));
        $decodeExplicit = static fn (): UnspecifiedType => self::firstTagged($explicit)->asExplicit()
            ->asTagged()
            ->asExplicit();
        $decodeImplicit = static fn (): UnspecifiedType => self::firstTagged($implicit)->asImplicit(Element::TYPE_SEQUENCE)
            ->asSequence()
            ->getTagged(1)
            ->asImplicit(Element::TYPE_SEQUENCE);

        Element::setMaxElements(14);
        static::assertCount(10, $decodeExplicit()->asSequence());
        Element::setMaxElements(15);
        static::assertCount(10, $decodeImplicit()->asSequence());

        Element::setMaxElements(14);
        try {
            $decodeImplicit();
            static::fail('The nested implicit content should have been refused.');
        } catch (DecodeException) {
        }
        Element::setMaxElements(13);
        $this->expectException(DecodeException::class);
        $decodeExplicit();
    }

    /**
     * @return iterable<string, array{int, int, int}>
     */
    public static function spreadInputs(): iterable
    {
        yield '30 contents of 100 elements, limit 1000' => [30, 99, 1000];
        yield '12 contents of 1000 elements, limit 10000' => [12, 999, 10000];
        yield '3 contents of 400 elements, limit 1000' => [3, 399, 1000];
    }

    /**
     * The shape of the review: each tagged content is under the limit, all of them together are not.
     */
    #[Test]
    #[DataProvider('spreadInputs')]
    public function elementsSpreadOverTaggedContentsAreChargedToTheInput(int $count, int $size, int $limit): void
    {
        $der = self::tlv(0x30, str_repeat(self::tlv(0xA0, self::tlv(0x30, str_repeat("\x80\x00", $size))), $count));
        Element::setMaxElements($limit);
        $seq = Sequence::fromDER($der);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(
            sprintf('Maximum allowed number of %d elements exceeded while decoding.', $limit)
        );
        foreach ($seq->elements() as $element) {
            $element->asTagged()
                ->asExplicit();
        }
    }

    /**
     * Each tagged content is under the default, all of them together are not.
     */
    #[Test]
    public function elementsSpreadOverTaggedContentsTriggerOneNotice(): void
    {
        $der = self::tlv(0x30, str_repeat(self::tlv(0xA0, self::tlv(0x30, str_repeat("\x80\x00", 9999))), 11));
        [$decoded, $notices] = self::collectNotices(static function () use ($der): int {
            $decoded = 0;
            foreach (Sequence::fromDER($der)->elements() as $element) {
                $decoded += count($element->asTagged()->asExplicit()->asSequence());
            }
            return $decoded;
        });

        static::assertSame(11 * 9999, $decoded);
        static::assertSame([self::notice()], $notices);
    }

    #[Test]
    public function theLimitInForceWhenTheInputIsDecodedHolds(): void
    {
        $der = self::tlv(0x30, self::tlv(0xA0, str_repeat("\x05\x00", 20)));
        Element::setMaxElements(null);
        $unlimited = self::firstTagged($der);
        Element::setMaxElements(22);
        $limited = self::firstTagged($der);
        Element::setMaxElements(null);

        static::assertCount(20, $unlimited->asImplicit(Element::TYPE_SEQUENCE)->asSequence());
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 22 elements exceeded while decoding.');
        $limited->asImplicit(Element::TYPE_SEQUENCE);
    }

    /**
     * @return iterable<string, array{callable(): mixed, null|int}>
     */
    public static function failures(): iterable
    {
        $implicit = self::tlv(0x30, self::tlv(0xA0, str_repeat("\x05\x00", 20)));
        $explicit = self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, str_repeat("\x05\x00", 20))));
        yield 'budget exceeded by the input' => [
            static fn (): Element => Element::fromDER(self::flatSequence(30)),
            21,
        ];
        yield 'budget exceeded by an explicit content' => [
            static fn (): UnspecifiedType => self::firstTagged($explicit)->asExplicit(),
            21,
        ];
        yield 'budget exceeded by an implicit content' => [
            static fn (): UnspecifiedType => self::firstTagged($implicit)->asImplicit(Element::TYPE_SEQUENCE),
            21,
        ];
        yield 'malformed implicit content' => [
            static fn (): UnspecifiedType => self::firstTagged(self::tlv(0x30, "\x80\x01\x05"))->asImplicit(Element::TYPE_NULL),
            21,
        ];
        yield 'malformed explicit content' => [
            static fn (): UnspecifiedType => self::firstTagged(self::tlv(0x30, "\xa0\x03\x30\x05\x05"))->asExplicit(),
            21,
        ];
        yield 'a deprecation handler that throws, in the input' => [
            static fn () => self::throwingHandler(
                static fn (): Element => Element::fromDER(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS))
            ),
            null,
        ];
        yield 'a deprecation handler that throws, in an explicit content' => [
            static fn () => self::throwingHandler(
                static fn (): UnspecifiedType => self::firstTagged(
                    self::tlv(0x30, self::tlv(0xA0, self::flatSequence(Element::DEFAULT_MAX_ELEMENTS)))
                )->asExplicit()
            ),
            null,
        ];
        yield 'a deprecation handler that throws, in an implicit content' => [
            static fn () => self::throwingHandler(
                static fn (): UnspecifiedType => self::firstTagged(
                    self::tlv(0x30, self::tlv(0xA0, str_repeat("\x05\x00", Element::DEFAULT_MAX_ELEMENTS)))
                )->asImplicit(Element::TYPE_SEQUENCE)
            ),
            null,
        ];
    }

    /**
     * After any failure, no budget is left in force and the next input has its whole budget.
     */
    #[Test]
    #[DataProvider('failures')]
    public function noBudgetIsLeftInForceAfterAFailure(callable $decode, ?int $limit): void
    {
        Element::setMaxElements($limit);
        $failed = false;
        try {
            $decode();
        } catch (DecodeException) {
            $failed = true;
        }

        static::assertTrue($failed);
        static::assertNull(ElementBudget::current());
        Element::setMaxElements(21);
        static::assertCount(20, Element::fromDER(self::flatSequence(20)));
    }

    #[Test]
    public function aDeferredDecodingPutsBackTheBudgetItReplaced(): void
    {
        $tagged = self::firstTagged(self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, "\x05\x00"))));
        $previous = ElementBudget::enter();
        $inForce = ElementBudget::current();
        try {
            $tagged->asExplicit();
            static::assertSame($inForce, ElementBudget::current());
            try {
                $tagged->asImplicit(Element::TYPE_NULL);
            } catch (DecodeException) {
            }
            static::assertSame($inForce, ElementBudget::current());
        } finally {
            ElementBudget::leave($previous);
        }
        static::assertNull(ElementBudget::current());
    }

    /**
     * Wrappers built in code hold their element and decode nothing.
     */
    #[Test]
    public function elementsBuiltInCodeAreNotCharged(): void
    {
        Element::setMaxElements(23);
        $tagged = self::firstTagged(self::tlv(0x30, self::tlv(0xA0, str_repeat("\x05\x00", 20))));
        $sequence = Sequence::create(...array_fill(0, 30, NullType::create()));
        for ($i = 0; $i < 3; ++$i) {
            ExplicitlyTaggedType::create(0, $sequence)->explicit();
            ImplicitlyTaggedType::create(0, $sequence)->implicit(Element::TYPE_SEQUENCE);
        }

        static::assertCount(20, $tagged->asImplicit(Element::TYPE_SEQUENCE)->asSequence());
    }

    /**
     * A tagged element made with create() is not decoded from an input: each decoding of its content has a budget of
     * its own, and charges nothing to the input decoded at the same time.
     */
    #[Test]
    public function aTaggedElementCreatedInCodeHasABudgetForEachDecoding(): void
    {
        Element::setMaxElements(5);
        $input = self::firstTagged(self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, str_repeat("\x05\x00", 2)))));
        $created = self::createdTagged();
        for ($i = 0; $i < 3; ++$i) {
            static::assertCount(4, $created->explicit()->asSequence());
        }

        static::assertCount(2, $input->asExplicit()->asSequence());
    }

    /**
     * A tagged element made with create() while an input is being decoded, as a deprecation handler could, does not
     * take the budget of that input.
     */
    #[Test]
    public function aTaggedElementCreatedDuringADecodingDoesNotTakeItsBudget(): void
    {
        Element::setMaxElements(5);
        $previous = ElementBudget::enter();
        try {
            for ($i = 0; $i < 5; ++$i) {
                ElementBudget::charge();
            }
            $created = self::createdTagged();
        } finally {
            ElementBudget::leave($previous);
        }

        static::assertCount(4, $created->explicit()->asSequence());
    }

    /**
     * The content of a tagged element made with create() and decoded while an input is being decoded is not charged
     * to that input.
     */
    #[Test]
    public function aTaggedElementCreatedInCodeIsNotChargedToTheBudgetInForce(): void
    {
        Element::setMaxElements(5);
        $created = self::createdTagged();
        $counts = ElementBudget::share(static function () use ($created): array {
            $counts = [];
            for ($i = 0; $i < 3; ++$i) {
                $counts[] = count($created->explicit()->asSequence());
            }
            $counts[] = count(Element::fromDER(self::flatSequence(4)));
            return $counts;
        });

        static::assertSame([4, 4, 4, 4], $counts);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function interruptions(): iterable
    {
        yield 'a tagged element made in code' => ['created'];
        yield 'the first decoding of a tagged content of another input' => ['other input'];
        yield 'a nested decoding of the same input' => ['nested'];
    }

    /**
     * Four elements of the input, then the decoding of a content with a budget of its own, or a nested decoding of the
     * same input: the count of the input carries on from four, and the two elements that follow go beyond five.
     */
    #[Test]
    #[DataProvider('interruptions')]
    public function theCountOfAnInputCarriesOnAfterAnotherDecoding(string $interruption): void
    {
        $other = self::firstTagged(self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, "\x05\x00"))));
        $created = self::createdTagged();
        Element::setMaxElements(5);
        $refused = ElementBudget::share(static function () use ($interruption, $other, $created): bool {
            Element::fromDER(self::flatSequence(3));
            if ($interruption === 'created') {
                $created->explicit();
            } elseif ($interruption === 'other input') {
                $other->asExplicit();
            } else {
                ElementBudget::share(static fn (): int => 0);
            }
            try {
                Element::fromDER(self::flatSequence(1));
            } catch (TooManyElementsException) {
                return true;
            }
            return false;
        });

        static::assertTrue($refused);
        static::assertNull(ElementBudget::current());
    }

    /**
     * A tagged element unserialized before its content is read holds a budget of no input: its content has a budget of
     * its own, against the limit in force.
     */
    #[Test]
    public function anUnreadTaggedElementUnserializedHasABudgetOfItsOwn(): void
    {
        $data = serialize(Element::fromDER(self::tlv(0xA0, self::tlv(0x30, "\x05\x00"))));
        Element::setMaxElements(2);
        $unserialized = unserialize($data);
        static::assertInstanceOf(ContextSpecificType::class, $unserialized);
        static::assertCount(1, $unserialized->explicit()->asSequence());

        Element::setMaxElements(1);
        $refused = unserialize($data);
        static::assertInstanceOf(ContextSpecificType::class, $refused);
        $this->expectException(TooManyElementsException::class);
        $refused->explicit();
    }

    /**
     * A nesting refused within a decoding, and caught there, leaves the budget of the decoding in force.
     */
    #[Test]
    public function aNestingRefusedDuringADecodingKeepsItsBudgetInForce(): void
    {
        Element::setMaxNestingDepth(1);
        try {
            [$refused, $kept] = ElementBudget::share(static function (): array {
                $budget = ElementBudget::current();
                $refused = false;
                try {
                    Element::fromDER(self::flatSequence(1));
                } catch (DecodeException) {
                    $refused = true;
                }
                return [$refused, ElementBudget::current() === $budget];
            });
        } finally {
            Element::setMaxNestingDepth(Element::DEFAULT_MAX_NESTING_DEPTH);
        }

        static::assertTrue($refused);
        static::assertTrue($kept);
        static::assertNull(ElementBudget::current());
    }

    /**
     * Only the tagged elements of an input whose content has not been decoded hold its budget: it goes away once they
     * are read or gone.
     */
    #[Test]
    public function theBudgetOfAnInputGoesAwayWithItsUnreadElements(): void
    {
        $budget = new ReflectionProperty(DERTaggedType::class, 'budget');
        $der = self::tlv(0x30, str_repeat(self::tlv(0xA0, self::tlv(0x30, "\x05\x00")), 2));
        $seq = Sequence::fromDER($der);
        static::assertNull(ElementBudget::current());
        $reference = WeakReference::create($budget->getValue($seq->at(0)->asElement()));
        static::assertNotSame(ElementBudget::none(), $reference->get());

        $seq->at(0)
            ->asTagged()
            ->asExplicit();
        static::assertSame(ElementBudget::none(), $budget->getValue($seq->at(0)->asElement()));
        static::assertNotNull($reference->get());
        $seq->at(1)
            ->asTagged()
            ->asExplicit();
        gc_collect_cycles();
        static::assertNull($reference->get());

        $seq = Sequence::fromDER($der);
        $reference = WeakReference::create($budget->getValue($seq->at(0)->asElement()));
        unset($seq);
        gc_collect_cycles();
        static::assertNull($reference->get());
    }

    /**
     * @return iterable<string, array{callable(string): mixed}>
     */
    public static function entryPoints(): iterable
    {
        yield 'Element::fromDER()' => [
            static fn (string $der): Element => Element::fromDER($der),
        ];
        yield 'Certificate::fromDER()' => [Certificate::fromDER(...)];
        yield 'Certificate::fromPEM()' => [
            static fn (string $der): Certificate => Certificate::fromPEM(PEM::fromString(self::pem('CERTIFICATE', $der))),
        ];
        yield 'CertificationRequest::fromPEM()' => [
            static fn (string $der): CertificationRequest => CertificationRequest::fromPEM(
                PEM::fromString(self::pem('CERTIFICATE REQUEST', $der))
            ),
        ];
    }

    /**
     * The shape of the report: a flat SEQUENCE of empty context specific elements.
     */
    #[Test]
    #[DataProvider('entryPoints')]
    public function anOversizedTreeIsADecodeException(callable $decode): void
    {
        $count = 65533;
        $der = "\x30\x83" . chr(0x01) . chr(0xFF) . chr(0xFA) . str_repeat("\x80\x00", $count);
        static::assertSame(2 * $count + 5, mb_strlen($der, '8bit'));
        Element::setMaxElements(1000);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 1000 elements exceeded while decoding.');
        $decode($der);
    }

    #[Test]
    public function maxElementsMustBePositive(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Maximum number of elements must be at least 1.');
        Element::setMaxElements(0);
    }

    #[Test]
    public function aLimitOfOneDecodesASingleElement(): void
    {
        Element::setMaxElements(1);
        static::assertInstanceOf(NullType::class, Element::fromDER("\x05\x00"));

        $this->expectException(DecodeException::class);
        Element::fromDER(self::flatSequence(1));
    }

    #[Test]
    public function nullRestoresTheDefault(): void
    {
        Element::setMaxElements(10);
        Element::setMaxElements(null);

        static::assertNull(Element::maxElements());
        static::assertCount(100, Element::fromDER(self::flatSequence(100)));
    }

    /**
     * @template T
     *
     * @param callable(): T $decode
     *
     * @return array{T, list<string>}
     */
    private static function collectNotices(callable $decode): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $decode();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function throwingHandler(callable $decode): mixed
    {
        set_error_handler(static function (): never {
            throw new LogicException('Deprecations are errors here.');
        }, E_USER_DEPRECATED);

        try {
            return $decode();
        } finally {
            restore_error_handler();
        }
    }

    private static function notice(): string
    {
        return sprintf(
            'Decoding more than %d elements from one input is deprecated and will be refused by default in 2.0.0. '
            . 'Cap the size of the input, or call Element::setMaxElements() to choose the limit.',
            Element::DEFAULT_MAX_ELEMENTS
        );
    }

    private static function firstTagged(string $der): TaggedType
    {
        return Sequence::fromDER($der)->at(0)->asTagged();
    }

    /**
     * `[0] { SEQUENCE { NULL, NULL, NULL, NULL } }` made with create(), as no decoder would.
     */
    private static function createdTagged(): DERTaggedType
    {
        $der = self::tlv(0xA0, self::tlv(0x30, str_repeat("\x05\x00", 4)));
        return DERTaggedType::create(
            Identifier::create(Identifier::CLASS_CONTEXT_SPECIFIC, Identifier::CONSTRUCTED, 0),
            $der,
            1,
            2,
            mb_strlen($der, '8bit') - 2,
            false
        );
    }

    /**
     * A SEQUENCE of NULL elements: one element for the SEQUENCE, one for each NULL.
     */
    private static function flatSequence(int $count): string
    {
        return self::tlv(0x30, str_repeat("\x05\x00", $count));
    }

    private static function tlv(int $tag, string $content): string
    {
        $length = mb_strlen($content, '8bit');
        if ($length < 0x80) {
            return chr($tag) . chr($length) . $content;
        }
        $octets = '';
        for (; $length > 0; $length >>= 8) {
            $octets = chr($length & 0xFF) . $octets;
        }
        return chr($tag) . chr(0x80 | mb_strlen($octets, '8bit')) . $octets . $content;
    }

    private static function pem(string $label, string $der): string
    {
        return "-----BEGIN {$label}-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END {$label}-----\n";
    }
}
