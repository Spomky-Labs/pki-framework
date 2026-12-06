<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1;

use function base64_encode;
use function chr;
use function chunk_split;
use const E_USER_DEPRECATED;
use InvalidArgumentException;
use function mb_strlen;
use const PHP_INT_MAX;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use function sprintf;
use function str_repeat;

/**
 * Decoding builds the whole tree before any template looks at it, a few hundred bytes of memory per element. A flat
 * SEQUENCE of 440 KB of `80 00` ended the request with a fatal error under a 128M memory limit, out of reach of the
 * caller. A budget on the number of elements one call decodes turns it into a DecodeException.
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
    public function aCallWithinTheDefaultIsDecodedWithoutNotice(): void
    {
        [$sequence, $notices] = self::decode(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS - 1));

        static::assertCount(Element::DEFAULT_MAX_ELEMENTS - 1, $sequence);
        static::assertSame([], $notices);
    }

    #[Test]
    public function aCallBeyondTheDefaultIsDecodedWithOneNotice(): void
    {
        [$sequence, $notices] = self::decode(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS));

        static::assertCount(Element::DEFAULT_MAX_ELEMENTS, $sequence);
        static::assertSame([self::notice()], $notices);
    }

    #[Test]
    public function aChosenLimitReplacesTheNotice(): void
    {
        Element::setMaxElements(PHP_INT_MAX);
        [$sequence, $notices] = self::decode(self::flatSequence(Element::DEFAULT_MAX_ELEMENTS + 1));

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
    public function eachCallHasABudgetOfItsOwn(): void
    {
        Element::setMaxElements(10);
        for ($i = 0; $i < 3; ++$i) {
            static::assertCount(9, Element::fromDER(self::flatSequence(9)));
        }
    }

    /**
     * A refused call must not leave its count to the next one.
     */
    #[Test]
    public function theCountIsRestartedAfterFailure(): void
    {
        Element::setMaxElements(10);
        for ($i = 0; $i < 3; ++$i) {
            try {
                Element::fromDER(self::flatSequence(100));
                static::fail('A call beyond the budget should have been refused.');
            } catch (DecodeException) {
            }
        }
        static::assertCount(9, Element::fromDER(self::flatSequence(9)));
    }

    /**
     * The content of an implicitly tagged element is only decoded when the template asks for it, with a budget of
     * its own: one element for the implicit SEQUENCE, one for each of its elements.
     */
    #[Test]
    public function theContentOfAnImplicitlyTaggedElementHasABudget(): void
    {
        $der = "\x30\x2a\xa0\x28" . str_repeat("\x05\x00", 20);
        Element::setMaxElements(21);
        $tagged = Element::fromDER($der)->asUnspecified()->asSequence()->getTagged(0);
        static::assertCount(20, $tagged->asImplicit(Element::TYPE_SEQUENCE)->asSequence());

        Element::setMaxElements(20);
        $tagged = Element::fromDER($der)->asUnspecified()->asSequence()->getTagged(0);
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 20 elements exceeded while decoding.');
        $tagged->asImplicit(Element::TYPE_SEQUENCE);
    }

    #[Test]
    public function theContentOfAnExplicitlyTaggedElementHasABudget(): void
    {
        $der = "\x30\x2c\xa0\x2a\x30\x28" . str_repeat("\x05\x00", 20);
        Element::setMaxElements(21);
        $tagged = Element::fromDER($der)->asUnspecified()->asSequence()->getTagged(0);
        static::assertCount(20, $tagged->asExplicit()->asSequence());

        Element::setMaxElements(20);
        $tagged = Element::fromDER($der)->asUnspecified()->asSequence()->getTagged(0);
        $this->expectException(DecodeException::class);
        $tagged->asExplicit();
    }

    /**
     * @return iterable<string, array{callable(string): mixed}>
     */
    public static function entryPoints(): iterable
    {
        yield 'Element::fromDER()' => [
            static fn (string $der) => Element::fromDER($der),
        ];
        yield 'Certificate::fromDER()' => [
            Certificate::fromDER(...),
        ];
        yield 'Certificate::fromPEM()' => [
            static fn (string $der) => Certificate::fromPEM(PEM::fromString(self::pem('CERTIFICATE', $der))),
        ];
        yield 'CertificationRequest::fromPEM()' => [
            static fn (string $der) => CertificationRequest::fromPEM(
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
    public function nullRestoresTheDefault(): void
    {
        Element::setMaxElements(10);
        Element::setMaxElements(null);

        static::assertNull(Element::maxElements());
        static::assertCount(100, Element::fromDER(self::flatSequence(100)));
    }

    /**
     * @return array{Sequence, list<string>}
     */
    private static function decode(string $der): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $sequence = Sequence::fromDER($der);
        } finally {
            restore_error_handler();
        }

        return [$sequence, $notices];
    }

    private static function notice(): string
    {
        return sprintf(
            'Decoding more than %d elements in one call is deprecated and will be refused by default in 2.0.0. '
            . 'Cap the size of the input, or call Element::setMaxElements() to choose the limit.',
            Element::DEFAULT_MAX_ELEMENTS
        );
    }

    /**
     * A SEQUENCE of NULL elements: one element for the SEQUENCE, one for each NULL.
     */
    private static function flatSequence(int $count): string
    {
        $content = str_repeat("\x05\x00", $count);
        $length = mb_strlen($content, '8bit');
        if ($length < 0x80) {
            return "\x30" . chr($length) . $content;
        }
        $octets = '';
        for (; $length > 0; $length >>= 8) {
            $octets = chr($length & 0xFF) . $octets;
        }
        return "\x30" . chr(0x80 | mb_strlen($octets, '8bit')) . $octets . $content;
    }

    private static function pem(string $label, string $der): string
    {
        return "-----BEGIN {$label}-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END {$label}-----\n";
    }
}
