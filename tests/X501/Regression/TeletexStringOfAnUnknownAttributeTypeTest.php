<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use function chr;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\X501\ASN1\Name;
use function sprintf;
use function strlen;

/**
 * Name::toString() wrote a TeletexString held by an attribute type without a value class of its own (uid,
 * domainComponent, ...) as an escaped number sign, "uid=\#140272e9", which reads back as a UTF8String: the name read
 * back had another encoding, and a uid holding the UTF8String "#140272e9" was written the same. RFC 4514 section 2.4
 * writes a value whose LDAP-specific string encoding is not restricted to UTF-8 in the number sign form, "#" followed
 * by the hexadecimal form of its BER encoding, and section 5.2 recommends that form to the applications that need the
 * DER back. No erratum on RFC 4514 (73, 7229) changes this. The TeletexString is now written in that form, as it
 * already was for an attribute type that has a value class (commonName, ...).
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/231
 * @see https://www.rfc-editor.org/rfc/rfc4514#section-2.4
 * @see https://www.rfc-editor.org/rfc/rfc4514#section-5.2
 *
 * @internal
 */
final class TeletexStringOfAnUnknownAttributeTypeTest extends TestCase
{
    private const UID = '0.9.2342.19200300.100.1.1';

    private const DOMAIN_COMPONENT = '0.9.2342.19200300.100.1.25';

    private const SEEDS = 8;

    private const CASES_PER_SEED = 32;

    /**
     * The OID of the attribute type, the DER of a TeletexString value, and the string form of a name holding it.
     *
     * @return Iterator<string, array{string, string, string}>
     */
    public static function teletexValues(): Iterator
    {
        yield 'uid, a character outside ASCII' => [self::UID, "\x14\x02r\xE9", 'uid=#140272e9'];
        yield 'uid, ASCII' => [self::UID, "\x14\x03abc", 'uid=#1403616263'];
        yield 'uid, characters a string escapes' => [self::UID, "\x14\x03#,+", 'uid=#1403232c2b'];
        yield 'uid, empty' => [self::UID, "\x14\x00", 'uid=#1400'];
        yield 'uid, the constructed form' => [self::UID, "\x34\x06\x14\x01\xE9\x14\x01A", 'uid=#34061401e9140141'];
        yield 'domainComponent' => [self::DOMAIN_COMPONENT, "\x14\x02r\xE9", 'dc=#140272e9'];
    }

    #[Test]
    #[DataProvider('teletexValues')]
    public function aTeletexStringIsWrittenInTheNumberSignForm(string $oid, string $valueDer, string $expected): void
    {
        // Given
        $der = self::nameDer($oid, $valueDer);

        // When
        $string = Name::fromASN1(Sequence::fromDER($der))->toString();

        // Then
        static::assertSame($expected, $string);
        static::assertSame(bin2hex($der), bin2hex(Name::fromString($string)->toASN1()->toDER()));
    }

    #[Test]
    public function theNumberSignFormReadsBackToTheSameName(): void
    {
        // Given
        $name = Name::fromString('uid=#140272e9');

        // When
        $string = $name->toString();

        // Then
        static::assertSame('uid=#140272e9', $string);
        static::assertSame(
            bin2hex(self::nameDer(self::UID, "\x14\x02r\xE9")),
            bin2hex(Name::fromString($string)->toASN1()->toDER())
        );
    }

    #[Test]
    public function aTeletexStringAndAUtf8StringOfItsNumberSignFormAreWrittenDifferently(): void
    {
        // Given
        $teletex = self::nameDer(self::UID, "\x14\x02r\xE9");
        $utf8 = self::nameDer(self::UID, "\x0C\x09#140272e9");

        // When
        $teletexString = Name::fromASN1(Sequence::fromDER($teletex))->toString();
        $utf8String = Name::fromASN1(Sequence::fromDER($utf8))->toString();

        // Then
        static::assertSame('uid=#140272e9', $teletexString);
        static::assertSame('uid=\#140272e9', $utf8String);
        static::assertSame(bin2hex($utf8), bin2hex(Name::fromString($utf8String)->toASN1()->toDER()));
    }

    /**
     * A leading number sign of a value held in another string type is still escaped (RFC 4514 section 2.4).
     *
     * @return Iterator<string, array{string, string}>
     */
    public static function otherStringValues(): Iterator
    {
        yield 'UTF8String' => ["\x0C\x02#x", 'uid=\#x'];
        yield 'IA5String' => ["\x16\x02#x", 'uid=\#x'];
        yield 'GeneralString' => ["\x1B\x02#x", 'uid=\#x'];
        yield 'VideotexString' => ["\x15\x02#x", 'uid=\#x'];
    }

    #[Test]
    #[DataProvider('otherStringValues')]
    public function aLeadingNumberSignOfAnotherStringTypeIsStillEscaped(string $valueDer, string $expected): void
    {
        // Given
        $der = self::nameDer(self::UID, $valueDer);

        // When
        $string = Name::fromASN1(Sequence::fromDER($der))->toString();

        // Then
        static::assertSame($expected, $string);
    }

    /**
     * @return Iterator<string, array{int}>
     */
    public static function seeds(): Iterator
    {
        for ($seed = 1; $seed <= self::SEEDS; ++$seed) {
            yield sprintf('seed %d', $seed) => [$seed];
        }
    }

    /**
     * For random octets held in a TeletexString, the string form of the name is the number sign form of the value,
     * valid UTF-8, and it reads back to the same encoding.
     */
    #[Test]
    #[DataProvider('seeds')]
    public function everyTeletexStringReadsBackToTheSameEncoding(int $seed): void
    {
        $counter = 0;
        for ($case = 0; $case < self::CASES_PER_SEED; ++$case) {
            $octets = self::randomOctets($seed, $counter);
            $valueDer = "\x14" . chr(strlen($octets)) . $octets;
            $der = self::nameDer(self::UID, $valueDer);
            $label = sprintf('seed %d, case %d, value %s', $seed, $case, bin2hex($valueDer));

            $string = Name::fromASN1(Sequence::fromDER($der))->toString();

            static::assertSame('uid=#' . bin2hex($valueDer), $string, $label);
            static::assertSame(
                bin2hex($der),
                bin2hex(Name::fromString($string)->toASN1()->toDER()),
                $label
            );
        }
    }

    /**
     * The DER of a name of one RDN holding one attribute, as a certificate carries it.
     */
    private static function nameDer(string $oid, string $valueDer): string
    {
        $atv = ObjectIdentifier::create($oid)->toDER() . $valueDer;
        $atv = "\x30" . chr(strlen($atv)) . $atv;
        $set = "\x31" . chr(strlen($atv)) . $atv;

        return "\x30" . chr(strlen($set)) . $set;
    }

    /**
     * Up to sixteen random octets, a third of them drawn from the characters RFC 4514 escapes in a string.
     */
    private static function randomOctets(int $seed, int &$counter): string
    {
        $pieces = ['#', ',', '+', '"', '\\', '<', '>', ';', '=', ' ', "\x00"];
        $octets = '';
        $length = self::draw($seed, $counter, 17);
        for ($i = 0; $i < $length; ++$i) {
            $octets .= match (self::draw($seed, $counter, 3)) {
                0 => $pieces[self::draw($seed, $counter, 11)],
                default => chr(self::draw($seed, $counter, 256)),
            };
        }

        return $octets;
    }

    /**
     * A deterministic number in [0, $max) for a seed, the same on every PHP version.
     */
    private static function draw(int $seed, int &$counter, int $max): int
    {
        $number = unpack('N', hash('sha256', sprintf('%d/%d', $seed, $counter++), true));

        return ($number === false ? 0 : (int) $number[1]) % $max;
    }
}
