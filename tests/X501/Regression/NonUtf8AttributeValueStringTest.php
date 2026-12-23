<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use function chr;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GraphicString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\VideotexString;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CountryNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\Feature\DirectoryString;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\SerialNumberValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\DN\DNParser;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use function sprintf;
use function strlen;

/**
 * Name::toString() wrote an empty value for an attribute value whose string octets are not valid UTF-8, a uid held in
 * a GeneralString for instance, so that two different names read the same. RFC 4514 section 2.4 writes a value whose
 * LDAP-specific string encoding is not restricted to UTF-8 in the number sign form, "#" followed by the hexadecimal
 * form of its BER encoding, and section 5.2 recommends that form to the applications that need the DER back. Such a
 * value is now written in that form and reads back to the same encoding. A value of the same string types that is valid
 * UTF-8 keeps the string form it had.
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/155
 * @see https://www.rfc-editor.org/rfc/rfc4514#section-2.4
 * @see https://www.rfc-editor.org/rfc/rfc4514#section-5.2
 *
 * @internal
 */
final class NonUtf8AttributeValueStringTest extends TestCase
{
    private const UID = '0.9.2342.19200300.100.1.1';

    private const SEEDS = 16;

    private const CASES_PER_SEED = 64;

    /**
     * The DER of an attribute value whose string octets are not valid UTF-8, and the string form of a name holding it
     * as its uid.
     *
     * @return Iterator<string, array{string, string}>
     */
    public static function nonUtf8Values(): Iterator
    {
        yield 'GeneralString' => ["\x1B\x05root\xFF", 'uid=#1b05726f6f74ff'];
        yield 'GraphicString' => ["\x19\x05root\xFF", 'uid=#1905726f6f74ff'];
        yield 'VideotexString' => ["\x15\x04\x80abc", 'uid=#150480616263'];
        yield 'CHARACTER STRING' => ["\x1D\x01\xFE", 'uid=#1d01fe'];
        yield 'OCTET STRING' => ["\x04\x02\xFF\x00", 'uid=#0402ff00'];
        yield 'BIT STRING' => ["\x03\x02\x00\xFF", 'uid=#030200ff'];
        yield 'GeneralString in the constructed form' => ["\x3B\x06\x1B\x01\xFF\x1B\x01A", 'uid=#3b061b01ff1b0141'];
        yield 'a truncated UTF-8 sequence' => ["\x1B\x03a\xE2\x82", 'uid=#1b0361e282'];
        yield 'an encoded surrogate' => ["\x1B\x03\xED\xA0\x80", 'uid=#1b03eda080'];
    }

    #[Test]
    #[DataProvider('nonUtf8Values')]
    public function aValueThatIsNotUtf8IsWrittenInTheNumberSignForm(string $valueDer, string $expected): void
    {
        // Given
        $der = self::nameDer(self::UID, $valueDer);
        $name = Name::fromASN1(Sequence::fromDER($der));

        // When
        $string = $name->toString();

        // Then
        static::assertSame($expected, $string);
        static::assertSame($expected, (string) $name);
        static::assertSame(bin2hex($der), bin2hex(Name::fromString($string)->toASN1()->toDER()));
    }

    #[Test]
    public function twoDifferentValuesAreWrittenDifferently(): void
    {
        $root = self::uidName(GeneralString::create("root\xFF"));
        $admin = self::uidName(GeneralString::create("admin\xFE"));
        $empty = self::uidName(UTF8String::create(''));

        static::assertSame('uid=#1b05726f6f74ff', $root->toString());
        static::assertSame('uid=#1b0661646d696efe', $admin->toString());
        static::assertSame('uid=', $empty->toString());
    }

    #[Test]
    public function theSubjectOfACertificateReadsBackFromItsStringForm(): void
    {
        // Given
        $key = PrivateKeyInfo::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem'));
        $subject = Name::create(
            RDN::fromAttributeValues(CommonNameValue::create('Leaf')),
            RDN::create(self::uid(GraphicString::create("root\xFF")))
        );
        $tbs = TBSCertificate::create(
            $subject,
            $key->publicKeyInfo(),
            $subject,
            Validity::fromStrings('2026-01-01 00:00:00', '2027-01-01 00:00:00', 'UTC')
        );
        $certificate = Certificate::fromDER(
            $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $key)->toDER()
        );

        // When
        $string = $certificate->tbsCertificate()
            ->subject()
            ->toString();

        // Then
        static::assertSame('uid=#1905726f6f74ff,cn=Leaf', $string);
        static::assertSame(
            bin2hex($certificate->tbsCertificate()->subject()->toASN1()->toDER()),
            bin2hex(Name::fromString($string)->toASN1()->toDER())
        );
    }

    /**
     * @return Iterator<string, array{Element, string}>
     */
    public static function validValues(): Iterator
    {
        yield 'GeneralString' => [GeneralString::create("root \u{E9},"), "uid=root \u{E9}\\,"];
        yield 'GraphicString' => [GraphicString::create('a+b'), 'uid=a\+b'];
        yield 'VideotexString' => [VideotexString::create(' x'), 'uid=\ x'];
        yield 'OCTET STRING' => [OctetString::create('abc'), 'uid=abc'];
        yield 'GeneralString with a control' => [GeneralString::create("a\x00"), 'uid=a\00'];
        yield 'empty GeneralString' => [GeneralString::create(''), 'uid='];
    }

    #[Test]
    #[DataProvider('validValues')]
    public function aValidUtf8ValueKeepsItsStringForm(Element $value, string $expected): void
    {
        static::assertSame($expected, self::uidName($value)->toString());
    }

    /**
     * @return Iterator<string, array{AttributeValue, string}>
     */
    public static function knownValues(): Iterator
    {
        yield 'UTF8String' => [CommonNameValue::create("Caf\u{E9}, #1"), "cn=Caf\u{E9}\\, #1"];
        yield 'PrintableString' => [CommonNameValue::create('a+b', DirectoryString::PRINTABLE), 'cn=a\+b'];
        yield 'BMPString' => [CommonNameValue::create("\x00a\x00,", DirectoryString::BMP), 'cn=a\,'];
        yield 'TeletexString' => [CommonNameValue::create("r\xE9", DirectoryString::TELETEX), 'cn=#140272e9'];
        yield 'countryName' => [CountryNameValue::create('FR'), 'c=FR'];
        yield 'serialNumber' => [SerialNumberValue::create('A 1'), 'serialNumber=A 1'];
    }

    #[Test]
    #[DataProvider('knownValues')]
    public function aValueOfAKnownTypeKeepsItsStringForm(AttributeValue $value, string $expected): void
    {
        static::assertSame($expected, Name::create(RDN::fromAttributeValues($value))->toString());
    }

    /**
     * A value built with create() from octets its string type cannot hold has no encoding (toASN1() refuses it), and
     * its string form was empty too. It is now written in the number sign form of the octets under its string type, so
     * that two such values are not written alike, and writing it throws no exception it did not throw before.
     *
     * @return Iterator<string, array{AttributeValue, string}>
     */
    public static function valuesTheirTypeCannotHold(): Iterator
    {
        yield 'UTF8String' => [CommonNameValue::create("a\xFF"), 'cn=#0c0261ff'];
        yield 'PrintableString' => [CommonNameValue::create("a\xFF", DirectoryString::PRINTABLE), 'cn=#130261ff'];
        yield 'countryName' => [CountryNameValue::create("\xFF"), 'c=#1301ff'];
        yield 'serialNumber' => [SerialNumberValue::create("\xFE"), 'serialNumber=#1301fe'];
    }

    #[Test]
    #[DataProvider('valuesTheirTypeCannotHold')]
    public function aValueItsTypeCannotHoldIsWrittenInTheNumberSignFormOfItsOctets(
        AttributeValue $value,
        string $expected
    ): void {
        static::assertSame($expected, Name::create(RDN::fromAttributeValues($value))->toString());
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
     * For random octets held in a string type that allows any octet, the string form of the name is the escaped value
     * when the octets are valid UTF-8, as before, and the number sign form otherwise, which reads back to the same
     * encoding. Either way the string form is valid UTF-8.
     */
    #[Test]
    #[DataProvider('seeds')]
    public function everyValueOfAStringTypeThatAllowsAnyOctetIsWrittenFaithfully(int $seed): void
    {
        $counter = 0;
        $tags = [Element::TYPE_GENERAL_STRING, Element::TYPE_GRAPHIC_STRING, Element::TYPE_VIDEOTEX_STRING];
        for ($case = 0; $case < self::CASES_PER_SEED; ++$case) {
            $octets = self::randomOctets($seed, $counter);
            $valueDer = chr($tags[self::draw($seed, $counter, 3)]) . chr(strlen($octets)) . $octets;
            $der = self::nameDer(self::UID, $valueDer);
            $label = sprintf('seed %d, case %d, value %s', $seed, $case, bin2hex($valueDer));

            $string = Name::fromASN1(Sequence::fromDER($der))->toString();

            static::assertSame(1, preg_match('//u', $string), $label);
            if (preg_match('//u', $octets) === 1) {
                static::assertSame('uid=' . DNParser::escapeString($octets), $string, $label);
                continue;
            }
            static::assertSame('uid=#' . bin2hex($valueDer), $string, $label);
            static::assertSame(bin2hex($der), bin2hex(Name::fromString($string)->toASN1()->toDER()), $label);
        }
    }

    private static function uidName(Element $value): Name
    {
        return Name::create(RDN::create(self::uid($value)));
    }

    private static function uid(Element $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::create(self::UID),
            AttributeValue::fromASN1ByOID(self::UID, $value->asUnspecified())
        );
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
     * Up to sixteen random octets, a third of them drawn from ASCII and the multi-octet UTF-8 sequences so that both
     * valid and invalid UTF-8 values come up.
     */
    private static function randomOctets(int $seed, int &$counter): string
    {
        $pieces = ["\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x98\x80", ',', ' ', '#', '+', 'a', "\x00"];
        $octets = '';
        $length = self::draw($seed, $counter, 17);
        for ($i = 0; $i < $length; ++$i) {
            $octets .= match (self::draw($seed, $counter, 3)) {
                0 => chr(self::draw($seed, $counter, 256)),
                default => $pieces[self::draw($seed, $counter, 9)],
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
