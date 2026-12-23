<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NumericString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\T61String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UniversalString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\VisibleString;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\StringPrep\Exception\StringPreparationException;

/**
 * Four gaps let two attribute values that RFC 5280 section 7.1 and RFC 4518 call equal compare as different, or two
 * different values compare as equal.
 *
 * A TeletexString was never transcoded: the transcode step stood in its DER encoding in hexadecimal, so it matched
 * no other string type and collided with a UTF8String spelling that hexadecimal. Every attribute type without a
 * value class of its own (domainComponent, dnQualifier, uid, emailAddress, initials, organizationIdentifier, ...)
 * was compared octet by octet, so case, spacing and the string type all made a difference, and the octets of a
 * BMPString could stand for an IA5String. Case was folded before the NFKC normalisation only, so a compatibility
 * character normalising to a capital letter kept it. And the map and prohibit steps missed the variation selectors
 * of the supplement plane, the remaining invisible code points and the unassigned ones.
 *
 * Each gap let a name escape a directoryName excluded by a name constraint while every reader displays it as the
 * excluded name.
 *
 * @internal
 */
final class AttributeValuePreparationTest extends TestCase
{
    private const ORGANIZATION = AttributeType::OID_ORGANIZATION_NAME;

    private const DOMAIN_COMPONENT = '0.9.2342.19200300.100.1.25';

    private const UID = '0.9.2342.19200300.100.1.1';

    private const EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

    /**
     * An attribute type with no value class and no registered name.
     */
    private const PRIVATE_TYPE = '1.3.6.1.4.1.99999.1';

    /**
     * @return iterable<string, array{Element, Element}>
     */
    public static function teletexAndOtherStringTypes(): iterable
    {
        yield 'printable' => [T61String::create('Victim Bank'), PrintableString::create('Victim Bank')];
        yield 'utf8' => [T61String::create('Victim Bank'), UTF8String::create('Victim Bank')];
        yield 'bmp' => [T61String::create('Victim Bank'), self::bmp('Victim Bank')];
        yield 'case and spaces' => [T61String::create('VICTIM   BANK'), UTF8String::create('victim bank')];
        yield 'latin-1 letter' => [T61String::create("Caf\xE9"), UTF8String::create('Café')];
    }

    #[Test]
    #[DataProvider('teletexAndOtherStringTypes')]
    public function aTeletexStringIsTranscoded(Element $teletex, Element $other): void
    {
        static::assertTrue(self::dn(self::ORGANIZATION, $teletex)->equals(self::dn(self::ORGANIZATION, $other)));
        static::assertTrue(self::dn(self::ORGANIZATION, $other)->equals(self::dn(self::ORGANIZATION, $teletex)));
    }

    #[Test]
    public function aTeletexStringNoLongerCollidesWithItsHexadecimalSpelling(): void
    {
        $teletex = self::dn(self::ORGANIZATION, T61String::create('abc'));
        $spelling = self::dn(self::ORGANIZATION, UTF8String::create('#1403616263'));

        static::assertFalse($teletex->equals($spelling));
        static::assertFalse($spelling->equals($teletex));
    }

    /**
     * @return iterable<string, array{string, Element, Element}>
     */
    public static function valuesOfTypesWithoutAValueClass(): iterable
    {
        yield 'domainComponent, upper case' => [
            self::DOMAIN_COMPONENT,
            IA5String::create('victim'),
            IA5String::create('VICTIM'),
        ];
        yield 'domainComponent, mixed case' => [
            self::DOMAIN_COMPONENT,
            IA5String::create('victim'),
            IA5String::create('Victim'),
        ];
        yield 'domainComponent, BMPString' => [self::DOMAIN_COMPONENT, IA5String::create('victim'), self::bmp('victim')];
        yield 'domainComponent, UTF8String' => [
            self::DOMAIN_COMPONENT,
            IA5String::create('victim'),
            UTF8String::create('victim'),
        ];
        yield 'dnQualifier' => [
            AttributeType::OID_DN_QUALIFIER,
            PrintableString::create('Qualifier'),
            PrintableString::create('qualifier'),
        ];
        yield 'uid' => [self::UID, UTF8String::create('JSmith'), UTF8String::create('jsmith')];
        yield 'initials' => [AttributeType::OID_INITIALS, UTF8String::create('J.S.'), UTF8String::create('j.s.')];
        yield 'street' => [
            AttributeType::OID_STREET_ADDRESS,
            UTF8String::create('1 Main  Street'),
            UTF8String::create('1 main street'),
        ];
        yield 'organizationIdentifier' => [
            AttributeType::OID_ORGANIZATION_IDENTIFIER,
            PrintableString::create('VATFR-12345678901'),
            UTF8String::create('vatfr-12345678901'),
        ];
        yield 'emailAddress' => [
            self::EMAIL_ADDRESS,
            IA5String::create('Admin@Victim.Example'),
            IA5String::create('admin@victim.example'),
        ];
        yield 'jurisdictionCountryName' => [
            '1.3.6.1.4.1.311.60.2.1.3',
            PrintableString::create('us'),
            PrintableString::create('US'),
        ];
        yield 'a type nobody registered' => [
            self::PRIVATE_TYPE,
            VisibleString::create('Value'),
            UniversalString::create(mb_convert_encoding('value', 'UCS-4BE', 'UTF-8')),
        ];
    }

    #[Test]
    #[DataProvider('valuesOfTypesWithoutAValueClass')]
    public function aTypeWithoutAValueClassIsComparedAsAString(string $oid, Element $left, Element $right): void
    {
        static::assertTrue(self::dn($oid, $left)->equals(self::dn($oid, $right)));
        static::assertTrue(self::dn($oid, $right)->equals(self::dn($oid, $left)));
    }

    /**
     * @return iterable<string, array{string, Element, Element}>
     */
    public static function collisions(): iterable
    {
        // the content octets of the BMPString are the ASCII bytes of "acme", which are two other characters
        yield 'IA5String and BMPString with the same octets' => [
            self::DOMAIN_COMPONENT,
            IA5String::create('acme'),
            BMPString::create('acme'),
        ];
        yield 'a string spelling the encoding of a boolean' => [
            self::PRIVATE_TYPE,
            UTF8String::create('#0101ff'),
            Boolean::create(true),
        ];
        yield 'two string types with no transcoding and the same octets' => [
            self::PRIVATE_TYPE,
            NumericString::create('123'),
            GeneralString::create('123'),
        ];
        yield 'a string and an octet string with the same octets' => [
            self::PRIVATE_TYPE,
            IA5String::create('acme'),
            OctetString::create('acme'),
        ];
        yield 'domainComponent, a different label' => [
            self::DOMAIN_COMPONENT,
            IA5String::create('victim'),
            IA5String::create('victims'),
        ];
    }

    #[Test]
    #[DataProvider('collisions')]
    public function valuesThatAreNotTheSameDoNotCompareEqual(string $oid, Element $left, Element $right): void
    {
        static::assertFalse(self::dn($oid, $left)->equals(self::dn($oid, $right)));
        static::assertFalse(self::dn($oid, $right)->equals(self::dn($oid, $left)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function compatibilityCapitals(): iterable
    {
        yield 'one mathematical capital' => ["\u{1D5B5}ictim Bank", 'victim bank'];
        yield 'all mathematical capitals' => [
            "\u{1D5B5}\u{1D5A8}\u{1D5A2}\u{1D5B3}\u{1D5A8}\u{1D5AC} \u{1D5A1}\u{1D5A0}\u{1D5AD}\u{1D5AA}",
            'victim bank',
        ];
        yield 'fullwidth capitals' => ["\u{FF36}ICTIM BANK", 'victim bank'];
        yield 'squared latin abbreviation' => ["\u{3371}", 'hpa'];
    }

    #[Test]
    #[DataProvider('compatibilityCapitals')]
    public function caseIsFoldedAgainAfterNormalisation(string $left, string $right): void
    {
        static::assertTrue(
            self::dn(self::ORGANIZATION, UTF8String::create($left))
                ->equals(self::dn(self::ORGANIZATION, UTF8String::create($right)))
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invisibleCodePoints(): iterable
    {
        yield 'variation selector 17' => ["Victim\u{E0100} Bank"];
        yield 'variation selector 256' => ["Victim\u{E01EF} Bank"];
        yield 'mongolian free variation selector four' => ["Victim\u{180F} Bank"];
        yield 'object replacement character' => ["Victim\u{FFFC} Bank"];
        yield 'hangul filler' => ["Victim\u{3164} Bank"];
        yield 'halfwidth hangul filler' => ["Victim\u{FFA0} Bank"];
        yield 'khmer inherent vowel' => ["Victim\u{17B4} Bank"];
    }

    #[Test]
    #[DataProvider('invisibleCodePoints')]
    public function anInvisibleCodePointDoesNotChangeTheName(string $value): void
    {
        static::assertTrue(
            self::dn(self::ORGANIZATION, UTF8String::create($value))
                ->equals(self::dn(self::ORGANIZATION, UTF8String::create('Victim Bank')))
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function codePointsWithNoCharacter(): iterable
    {
        yield 'unassigned in the general punctuation block' => ["Victim\u{2065} Bank"];
        yield 'unassigned in the supplementary plane' => ["Victim\u{1FFFD} Bank"];
        yield 'non-character of plane 1' => ["Victim\u{1FFFE} Bank"];
        yield 'non-character of plane 14' => ["Victim\u{EFFFF} Bank"];
        yield 'non-character at the end of plane 15' => ["Victim\u{FFFFE} Bank"];
        yield 'last code point' => ["Victim\u{10FFFF} Bank"];
        yield 'unassigned tag' => ["Victim\u{E0080} Bank"];
    }

    #[Test]
    #[DataProvider('codePointsWithNoCharacter')]
    public function aCodePointWithNoCharacterCannotBeCompared(string $value): void
    {
        $this->expectException(StringPreparationException::class);

        self::dn(self::ORGANIZATION, UTF8String::create($value))
            ->equals(self::dn(self::ORGANIZATION, UTF8String::create('Victim Bank')));
    }

    #[Test]
    public function aTeletexStringOutsideTheDirectoryStringTypesIsTranscodedToo(): void
    {
        static::assertTrue(
            self::dn(self::UID, T61String::create('JSmith'))->equals(self::dn(self::UID, UTF8String::create('jsmith')))
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function namesThatStillDiffer(): iterable
    {
        yield 'another organisation' => ['Victim Bank', 'Evil Bank'];
        yield 'a longer name' => ['Victim Bank', 'Victim Bank Holdings'];
        yield 'a letter with an accent' => ['Victim Bank', "Vict\u{00ED}m Bank"];
        yield 'a digit for a letter' => ['Victim Bank', 'Vict1m Bank'];
        yield 'sharp s against a single s' => ["Stra\u{00DF}e", 'Strase'];
    }

    #[Test]
    #[DataProvider('namesThatStillDiffer')]
    public function differentNamesStillDiffer(string $left, string $right): void
    {
        static::assertFalse(
            self::dn(self::ORGANIZATION, UTF8String::create($left))
                ->equals(self::dn(self::ORGANIZATION, UTF8String::create($right)))
        );
    }

    #[Test]
    public function aTeletexStringIsStillWrittenInHexadecimalInTheStringForm(): void
    {
        $value = CommonNameValue::create('name', Element::TYPE_T61_STRING);

        static::assertSame('#1404' . bin2hex('name'), $value->rfc2253String());
        static::assertSame('#1404' . bin2hex('name'), (string) $value);
    }

    /**
     * The preparation of the values for comparison leaves their string form alone. The TeletexString is written in the
     * number sign form, not escaped: an escaped "\#" read back as a UTF8String (#231).
     */
    #[Test]
    public function theStringFormOfAValueWithoutAClassIsUnchanged(): void
    {
        $name = Name::create(
            RDN::create(self::atv(self::DOMAIN_COMPONENT, IA5String::create('com'))),
            RDN::create(self::atv(self::DOMAIN_COMPONENT, IA5String::create('Victim'))),
            RDN::create(self::atv(self::PRIVATE_TYPE, T61String::create('abc')))
        );

        static::assertSame('1.3.6.1.4.1.99999.1=#1403616263,dc=Victim,dc=com', $name->toString());
    }

    private static function dn(string $oid, Element $value): Name
    {
        return Name::create(RDN::create(self::atv($oid, $value)));
    }

    private static function atv(string $oid, Element $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::create($oid),
            AttributeValue::fromASN1ByOID($oid, $value->asUnspecified())
        );
    }

    private static function bmp(string $value): BMPString
    {
        return BMPString::create(mb_convert_encoding($value, 'UCS-2BE', 'UTF-8'));
    }
}
