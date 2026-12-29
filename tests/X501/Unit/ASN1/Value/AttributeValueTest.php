<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Unit\ASN1\Value;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\ConstructedString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\T61String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UniversalString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\X501\ASN1\Attribute;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\SerialNumberValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use UnexpectedValueException;

/**
 * @internal
 */
final class AttributeValueTest extends TestCase
{
    #[Test]
    public function toAttribute(): void
    {
        $val = CommonNameValue::create('name');
        static::assertInstanceOf(Attribute::class, $val->toAttribute());
    }

    #[Test]
    public function toAttributeTypeAndValue(): void
    {
        $val = CommonNameValue::create('name');
        static::assertInstanceOf(AttributeTypeAndValue::class, $val->toAttributeTypeAndValue());
    }

    #[Test]
    public function aUtf8SerialNumberRetainsItsEncodingAndMatchesPrintableString(): void
    {
        $element = UTF8String::create('Example 123');
        $value = AttributeValue::fromASN1ByOID(AttributeType::OID_SERIAL_NUMBER, $element->asUnspecified());
        $printable = SerialNumberValue::create('EXAMPLE 123');

        static::assertInstanceOf(SerialNumberValue::class, $value);
        static::assertSame($element->toDER(), SerialNumberValue::fromSelf($value)->toASN1()->toDER());
        static::assertTrue($value->toAttributeTypeAndValue()->equals($printable->toAttributeTypeAndValue()));
        static::assertTrue(
            Name::create(RDN::fromAttributeValues($value))
                ->equals(Name::create(RDN::fromAttributeValues($printable)))
        );
    }

    #[Test]
    public function aPrintableStringSerialNumberIsWrittenBackAsAPrintableString(): void
    {
        $element = PrintableString::create('Example 123');
        $value = AttributeValue::fromASN1ByOID(AttributeType::OID_SERIAL_NUMBER, $element->asUnspecified());

        static::assertSame($element->toDER(), $value->toASN1()->toDER());
        static::assertEquals(SerialNumberValue::create('Example 123'), $value);
    }

    #[Test]
    public function aUtf8SerialNumberOutsidePrintableStringIsPreserved(): void
    {
        $element = UTF8String::create('N° 123_45');
        $value = AttributeValue::fromASN1ByOID(AttributeType::OID_SERIAL_NUMBER, $element->asUnspecified());
        $folded = AttributeValue::fromASN1ByOID(
            AttributeType::OID_SERIAL_NUMBER,
            UTF8String::create('n° 123_45')->asUnspecified()
        );

        static::assertInstanceOf(SerialNumberValue::class, $value);
        static::assertSame($element->toDER(), $value->toASN1()->toDER());
        static::assertSame('N° 123_45', $value->rfc2253String());
        static::assertTrue(
            Name::create(RDN::fromAttributeValues($value))
                ->equals(Name::create(RDN::fromAttributeValues($folded)))
        );
    }

    /**
     * @return Iterator<string, array{Element}>
     */
    public static function invalidSerialNumberElements(): Iterator
    {
        yield 'integer' => [Integer::create(123)];
        yield 'ia5String' => [IA5String::create('123')];
        yield 'teletexString' => [T61String::create('123')];
        yield 'bmpString' => [BMPString::create("\x001\x002\x003")];
        yield 'universalString' => [UniversalString::create("\x00\x00\x001\x00\x00\x002\x00\x00\x003")];
        yield 'constructedUtf8String' => [
            ConstructedString::createWithTag(Element::TYPE_UTF8_STRING, UTF8String::create('123')),
        ];
    }

    #[Test]
    #[DataProvider('invalidSerialNumberElements')]
    public function anInvalidSerialNumberAttributeEncodingIsRejected(Element $element): void
    {
        $this->expectException(UnexpectedValueException::class);
        AttributeValue::fromASN1ByOID(AttributeType::OID_SERIAL_NUMBER, $element->asUnspecified());
    }
}
