<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\X501\ASN1\AttributeValue;

use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\Feature\PrintableStringValue;
use SpomkyLabs\Pki\X501\MatchingRule\CaseIgnoreMatch;
use SpomkyLabs\Pki\X501\MatchingRule\MatchingRule;

/**
 * 'serialNumber' attribute value.
 *
 * @see https://www.itu.int/ITU-T/formal-language/itu-t/x/x520/2012/SelectedAttributeTypes.html#SelectedAttributeTypes.serialNumber
 */
final class SerialNumberValue extends PrintableStringValue
{
    /**
     * @param string $value String value
     * @param int $stringTag ASN.1 string type tag
     */
    protected function __construct(
        string $value,
        private readonly int $stringTag = Element::TYPE_PRINTABLE_STRING
    ) {
        parent::__construct(AttributeType::OID_SERIAL_NUMBER, $value);
    }

    public static function create(string $value): self
    {
        return new self($value);
    }

    public static function fromASN1(UnspecifiedType $el): self
    {
        // Some deployed CAs use UTF8String for serialNumber instead of the PrintableString defined by X.520.
        $element = $el->asElement();
        if ($element instanceof UTF8String) {
            return new self($element->string(), Element::TYPE_UTF8_STRING);
        }
        return self::create($el->asPrintableString()->string());
    }

    public function toASN1(): Element
    {
        if ($this->stringTag === Element::TYPE_UTF8_STRING) {
            return UTF8String::create($this->_string);
        }
        return parent::toASN1();
    }

    public function equalityMatchingRule(): MatchingRule
    {
        return CaseIgnoreMatch::create($this->stringTag);
    }
}
