<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use BadMethodCallException;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\MatchingRule\MatchingRule;

/**
 * An attribute value compared under the rule it is given.
 */
final class RuleBoundAttributeValue extends AttributeValue
{
    private function __construct(
        string $oid,
        private readonly string $value,
        private readonly MatchingRule $rule
    ) {
        parent::__construct($oid);
    }

    public static function create(string $oid, string $value, MatchingRule $rule): self
    {
        return new self($oid, $value, $rule);
    }

    public function toASN1(): Element
    {
        return UTF8String::create($this->value);
    }

    public function stringValue(): string
    {
        return $this->value;
    }

    public function equalityMatchingRule(): MatchingRule
    {
        return $this->rule;
    }

    public function rfc2253String(): string
    {
        return $this->value;
    }

    public static function fromASN1(UnspecifiedType $el): AttributeValue
    {
        throw new BadMethodCallException('Not decoded.');
    }

    protected function _transcodedString(): string
    {
        return $this->value;
    }
}
