<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\DN\DNParser;

/**
 * DNParser::escapeString() gave an empty string for a value that is not valid UTF-8, because its preg_replace()
 * calls use the "u" modifier. Name::toString() dropped such a value, and two different values read the same.
 *
 * @internal
 */
final class EscapeStringInvalidUtf8Test extends TestCase
{
    /**
     * @return iterable<string, array{string, string}>
     */
    public static function invalidValues(): iterable
    {
        yield 'a lone latin-1 octet' => ["Caf\xE9", 'Caf\E9'];
        yield 'a trailing 0xFF' => ["root\xFF", 'root\FF'];
        yield 'a run of invalid octets' => ["a\xFE\xFFb", 'a\FE\FFb'];
        yield 'a truncated sequence' => ["a\xE2\x82", 'a\E2\82'];
        yield 'valid UTF-8 beside an invalid octet' => ["Caf\xC3\xA9\xE9", "Caf\xC3\xA9\E9"];
        yield 'special characters beside an invalid octet' => ["a,b\xFF", 'a\,b\FF'];
        yield 'a leading space is escaped, a space before an invalid octet is not' => [" a \xFF", '\ a \FF'];
        yield 'a trailing space after an invalid octet is escaped' => ["\xFF ", '\FF\ '];
        yield 'a leading hash is escaped' => ["#a\xFF", '\#a\FF'];
        yield 'a hash after an invalid octet is not' => ["\xFF#a", '\FF#a'];
    }

    #[Test]
    #[DataProvider('invalidValues')]
    public function escapeStringKeepsAValueThatIsNotUtf8(string $value, string $expected): void
    {
        static::assertSame($expected, DNParser::escapeString($value));
    }

    #[Test]
    public function escapedValueParsesBackToTheOctets(): void
    {
        $value = "root\xFF,\xE9 ";
        $parsed = DNParser::parseString('uid=' . DNParser::escapeString($value));
        static::assertSame($value, $parsed[0][0][1]);
    }

    #[Test]
    public function toStringKeepsAGeneralStringThatIsNotUtf8(): void
    {
        $oid = '0.9.2342.19200300.100.1.1';
        $root = self::dn($oid, GeneralString::create("root\xFF"));
        $admin = self::dn($oid, GeneralString::create("admin\xFE"));
        $empty = self::dn($oid, UTF8String::create(''));

        static::assertSame('uid=root\FF', $root->toString());
        static::assertSame('uid=admin\FE', $admin->toString());
        static::assertSame('uid=', $empty->toString());
        static::assertNotSame($root->toString(), $admin->toString());
        static::assertNotSame($root->toString(), $empty->toString());
    }

    private static function dn(string $oid, GeneralString|UTF8String $value): Name
    {
        return Name::create(RDN::create(AttributeTypeAndValue::create(
            AttributeType::create($oid),
            AttributeValue::fromASN1ByOID($oid, $value->asUnspecified())
        )));
    }
}
