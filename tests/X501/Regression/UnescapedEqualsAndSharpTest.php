<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use function chr;
use function count;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\DN\DNParser;
use function sprintf;
use function strlen;
use UnexpectedValueException;

/**
 * DNParser::escapeString() follows RFC 4514 and leaves "=" and a "#" that is not the first character of a value
 * unescaped, but DNParser::parseString() followed the RFC 2253 grammar, where both are special characters a value
 * may only carry escaped. Name::fromString() therefore refused the string Name::toString() writes for such a value.
 * RFC 4514 obsoletes RFC 2253: the parser now reads both unescaped, as its grammar allows, and only accepts more input.
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/229
 * @see https://tools.ietf.org/html/rfc4514#section-3
 *
 * @internal
 */
final class UnescapedEqualsAndSharpTest extends TestCase
{
    /**
     * Values drawn by the round trip property: every special character of RFC 4514, controls, and multi-octet
     * characters of each class escapeString() handles (format, private use, unassigned, combining, separators).
     */
    private const ALPHABET = [
        '=', '=', '=', '#', '#', '#', ' ', ' ', ',', '+', '"', '\\', '<', '>', ';',
        'a', 'Z', '0', '9', 'f', '-', '.', '!', '*', '~', "'", '(',
        "\x00", "\x01", "\t", "\n", "\x1F", "\x7F",
        "\u{A0}", "\u{E9}", "\u{301}", "\u{200B}", "\u{20AC}", "\u{E000}", "\u{378}", "\u{FFFD}", "\u{1F600}",
        "\u{10FFFF}",
    ];

    /**
     * Characters the grammar generator favours, so that each case is likely to hold one of the characters the fix is
     * about. Each is only used where the RFC 4514 production being generated allows it.
     */
    private const FAVOURED_ASCII = ['=', '=', '#', '#', ' ', 'a', '0', '-', "\x01", "\x7F"];

    private const MULTI_OCTET = ["\u{E9}", "\u{20AC}", "\u{1F600}", "\u{200B}", "\u{A0}"];

    private const SEEDS = 16;

    private const CASES_PER_SEED = 32;

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function namesWithEqualsOrSharp(): Iterator
    {
        yield 'equals' => ['cn=a\=b', 'cn=a=b'];
        yield 'sharp' => ['cn=a\#b', 'cn=a#b'];
        yield 'equals alone' => ['cn=\=', 'cn=='];
        yield 'two equals' => ['cn=a\=\=b', 'cn=a==b'];
        yield 'value ending in equals' => ['cn=a\=', 'cn=a='];
        yield 'value ending in sharp' => ['cn=a\#', 'cn=a#'];
        yield 'base64 padding' => ['cn=dGVzdA\=\=', 'cn=dGVzdA=='];
        yield 'leading sharp, then another one' => ['cn=\#a\#b', 'cn=\#a#b'];
        yield 'leading space, then a sharp' => ['cn=\ \#a', 'cn=\ #a'];
        yield 'equals and sharp around spaces' => ['cn=a \= \# b', 'cn=a = # b'];
        yield 'multi-valued RDN' => ['cn=a\=b+o=c\#d', 'cn=a=b+o=c#d'];
        yield 'several RDNs' => ['cn=k\=v,o=x\=1\,y\=2', 'cn=k=v,o=x=1\,y=2'];
    }

    #[Test]
    #[DataProvider('namesWithEqualsOrSharp')]
    public function aNameReadsBackTheStringItWrites(string $dn, string $written): void
    {
        // Given
        $name = Name::fromString($dn);

        // When
        $string = $name->toString();
        $readBack = Name::fromString($string);

        // Then
        static::assertSame($written, $string);
        static::assertSame(bin2hex($name->toASN1()->toDER()), bin2hex($readBack->toASN1()->toDER()));
        static::assertSame($written, $readBack->toString());
    }

    /**
     * @return Iterator<string, array{string, list<list<array{string, string}>>}>
     */
    public static function unescapedEqualsOrSharp(): Iterator
    {
        yield 'equals' => ['cn=a=b', [[['cn', 'a=b']]]];
        yield 'sharp' => ['cn=a#b', [[['cn', 'a#b']]]];
        yield 'equals alone' => ['cn==', [[['cn', '=']]]];
        yield 'equals first' => ['cn==a', [[['cn', '=a']]]];
        yield 'two equals' => ['cn=a==b', [[['cn', 'a==b']]]];
        yield 'value ending in equals' => ['cn=a=', [[['cn', 'a=']]]];
        yield 'value ending in sharp' => ['cn=a#', [[['cn', 'a#']]]];
        yield 'sharp after an escaped sharp' => ['cn=\##', [[['cn', '##']]]];
        yield 'sharp after an escaped space' => ['cn=\ #', [[['cn', ' #']]]];
        yield 'sharp after a hexpair' => ['cn=\20#0101ff', [[['cn', ' #0101ff']]]];
        yield 'equals and sharp after spaces' => ['cn=a = # b', [[['cn', 'a = # b']]]];
        yield 'ignorable whitespace around the value' => ['cn =  a=b  ', [[['cn', 'a=b']]]];
        yield 'multi-valued RDN' => ['cn=a=b+o=c#d', [[['cn', 'a=b'], ['o', 'c#d']]]];
        yield 'several RDNs' => ['cn=a=b,o=c#d;ou==', [[['ou', '=']], [['o', 'c#d']], [['cn', 'a=b']]]];
    }

    /**
     * @param list<list<array{string, string}>> $expected
     */
    #[Test]
    #[DataProvider('unescapedEqualsOrSharp')]
    public function theParserReadsAnUnescapedEqualsOrSharp(string $dn, array $expected): void
    {
        static::assertSame($expected, DNParser::parseString($dn));
    }

    /**
     * Distinguished names as Python cryptography 46.0.5 writes them with Name::rfc4514_string(), an implementation of
     * RFC 4514 that shares no code with this library and reads each of them back to the same value.
     *
     * @return Iterator<string, array{string, string}>
     */
    public static function writtenByAnotherImplementation(): Iterator
    {
        yield 'a=b' => ['CN=a=b', 'a=b'];
        yield 'a#b' => ['CN=a#b', 'a#b'];
        yield '=' => ['CN==', '='];
        yield 'a==b' => ['CN=a==b', 'a==b'];
        yield 'a=' => ['CN=a=', 'a='];
        yield '#a#b' => ['CN=\#a#b', '#a#b'];
        yield ' #a' => ['CN=\ #a', ' #a'];
        yield 'dGVzdA==' => ['CN=dGVzdA==', 'dGVzdA=='];
        yield 'x=1,y=2' => ['CN=x=1\,y=2', 'x=1,y=2'];
        yield '#0101ff' => ['CN=\#0101ff', '#0101ff'];
        yield 'k=v+w=#x' => ['CN=k=v\+w=#x', 'k=v+w=#x'];
    }

    #[Test]
    #[DataProvider('writtenByAnotherImplementation')]
    public function aStringWrittenByAnotherImplementationIsRead(string $dn, string $value): void
    {
        static::assertSame([[['CN', $value]]], DNParser::parseString($dn));
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function refusedAfterAnUnescapedEqualsOrSharp(): Iterator
    {
        yield 'quotation mark after equals' => ['cn=a=b"c', 'Unexpected quotation.'];
        yield 'quotation mark after sharp' => ['cn=a#"', 'Unexpected quotation.'];
        yield 'less-than sign after equals' => ['cn=a=<b', 'Parser finished before the end of string, remaining: <b'];
        yield 'greater-than sign after sharp' => ['cn=a#>b', 'Parser finished before the end of string, remaining: >b'];
        yield 'plus sign after equals' => ['cn=a=+b', 'Invalid type and value pair.'];
        yield 'comma after sharp' => ['cn=a#,b', 'Invalid type and value pair.'];
        yield 'semicolon after equals' => ['cn=a=;b', 'Invalid type and value pair.'];
        yield 'backslash at the end, after sharp' => ['cn=a#\\', 'Unexpected end of escape sequence.'];
    }

    /**
     * The characters RFC 4514 still requires to be escaped end the value, or are refused, also after an unescaped "="
     * or "#".
     */
    #[Test]
    #[DataProvider('refusedAfterAnUnescapedEqualsOrSharp')]
    public function aCharacterThatMustBeEscapedIsStillRefusedAfterAnEqualsOrSharp(string $dn, string $message): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage($message);

        DNParser::parseString($dn);
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function refusedUnescapedCharacters(): Iterator
    {
        yield 'quotation mark' => ['cn=a"b', 'Unexpected quotation.'];
        yield 'less-than sign' => ['cn=a<b', 'Parser finished before the end of string, remaining: <b'];
        yield 'greater-than sign' => ['cn=a>b', 'Parser finished before the end of string, remaining: >b'];
        yield 'plus sign' => ['cn=a+b', 'Invalid type and value pair.'];
        yield 'comma' => ['cn=a,b', 'Invalid type and value pair.'];
        yield 'semicolon' => ['cn=a;b', 'Invalid type and value pair.'];
        yield 'backslash at the end' => ['cn=a\\', 'Unexpected end of escape sequence.'];
        yield 'sharp alone' => ['cn=#', 'Invalid hexstring.'];
        yield 'two sharps' => ['cn=##', 'Invalid hexstring.'];
        yield 'leading sharp, then a string' => ['cn=#a#b', 'Invalid hexstring.'];
        yield 'leading sharp after whitespace' => ['cn= #=', 'Invalid hexstring.'];
        yield 'equals as attribute type' => ['cn=a,=b', 'Invalid attribute type.'];
        yield 'equals as attribute type after plus' => ['cn=a+=b', 'Invalid attribute type.'];
    }

    #[Test]
    #[DataProvider('refusedUnescapedCharacters')]
    public function aStringRefusedBeforeIsStillRefused(string $dn, string $message): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage($message);

        DNParser::parseString($dn);
    }

    /**
     * @return Iterator<string, array{string, list<list<array{string, mixed}>>}>
     */
    public static function hexstrings(): Iterator
    {
        yield 'equals in the encoded value' => ['cn=#0c03613d62', [[['cn', UTF8String::create('a=b')]]]];
        yield 'after whitespace' => ['cn= #0101ff', [[['cn', Boolean::create(true)]]]];
        yield 'sharp as the encoded value, then another RDN' => [
            'cn=#0c0123,o=x',
            [[['o', 'x']], [['cn', UTF8String::create('#')]]],
        ];
        yield 'in a multi-valued RDN' => [
            'o=a\=b+cn=#0c0123',
            [[['o', 'a=b'], ['cn', UTF8String::create('#')]]],
        ];
    }

    /**
     * @param list<list<array{string, mixed}>> $expected
     */
    #[Test]
    #[DataProvider('hexstrings')]
    public function aLeadingSharpStillIntroducesAHexstring(string $dn, array $expected): void
    {
        static::assertEquals($expected, DNParser::parseString($dn));
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function escapedStrings(): Iterator
    {
        yield 'equals' => ['a=b', 'a=b'];
        yield 'equals alone' => ['=', '='];
        yield 'sharp' => ['a#b', 'a#b'];
        yield 'leading sharp' => ['#a', '\#a'];
        yield 'leading sharp, then another one' => ['##', '\##'];
        yield 'leading space, then a sharp' => [' #', '\ #'];
    }

    /**
     * The fix is in the parser: what escapeString(), and so Name::toString(), writes does not change.
     */
    #[Test]
    #[DataProvider('escapedStrings')]
    public function escapeStringStillLeavesEqualsAndANonLeadingSharpUnescaped(string $value, string $escaped): void
    {
        static::assertSame($escaped, DNParser::escapeString($value));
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
     * Every valid UTF-8 value reads back from the string escapeString() writes for it, and that string follows the
     * RFC 4514 grammar.
     */
    #[Test]
    #[DataProvider('seeds')]
    public function anEscapedValueReadsBack(int $seed): void
    {
        $counter = 0;
        for ($case = 0; $case < self::CASES_PER_SEED; ++$case) {
            $value = self::randomValue($seed, $counter);
            $escaped = DNParser::escapeString($value);
            $label = sprintf('seed %d, case %d, value %s, escaped %s', $seed, $case, bin2hex($value), $escaped);

            static::assertMatchesRegularExpression(self::rfc4514String(), $escaped, $label);
            static::assertSame([[['cn', $value]]], DNParser::parseString('cn=' . $escaped), $label);
        }
    }

    /**
     * An escaped value never takes in the separators around it, in a multi-valued RDN or between RDNs.
     */
    #[Test]
    #[DataProvider('seeds')]
    public function escapedValuesKeepTheirPlaceInAName(int $seed): void
    {
        $counter = 0;
        for ($case = 0; $case < self::CASES_PER_SEED; ++$case) {
            $first = self::randomValue($seed, $counter);
            $second = self::randomValue($seed, $counter);
            $third = self::randomValue($seed, $counter);
            $dn = sprintf(
                'cn=%s+o=%s,ou=%s',
                DNParser::escapeString($first),
                DNParser::escapeString($second),
                DNParser::escapeString($third)
            );

            static::assertSame(
                [[['ou', $third]], [['cn', $first], ['o', $second]]],
                DNParser::parseString($dn),
                sprintf('seed %d, case %d, name %s', $seed, $case, $dn)
            );
        }
    }

    /**
     * The parser reads every string the RFC 4514 grammar produces, raw characters and pairs mixed, as a decoder written
     * from the specification reads it.
     */
    #[Test]
    #[DataProvider('seeds')]
    public function aStringOfTheRfc4514GrammarIsReadAsTheSpecificationDecodesIt(int $seed): void
    {
        $counter = 0;
        for ($case = 0; $case < self::CASES_PER_SEED; ++$case) {
            $string = self::randomRfc4514String($seed, $counter);
            $label = sprintf('seed %d, case %d, string %s', $seed, $case, bin2hex($string));

            static::assertMatchesRegularExpression(self::rfc4514String(), $string, $label);
            static::assertSame(
                [[['cn', bin2hex(self::decodeRfc4514String($string))]]],
                array_map(
                    static fn (array $rdn): array => array_map(
                        static fn (array $pair): array => [$pair[0], bin2hex((string) $pair[1])],
                        $rdn
                    ),
                    DNParser::parseString('cn=' . $string)
                ),
                $label
            );
        }
    }

    /**
     * The RFC 4514 "string" production, for octets.
     *
     * string = [ ( leadchar / pair ) [ *( stringchar / pair ) ( trailchar / pair ) ] ]
     */
    private static function rfc4514String(): string
    {
        $utfmb = '[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}'
            . '|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}'
            . '|\xF4[\x80-\x8F][\x80-\xBF]{2}';
        $pair = '\\\\(?:[\\\\"+,;<> #=]|[0-9A-Fa-f]{2})';
        $lead = '[\x01-\x1F\x21\x24-\x2A\x2D-\x3A\x3D\x3F-\x5B\x5D-\x7F]';
        $middle = '[\x01-\x21\x23-\x2A\x2D-\x3A\x3D\x3F-\x5B\x5D-\x7F]';
        $trail = '[\x01-\x1F\x21\x23-\x2A\x2D-\x3A\x3D\x3F-\x5B\x5D-\x7F]';

        return sprintf(
            '/\A(?:(?:%1$s|%2$s|%3$s)(?:(?:%4$s|%2$s|%3$s)*(?:%5$s|%2$s|%3$s))?)?\z/',
            $lead,
            $utfmb,
            $pair,
            $middle,
            $trail
        );
    }

    /**
     * Decode an RFC 4514 "string": a pair is the escaped character or the octet of its hexpair, any other character
     * stands for itself.
     */
    private static function decodeRfc4514String(string $string): string
    {
        return (string) preg_replace_callback(
            '/\\\\([0-9A-Fa-f]{2}|.)/s',
            static fn (array $match): string => strlen($match[1]) === 2 ? (string) hex2bin($match[1]) : $match[1],
            $string
        );
    }

    /**
     * A random valid UTF-8 value of up to ten characters drawn from ALPHABET.
     */
    private static function randomValue(int $seed, int &$counter): string
    {
        $value = '';
        $length = self::draw($seed, $counter, 11);
        for ($i = 0; $i < $length; ++$i) {
            $value .= self::ALPHABET[self::draw($seed, $counter, count(self::ALPHABET))];
        }

        return $value;
    }

    /**
     * A random string of up to ten units of the RFC 4514 "string" production: a leadchar or a pair first, a trailchar
     * or a pair last, stringchars or pairs in between.
     */
    private static function randomRfc4514String(int $seed, int &$counter): string
    {
        $classes = [
            'lead' => '/\A[\x01-\x1F\x21\x24-\x2A\x2D-\x3A\x3D\x3F-\x5B\x5D-\x7F]\z/',
            'middle' => '/\A[\x01-\x21\x23-\x2A\x2D-\x3A\x3D\x3F-\x5B\x5D-\x7F]\z/',
            'trail' => '/\A[\x01-\x1F\x21\x23-\x2A\x2D-\x3A\x3D\x3F-\x5B\x5D-\x7F]\z/',
        ];
        $specials = ['\\', '"', '+', ',', ';', '<', '>', ' ', '#', '='];
        $string = '';
        $length = self::draw($seed, $counter, 11);
        for ($i = 0; $i < $length; ++$i) {
            $class = match (true) {
                $i === 0 => $classes['lead'],
                $i === $length - 1 => $classes['trail'],
                default => $classes['middle'],
            };
            $kind = self::draw($seed, $counter, 10);
            if ($kind < 2) {
                $string .= '\\' . $specials[self::draw($seed, $counter, count($specials))];
            } elseif ($kind < 4) {
                $hex = sprintf('%02x', self::draw($seed, $counter, 256));
                $string .= '\\' . (self::draw($seed, $counter, 2) === 0 ? $hex : strtoupper($hex));
            } elseif ($kind < 5) {
                $string .= self::MULTI_OCTET[self::draw($seed, $counter, count(self::MULTI_OCTET))];
            } else {
                $string .= self::randomCharacter($seed, $counter, $class);
            }
        }

        return $string;
    }

    /**
     * A random ASCII character of a character class, one of FAVOURED_ASCII half of the time when the class allows it.
     */
    private static function randomCharacter(int $seed, int &$counter, string $class): string
    {
        if (self::draw($seed, $counter, 2) === 0) {
            $favoured = array_values(
                array_filter(self::FAVOURED_ASCII, static fn (string $c): bool => preg_match($class, $c) === 1)
            );

            return $favoured[self::draw($seed, $counter, count($favoured))];
        }
        do {
            $character = chr(1 + self::draw($seed, $counter, 127));
        } while (preg_match($class, $character) !== 1);

        return $character;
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
