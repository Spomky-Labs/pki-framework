<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use function count;
use Iterator;
use function mb_chr;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\X501\DN\DNParser;
use function sprintf;
use UnexpectedValueException;

/**
 * DNParser::escapeString() gave an empty string for a value that is not valid UTF-8, because its preg_replace()
 * calls use the "u" modifier. RFC 4514 section 3 restricts the string representation of a distinguished name to UTF-8
 * encoded Unicode characters, and a hexpair stands for an octet of a character (section 4): octets that are not valid
 * UTF-8 have no escaped form. escapeString() now refuses them, the attribute values writing such a value in the number
 * sign form instead (see NonUtf8AttributeValueStringTest). A valid UTF-8 value is escaped as before.
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/155
 * @see https://www.rfc-editor.org/rfc/rfc4514#section-3
 *
 * @internal
 */
final class EscapeStringInvalidUtf8Test extends TestCase
{
    /**
     * Characters drawn by the property: every character escapeString() escapes, controls, and multi-octet characters
     * of each class it escapes or leaves alone (format, private use, unassigned, combining, separators).
     */
    private const ALPHABET = [
        ',', '+', '"', '\\', '<', '>', ';', '=', '#', '#', ' ', ' ',
        'a', 'Z', '0', '9', '-', '.', '!', '*', '~', "'", '(',
        "\x00", "\x01", "\t", "\n", "\x1F", "\x7F",
        "\u{80}", "\u{9F}", "\u{A0}", "\u{AD}", "\u{E9}", "\u{301}", "\u{200B}", "\u{2028}", "\u{20AC}", "\u{E000}",
        "\u{378}", "\u{FEFF}", "\u{FFFD}", "\u{FFFF}", "\u{1F600}", "\u{E0001}", "\u{10FFFF}",
    ];

    private const SEEDS = 16;

    private const CASES_PER_SEED = 64;

    /**
     * @return Iterator<string, array{string}>
     */
    public static function invalidValues(): Iterator
    {
        yield 'a lone latin-1 octet' => ["Caf\xE9"];
        yield 'a trailing 0xFF' => ["root\xFF"];
        yield 'a run of invalid octets' => ["a\xFE\xFFb"];
        yield 'a truncated sequence' => ["a\xE2\x82"];
        yield 'valid UTF-8 beside an invalid octet' => ["Caf\xC3\xA9\xE9"];
        yield 'special characters beside an invalid octet' => ["a,b\xFF"];
        yield 'a leading space and an invalid octet' => [" a \xFF"];
        yield 'a leading hash and an invalid octet' => ["#a\xFF"];
        yield 'a continuation octet alone' => ["\x80"];
        yield 'an overlong encoding' => ["\xC0\xAF"];
        yield 'an encoded surrogate' => ["\xED\xA0\x80"];
        yield 'a code point above U+10FFFF' => ["\xF4\x90\x80\x80"];
    }

    #[Test]
    #[DataProvider('invalidValues')]
    public function escapeStringRefusesAValueThatIsNotUtf8(string $value): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('is not valid UTF-8');

        DNParser::escapeString($value);
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function validValues(): Iterator
    {
        yield 'empty' => ['', ''];
        yield 'plain' => ['root', 'root'];
        yield 'special characters' => [',+"\\<>;', '\,\+\"\\\\\<\>\;'];
        yield 'equals and a non-leading hash' => ['a=b#c', 'a=b#c'];
        yield 'leading and trailing spaces' => ['  a  ', '\  a \ '];
        yield 'leading hash' => ['#a', '\#a'];
        yield 'two-octet character' => ["Caf\u{E9}", "Caf\u{E9}"];
        yield 'controls' => ["\x00\n\x7F", '\00\0A\7F'];
        yield 'format character' => ["a\u{200B}b", 'a\E2\80\8Bb'];
        yield 'private use character' => ["\u{E000}", '\EE\80\80'];
        yield 'astral character' => ["\u{1F600}", "\u{1F600}"];
    }

    #[Test]
    #[DataProvider('validValues')]
    public function escapeStringEscapesAValidUtf8ValueAsBefore(string $value, string $expected): void
    {
        static::assertSame($expected, DNParser::escapeString($value));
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
     * escapeString() writes every valid UTF-8 value exactly as the implementation of version 1.6.4 did.
     */
    #[Test]
    #[DataProvider('seeds')]
    public function escapeStringWritesEveryValidUtf8ValueAsVersion164Did(int $seed): void
    {
        $counter = 0;
        for ($case = 0; $case < self::CASES_PER_SEED; ++$case) {
            $value = self::randomValue($seed, $counter);

            static::assertSame(
                self::escapeStringOfVersion164($value),
                DNParser::escapeString($value),
                sprintf('seed %d, case %d, value %s', $seed, $case, bin2hex($value))
            );
        }
    }

    /**
     * DNParser::escapeString() as released in version 1.6.4, with its comments taken out: the characters ",", "+",
     * """, "\", "<", ">" and ";", a trailing space, a leading space or "#", then every octet of each character of the
     * Unicode category C written as a hexpair.
     */
    private static function escapeStringOfVersion164(string $str): string
    {
        $str = preg_replace('/([,\+"\\\<\>;])/u', '\\\\$1', $str);
        $str = preg_replace('/( )$/u', '\\\\$1', (string) $str);
        $str = preg_replace('/^([ #])/u', '\\\\$1', (string) $str);
        $str = preg_replace_callback(
            '/([\pC])/u',
            function ($m) {
                $octets = mb_str_split(bin2hex($m[1]), 2, '8bit');
                return implode('', array_map(static fn ($octet): string => '\\' . mb_strtoupper($octet, '8bit'), $octets));
            },
            (string) $str
        );
        return (string) $str;
    }

    /**
     * A random valid UTF-8 value of up to twelve characters, each one drawn from ALPHABET or any Unicode scalar value.
     */
    private static function randomValue(int $seed, int &$counter): string
    {
        $value = '';
        $length = self::draw($seed, $counter, 13);
        for ($i = 0; $i < $length; ++$i) {
            if (self::draw($seed, $counter, 2) === 0) {
                $value .= self::ALPHABET[self::draw($seed, $counter, count(self::ALPHABET))];
                continue;
            }
            $codePoint = match (self::draw($seed, $counter, 3)) {
                0 => self::draw($seed, $counter, 0x80),
                1 => self::draw($seed, $counter, 0x10000),
                default => self::draw($seed, $counter, 0x110000),
            };
            $value .= ($codePoint >= 0xD800 && $codePoint <= 0xDFFF) ? "\u{FFFD}" : mb_chr($codePoint, 'UTF-8');
        }

        return $value;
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
