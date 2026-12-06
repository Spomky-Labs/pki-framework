<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\X501\ASN1\Name;
use function sprintf;
use Throwable;
use UnexpectedValueException;

/**
 * Name::fromString() accepted three malformed strings: an OID arc with a leading zero, which RFC 4512 numericoid does
 * not allow, octets after the encoded value of a hexstring, which RFC 4514 defines as the encoding of one value, and
 * a quoted value with no closing quotation mark, which took the rest of the string. They are still read as before,
 * with a deprecation notice, and will be refused in 2.0.0.
 *
 * @internal
 */
final class MalformedDistinguishedNameStringTest extends TestCase
{
    private const LEADING_ZERO = 'A leading zero in an arc of the attribute type %s is deprecated and will be refused '
        . 'in 2.0.0. The type is kept as written.';

    private const HEX_TRAILING_DATA = 'Data after the encoded value in the hexstring of attribute %s is deprecated and '
        . 'will be refused in 2.0.0. Only the first value is read.';

    private const UNCLOSED_QUOTE = 'A quoted attribute value with no closing quotation mark is deprecated and will be '
        . 'refused in 2.0.0. The value takes the rest of the string.';

    /**
     * @return Iterator<string, array{string, string, string, string}>
     */
    public static function deprecatedStrings(): Iterator
    {
        $victim = '3011310f300d06035504030c0656696374696d';
        yield 'leading zero in the last arc' => [
            '2.5.4.03=Victim',
            $victim,
            '2.5.4.03=Victim',
            sprintf(self::LEADING_ZERO, '2.5.4.03'),
        ];
        yield 'leading zero in an inner arc' => [
            'OID.2.05.4.3=Victim',
            $victim,
            '2.05.4.3=Victim',
            sprintf(self::LEADING_ZERO, '2.05.4.3'),
        ];
        yield 'leading zero in the first arc' => [
            '02.5.4.3=Victim',
            $victim,
            '02.5.4.3=Victim',
            sprintf(self::LEADING_ZERO, '02.5.4.3'),
        ];
        yield 'octets after the value' => [
            'cn=#0c0656696374696dffff',
            $victim,
            'cn=Victim',
            sprintf(self::HEX_TRAILING_DATA, 'cn'),
        ];
        yield 'a second value' => [
            'cn=#0c0656696374696d0c03457669',
            $victim,
            'cn=Victim',
            sprintf(self::HEX_TRAILING_DATA, 'cn'),
        ];
        yield 'octets after the value, then another RDN' => [
            '2.5.4.3=#0c0656696374696d00,o=Corp',
            '3020310d300b060355040a0c04436f7270310f300d06035504030c0656696374696d',
            'cn=Victim,o=Corp',
            sprintf(self::HEX_TRAILING_DATA, '2.5.4.3'),
        ];
        yield 'unclosed quote' => ['cn="Victim', $victim, 'cn=Victim', self::UNCLOSED_QUOTE];
        yield 'unclosed quote taking the next RDN' => [
            'cn="Victim,o=Evil Corp',
            '301d311b301906035504030c1256696374696d2c6f3d4576696c20436f7270',
            'cn=Victim\,o=Evil Corp',
            self::UNCLOSED_QUOTE,
        ];
        yield 'lone quote' => ['cn="', '300b3109300706035504030c00', 'cn=', self::UNCLOSED_QUOTE];
    }

    #[Test]
    #[DataProvider('deprecatedStrings')]
    public function aMalformedStringIsReadAsBeforeWithANotice(
        string $dn,
        string $der,
        string $string,
        string $notice
    ): void {
        [$name, $notices] = self::parse($dn);

        static::assertInstanceOf(Name::class, $name);
        static::assertSame($der, bin2hex($name->toASN1()->toDER()));
        static::assertSame($string, $name->toString());
        static::assertSame([$notice], $notices);
    }

    #[Test]
    public function theTypeWithALeadingZeroIsStillNotTheTypeWithout(): void
    {
        [$name] = self::parse('2.5.4.03=Victim');

        static::assertFalse($name->equals(Name::fromString('cn=Victim')));
    }

    /**
     * @return Iterator<string, array{string, string, string}>
     */
    public static function wellFormedStrings(): Iterator
    {
        $victim = '3011310f300d06035504030c0656696374696d';
        yield 'name' => ['cn=Victim', $victim, 'cn=Victim'];
        yield 'dotted OID' => ['2.5.4.3=Victim', $victim, 'cn=Victim'];
        yield 'zero arc' => ['2.5.4.0=Victim', '3011310f300d06035504000c0656696374696d', 'objectClass=Victim'];
        yield 'arc ending in zero' => [
            '2.5.4.10=Victim',
            '3011310f300d060355040a0c0656696374696d',
            'o=Victim',
        ];
        yield 'zero first arc' => [
            '0.9.2342.19200300.100.1.25=example',
            '301931173015060a0992268993f22c6401190c076578616d706c65',
            'dc=example',
        ];
        yield 'hexstring' => ['cn=#0C0656696374696D', $victim, 'cn=Victim'];
        yield 'hexstring, then another RDN' => [
            'cn=#0c0656696374696d,o=Corp',
            '3020310d300b060355040a0c04436f7270310f300d06035504030c0656696374696d',
            'cn=Victim,o=Corp',
        ];
        yield 'quoted' => ['cn="Victim"', $victim, 'cn=Victim'];
        yield 'quoted with a comma' => [
            'cn="Victim,o=Evil Corp"',
            '301d311b301906035504030c1256696374696d2c6f3d4576696c20436f7270',
            'cn=Victim\,o=Evil Corp',
        ];
        yield 'quoted with an escaped quote' => [
            'cn="Vic\"tim"',
            '30123110300e06035504030c075669632274696d',
            'cn=Vic\"tim',
        ];
        yield 'empty quoted' => ['cn=""', '300b3109300706035504030c00', 'cn='];
    }

    #[Test]
    #[DataProvider('wellFormedStrings')]
    public function aWellFormedStringIsSilent(string $dn, string $der, string $string): void
    {
        [$name, $notices] = self::parse($dn);

        static::assertInstanceOf(Name::class, $name);
        static::assertSame($der, bin2hex($name->toASN1()->toDER()));
        static::assertSame($string, $name->toString());
        static::assertSame([], $notices);
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function refusedStrings(): Iterator
    {
        yield 'stray quote' => ['cn=Victim"', 'Unexpected quotation.'];
        yield 'text after the closing quote' => ['cn="Vic"tim', 'Parser finished before the end of string'];
        yield 'escape at the end of a quoted value' => ['cn="Victim\\', 'Unexpected end of escape sequence.'];
        yield 'empty hexstring' => ['cn=#', 'Invalid hexstring.'];
        yield 'truncated hexstring' => ['cn=#0c', 'Invalid DER encoding from hexstring.'];
        yield 'odd hexstring' => ['cn=#0c0656696374696d0', 'Parser finished before the end of string'];
    }

    #[Test]
    #[DataProvider('refusedStrings')]
    public function aStringRefusedBeforeIsStillRefused(string $dn, string $message): void
    {
        [$result, $notices] = self::parse($dn);

        static::assertInstanceOf(UnexpectedValueException::class, $result);
        static::assertStringContainsString($message, $result->getMessage());
        static::assertSame([], $notices);
    }

    /**
     * Parse a string, collecting every error it raises, so that a deprecation case raises its notice and nothing else.
     *
     * @return array{mixed, list<string>}
     */
    private static function parse(string $dn): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        });

        try {
            $result = Name::fromString($dn);
        } catch (Throwable $e) {
            $result = $e;
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }
}
