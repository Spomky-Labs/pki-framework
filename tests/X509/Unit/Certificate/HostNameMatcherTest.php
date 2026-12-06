<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Unit\Certificate;

use function implode;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\HostNameMatcher;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\IPv4Address;
use SpomkyLabs\Pki\X509\GeneralName\IPv6Address;
use SpomkyLabs\Pki\X509\GeneralName\OtherName;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;
use function str_repeat;

/**
 * @internal
 */
final class HostNameMatcherTest extends TestCase
{
    private static ?PrivateKeyInfo $key = null;

    public static function tearDownAfterClass(): void
    {
        self::$key = null;
    }

    /**
     * Subject alternative names (null for no extension), subject, host, verdict by default, verdict with the legacy
     * common name fallback.
     *
     * @return iterable<string, array{null|list<GeneralName>, string, string, bool, bool}>
     */
    public static function hosts(): iterable
    {
        $long = implode('.', [str_repeat('a', 63), str_repeat('b', 63), str_repeat('c', 63), str_repeat('d', 61)]);

        yield 'the same name' => [[DNSName::create('example.com')], 'o=Test', 'example.com', true, true];
        yield 'a host in upper case' => [[DNSName::create('example.com')], 'o=Test', 'EXAMPLE.COM', true, true];
        yield 'a presented name in mixed case' => [[DNSName::create('ExAmPlE.CoM')], 'o=Test', 'example.com', true, true];
        yield 'a host below the name' => [[DNSName::create('example.com')], 'o=Test', 'www.example.com', false, false];
        yield 'a host above the name' => [[DNSName::create('www.example.com')], 'o=Test', 'example.com', false, false];
        yield 'a sibling of the name' => [
            [DNSName::create('www.example.com')],
            'o=Test',
            'mail.example.com',
            false,
            false,
        ];
        yield 'a host ending like the name' => [[DNSName::create('example.com')], 'o=Test', 'myexample.com', false, false];
        yield 'the second name' => [
            [DNSName::create('example.net'), DNSName::create('example.com')],
            'o=Test',
            'example.com',
            true,
            true,
        ];
        yield 'an absolute host' => [[DNSName::create('example.com')], 'o=Test', 'example.com.', true, true];
        yield 'an absolute presented name' => [[DNSName::create('example.com.')], 'o=Test', 'example.com', true, true];
        yield 'both absolute' => [[DNSName::create('example.com.')], 'o=Test', 'example.com.', true, true];
        yield 'a single label' => [[DNSName::create('localhost')], 'o=Test', 'localhost', true, true];
        yield 'an underscore' => [[DNSName::create('a_b.example.com')], 'o=Test', 'a_b.example.com', true, true];
        yield 'a name of 253 characters' => [[DNSName::create($long)], 'o=Test', $long, true, true];

        yield 'a wildcard' => [[DNSName::create('*.example.com')], 'o=Test', 'www.example.com', true, true];
        yield 'a wildcard, host in upper case' => [
            [DNSName::create('*.example.com')],
            'o=Test',
            'WWW.EXAMPLE.COM',
            true,
            true,
        ];
        yield 'a wildcard in mixed case' => [[DNSName::create('*.ExAmPlE.com')], 'o=Test', 'www.example.com', true, true];
        yield 'a wildcard and its parent' => [[DNSName::create('*.example.com')], 'o=Test', 'example.com', false, false];
        yield 'a wildcard and two labels' => [
            [DNSName::create('*.example.com')],
            'o=Test',
            'a.b.example.com',
            false,
            false,
        ];
        yield 'an absolute wildcard' => [[DNSName::create('*.example.com.')], 'o=Test', 'www.example.com', true, true];
        yield 'a wildcard and an absolute host' => [
            [DNSName::create('*.example.com')],
            'o=Test',
            'www.example.com.',
            true,
            true,
        ];
        yield 'a wildcard and an underscore' => [
            [DNSName::create('*.example.com')],
            'o=Test',
            'a_b.example.com',
            true,
            true,
        ];
        yield 'a wildcard ending a label' => [[DNSName::create('f*.example.com')], 'o=Test', 'foo.example.com', false, false];
        yield 'a wildcard starting a label' => [
            [DNSName::create('*o.example.com')],
            'o=Test',
            'foo.example.com',
            false,
            false,
        ];
        yield 'a wildcard inside a label' => [
            [DNSName::create('f*o.example.com')],
            'o=Test',
            'foo.example.com',
            false,
            false,
        ];
        yield 'two wildcards' => [[DNSName::create('*.*.example.com')], 'o=Test', 'a.b.example.com', false, false];
        yield 'a wildcard after the first label' => [
            [DNSName::create('www.*.example.com')],
            'o=Test',
            'www.a.example.com',
            false,
            false,
        ];
        yield 'a wildcard over a top-level domain' => [[DNSName::create('*.com')], 'o=Test', 'example.com', false, false];
        yield 'a wildcard over a single label' => [[DNSName::create('*.localhost')], 'o=Test', 'a.localhost', false, false];
        yield 'a wildcard over a public suffix' => [[DNSName::create('*.co.uk')], 'o=Test', 'example.co.uk', true, true];
        yield 'a lone wildcard' => [[DNSName::create('*')], 'o=Test', 'localhost', false, false];

        yield 'an A-label' => [
            [DNSName::create('xn--bcher-kva.example')],
            'o=Test',
            'xn--bcher-kva.example',
            true,
            true,
        ];
        yield 'an A-label in upper case' => [
            [DNSName::create('xn--bcher-kva.example')],
            'o=Test',
            'XN--BCHER-KVA.EXAMPLE',
            true,
            true,
        ];
        yield 'a wildcard and an A-label' => [
            [DNSName::create('*.example.com')],
            'o=Test',
            'xn--bcher-kva.example.com',
            true,
            true,
        ];

        yield 'an IPv4 address' => [[IPv4Address::create('192.0.2.1')], 'o=Test', '192.0.2.1', true, true];
        yield 'another IPv4 address' => [[IPv4Address::create('192.0.2.1')], 'o=Test', '192.0.2.2', false, false];
        yield 'an IPv4 address among names' => [
            [DNSName::create('example.com'), IPv4Address::create('192.0.2.1')],
            'o=Test',
            '192.0.2.1',
            true,
            true,
        ];
        yield 'an IPv4 address in a dNSName' => [[DNSName::create('192.0.2.1')], 'o=Test', '192.0.2.1', false, false];
        yield 'an IPv4 address with a mask' => [
            [IPv4Address::create('192.0.2.0', '255.255.255.0')],
            'o=Test',
            '192.0.2.0',
            false,
            false,
        ];
        yield 'an IPv4-mapped IPv6 address' => [
            [IPv4Address::create('192.0.2.1')],
            'o=Test',
            '::ffff:192.0.2.1',
            false,
            false,
        ];
        yield 'an IPv6 address' => [
            [IPv6Address::create('2001:db8::1')],
            'o=Test',
            '2001:DB8:0:0:0:0:0:1',
            true,
            true,
        ];
        yield 'another IPv6 address' => [[IPv6Address::create('2001:db8::1')], 'o=Test', '2001:db8::2', false, false];
        yield 'a host name and an IP address' => [
            [IPv4Address::create('192.0.2.1')],
            'o=Test',
            'example.com',
            false,
            false,
        ];

        yield 'no extension, a common name' => [null, 'cn=example.com', 'example.com', false, true];
        yield 'no extension, a common name in upper case' => [null, 'cn=EXAMPLE.com', 'example.com', false, true];
        yield 'no extension, a wildcard common name' => [null, 'cn=*.example.com', 'www.example.com', false, true];
        yield 'no extension, another common name' => [null, 'cn=example.com', 'example.net', false, false];
        yield 'no extension, the second common name' => [
            null,
            'cn=example.com,o=Test,cn=example.net',
            'example.com',
            false,
            true,
        ];
        yield 'no extension, no common name' => [null, 'o=Test', 'example.com', false, false];
        yield 'no extension, an IP address in the common name' => [null, 'cn=192.0.2.1', '192.0.2.1', false, false];
        yield 'an email address, a common name' => [
            [RFC822Name::create('admin@example.com')],
            'cn=example.com',
            'example.com',
            false,
            true,
        ];
        yield 'a dNSName, a common name' => [
            [DNSName::create('example.net')],
            'cn=example.com',
            'example.com',
            false,
            false,
        ];
        yield 'an iPAddress, a common name' => [
            [IPv4Address::create('192.0.2.1')],
            'cn=example.com',
            'example.com',
            false,
            false,
        ];
        yield 'a URI, a common name' => [
            [UniformResourceIdentifier::create('https://example.com/')],
            'cn=example.com',
            'example.com',
            false,
            false,
        ];
        yield 'an SRV name, a common name' => [
            [OtherName::create('1.3.6.1.5.5.7.8.7', IA5String::create('_https.example.com'))],
            'cn=example.com',
            'example.com',
            false,
            false,
        ];
    }

    /**
     * @param null|list<GeneralName> $names
     */
    #[Test]
    #[DataProvider('hosts')]
    public function aHostIsMatched(
        ?array $names,
        string $subject,
        string $host,
        bool $expected,
        bool $expectedWithFallback
    ): void {
        $certificate = self::certificate($names, $subject);
        $matcher = HostNameMatcher::create();

        static::assertSame($expected, $matcher->matches($certificate, $host));
        static::assertSame(
            $expectedWithFallback,
            $matcher->withLegacyCommonNameFallback(true)
                ->matches($certificate, $host)
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidHosts(): iterable
    {
        yield 'an empty string' => [''];
        yield 'a dot' => ['.'];
        yield 'two trailing dots' => ['example.com..'];
        yield 'an empty label' => ['example..com'];
        yield 'a leading dot' => ['.example.com'];
        yield 'a label starting with a hyphen' => ['-example.com'];
        yield 'a label ending with a hyphen' => ['example-.com'];
        yield 'a label of 64 characters' => [str_repeat('a', 64) . '.example'];
        yield 'a name of 254 characters' => [
            implode('.', [str_repeat('a', 63), str_repeat('b', 63), str_repeat('c', 63), str_repeat('d', 62)]),
        ];
        yield 'a space' => ['exa mple.com'];
        yield 'a wildcard' => ['*.example.com'];
        yield 'a trailing line feed' => ["example.com\n"];
        yield 'a NUL byte' => ["example.com\0.evil.example"];
        yield 'a port' => ['example.com:443'];
        yield 'a URL' => ['https://example.com/'];
        yield 'a slash' => ['example.com/'];
        yield 'three numbers' => ['192.0.2'];
        yield 'a shortened IPv4 address' => ['127.1'];
        yield 'a leading zero' => ['192.0.2.01'];
        yield 'an absolute IPv4 address' => ['192.0.2.1.'];
        yield 'a hexadecimal number' => ['0x7f.1'];
        yield 'a numeric top-level domain' => ['example.123'];
        yield 'a hexadecimal top-level domain' => ['example.0x'];
        yield 'an IPv6 address in brackets' => ['[2001:db8::1]'];
        yield 'an IPv6 address with a zone' => ['fe80::1%eth0'];
    }

    #[Test]
    #[DataProvider('invalidHosts')]
    public function aHostThatIsNeitherANameNorAnAddressIsRefused(string $host): void
    {
        $certificate = self::certificate([DNSName::create('example.com')], 'o=Test');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The host must be a host name or an IP address.');
        HostNameMatcher::create()->matches($certificate, $host);
    }

    #[Test]
    public function anInternationalizedHostIsGivenWithALabels(): void
    {
        $certificate = self::certificate([DNSName::create('xn--bcher-kva.example')], 'o=Test');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('An internationalized host name must be given in its ASCII form.');
        HostNameMatcher::create()->matches($certificate, 'bücher.example');
    }

    #[Test]
    public function theFallbackIsEnabledOnACopy(): void
    {
        $certificate = self::certificate(null, 'cn=example.com');
        $matcher = HostNameMatcher::create();
        $withFallback = $matcher->withLegacyCommonNameFallback(true);

        static::assertNotSame($matcher, $withFallback);
        static::assertFalse($matcher->matches($certificate, 'example.com'));
        static::assertTrue($withFallback->matches($certificate, 'example.com'));
        static::assertFalse(
            $withFallback->withLegacyCommonNameFallback(false)
                ->matches($certificate, 'example.com')
        );
    }

    /**
     * @param null|list<GeneralName> $names
     */
    private static function certificate(?array $names, string $subject): Certificate
    {
        self::$key ??= PrivateKeyInfo::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ec.pem'));
        $tbsCertificate = TBSCertificate::create(
            Name::fromString($subject),
            self::$key->publicKeyInfo(),
            Name::fromString('cn=Issuer'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )->withSerialNumber(1);
        if ($names !== null) {
            $tbsCertificate = $tbsCertificate->withAdditionalExtensions(
                SubjectAlternativeNameExtension::create(false, GeneralNames::create(...$names))
            );
        }
        $certificate = $tbsCertificate->sign(ECDSAWithSHA256AlgorithmIdentifier::create(), self::$key);

        return Certificate::fromDER($certificate->toDER());
    }
}
