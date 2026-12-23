<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use const E_USER_DEPRECATED;
use function mb_convert_encoding;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\Feature\DirectoryString;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\HostNameMatcher;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;

/**
 * The legacy common name fallback of HostNameMatcher matched the octets of a common name as they are stored, while the
 * path validator reads a common name as text, in its string type, before it checks it against the dNSName constraints
 * (PathValidationConfig::withCommonNameHostsConstrained()). A BMPString whose UCS-2 octets spell "banks.com." reads as
 * five CJK characters: the validator saw no host name in it and accepted the certificate from a sub-CA constrained to
 * corp.example, and the matcher then matched it to banks.com. A single-label common name, which the validator leaves
 * unchecked so as not to refuse the names of people, was matched too.
 *
 * The fallback now reads a common name as the validator does, and only uses one that has the syntax of a host name of
 * two labels or more: a common name the matcher matches is a common name the validator checks.
 *
 * @internal
 */
final class HostNameMatcherCommonNameTest extends TestCase
{
    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$caKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$caKey = null;
        self::$leafKey = null;
    }

    /**
     * A common name, the host, and the verdict of the fallback.
     *
     * @return iterable<string, array{AttributeValue, string, bool}>
     */
    public static function commonNames(): iterable
    {
        yield 'a BMPString whose octets spell the host' => [
            CommonNameValue::create('banks.com.', DirectoryString::BMP),
            'banks.com',
            false,
        ];
        yield 'a single label' => [CommonNameValue::create('intranet'), 'intranet', false];
        yield 'localhost' => [CommonNameValue::create('localhost'), 'localhost', false];
        yield 'a NUL inside the name' => [
            CommonNameValue::create("www.example.com\0.evil.example"),
            'www.example.com',
            false,
        ];
        yield 'a name with a space' => [CommonNameValue::create('www example.com'), 'www.example.com', false];
        yield 'a BMPString holding the host' => [
            CommonNameValue::create(self::utf16('www.example.com'), DirectoryString::BMP),
            'www.example.com',
            true,
        ];
        yield 'a UniversalString holding the host' => [
            CommonNameValue::create(self::ucs4('www.example.com'), DirectoryString::UNIVERSAL),
            'www.example.com',
            true,
        ];
        yield 'a UTF8String' => [CommonNameValue::create('www.example.com'), 'www.example.com', true];
        yield 'a PrintableString' => [
            CommonNameValue::create('www.example.com', DirectoryString::PRINTABLE),
            'www.example.com',
            true,
        ];
        yield 'a TeletexString' => [
            CommonNameValue::create('www.example.com', DirectoryString::TELETEX),
            'www.example.com',
            true,
        ];
        yield 'an absolute name' => [CommonNameValue::create('www.example.com.'), 'www.example.com', true];
        yield 'a name in upper case' => [CommonNameValue::create('WWW.Example.COM'), 'www.example.com', true];
        yield 'a wildcard' => [CommonNameValue::create('*.example.com'), 'www.example.com', true];
        yield 'a wildcard in a BMPString' => [
            CommonNameValue::create(self::utf16('*.example.com'), DirectoryString::BMP),
            'www.example.com',
            true,
        ];
        yield 'another name' => [CommonNameValue::create('www.example.net'), 'www.example.com', false];
    }

    #[Test]
    #[DataProvider('commonNames')]
    public function theFallbackReadsTheCommonNameAsText(AttributeValue $commonName, string $host, bool $expected): void
    {
        // Given
        $certificate = self::leaf($commonName, self::ca(self::constraint('example.com')));

        // When
        $withFallback = HostNameMatcher::create()->withLegacyCommonNameFallback(true)->matches($certificate, $host);
        $withoutFallback = HostNameMatcher::create()->matches($certificate, $host);

        // Then
        static::assertSame($expected, $withFallback);
        static::assertFalse($withoutFallback);
    }

    /**
     * A common name and a host outside corp.example, the only domain the sub-CA may issue for.
     *
     * @return iterable<string, array{AttributeValue, string}>
     */
    public static function commonNamesOutsideTheConstraints(): iterable
    {
        yield 'a BMPString whose octets spell the host' => [
            CommonNameValue::create('banks.com.', DirectoryString::BMP),
            'banks.com',
        ];
        yield 'a single label' => [CommonNameValue::create('intranet'), 'intranet'];
        yield 'a UTF8String' => [CommonNameValue::create('banks.com'), 'banks.com'];
        yield 'a BMPString holding the host' => [
            CommonNameValue::create(self::utf16('banks.com'), DirectoryString::BMP),
            'banks.com',
        ];
        yield 'a TeletexString' => [CommonNameValue::create('banks.com', DirectoryString::TELETEX), 'banks.com'];
        yield 'an absolute name' => [CommonNameValue::create('banks.com.'), 'banks.com'];
        yield 'a name in upper case' => [CommonNameValue::create('BANKS.COM'), 'banks.com'];
        yield 'a wildcard' => [CommonNameValue::create('*.banks.com'), 'www.banks.com'];
    }

    /**
     * A path the validator accepts with withCommonNameHostsConstrained(true) never yields a certificate the fallback
     * matches to a host outside the constraints.
     */
    #[Test]
    #[DataProvider('commonNamesOutsideTheConstraints')]
    public function aCommonNameTheFallbackMatchesIsOneTheValidatorChecks(AttributeValue $commonName, string $host): void
    {
        // Given
        $ca = self::ca(self::constraint('corp.example'));
        $leaf = self::leaf($commonName, $ca);

        // When
        [$outcome, $notices] = self::validate($ca, $leaf);
        $matched = HostNameMatcher::create()->withLegacyCommonNameFallback(true)->matches($leaf, $host);

        // Then
        static::assertSame([], $notices);
        static::assertFalse(
            $outcome === 'valid' && $matched,
            'The path is valid and the certificate is matched to ' . $host
        );
    }

    #[Test]
    public function aCommonNameWithinTheConstraintsIsAcceptedAndMatched(): void
    {
        // Given
        $ca = self::ca(self::constraint('corp.example'));
        $leaf = self::leaf(CommonNameValue::create(self::utf16('www.corp.example'), DirectoryString::BMP), $ca);

        // When
        [$outcome, $notices] = self::validate($ca, $leaf);
        $matched = HostNameMatcher::create()->withLegacyCommonNameFallback(true)->matches($leaf, 'www.corp.example');

        // Then
        static::assertSame(['valid', []], [$outcome, $notices]);
        static::assertTrue($matched);
    }

    /**
     * @return array{string, list<string>}
     */
    private static function validate(Certificate $ca, Certificate $leaf): array
    {
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3)
            ->withTrustAnchor(self::root())
            ->withCommonNameHostsConstrained(true);
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);
        try {
            CertificationPath::create($ca, $leaf)->validate($config);
            $outcome = 'valid';
        } catch (PathValidationException) {
            $outcome = 'refused';
        } finally {
            restore_error_handler();
        }

        return [$outcome, $notices];
    }

    private static function constraint(string $domain): NameConstraintsExtension
    {
        return NameConstraintsExtension::create(
            true,
            GeneralSubtrees::create(GeneralSubtree::create(DNSName::create($domain)))
        );
    }

    private static function root(): Certificate
    {
        return self::certificate(
            Name::fromString('cn=Root'),
            self::$rootKey,
            'cn=Root',
            self::$rootKey,
            Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            )
        );
    }

    private static function ca(NameConstraintsExtension $constraint): Certificate
    {
        return self::certificate(
            Name::fromString('cn=Sub CA'),
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            Extensions::create(
                BasicConstraintsExtension::create(true, true, 0),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
                $constraint
            )
        );
    }

    /**
     * A certificate without subjectAltName, whose subject is the common name alone.
     */
    private static function leaf(AttributeValue $commonName, Certificate $ca): Certificate
    {
        return self::certificate(
            Name::create(RDN::fromAttributeValues($commonName)),
            self::$leafKey,
            $ca->tbsCertificate()
                ->subject()
                ->toString(),
            self::$caKey,
            Extensions::create(BasicConstraintsExtension::create(true, false))
        );
    }

    private static function certificate(
        Name $subject,
        ?PrivateKeyInfo $subjectKey,
        string $issuer,
        ?PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        static::assertNotNull($subjectKey);
        static::assertNotNull($issuerKey);
        $certificate = TBSCertificate::create(
            $subject,
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);

        return Certificate::fromDER($certificate->toDER());
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }

    private static function utf16(string $value): string
    {
        return mb_convert_encoding($value, 'UTF-16BE', 'UTF-8');
    }

    private static function ucs4(string $value): string
    {
        return mb_convert_encoding($value, 'UCS-4BE', 'UTF-8');
    }
}
