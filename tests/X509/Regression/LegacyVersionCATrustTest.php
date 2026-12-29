<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use DateTimeZone;
use const E_USER_DEPRECATED;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\UniqueIdentifier;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use function sprintf;

/**
 * withLegacyV1IntermediatesTrusted() lets a version 1 or 2 certificate, which cannot carry basicConstraints, act as
 * a CA. It took every certificate whose version is not 3 as such, including a version field of 3 or -1 and a
 * version 1 certificate carrying basicConstraints cA:FALSE. Those still validate, with a deprecation notice, and will
 * be refused in 2.0.0. Without the flag they are refused as before.
 *
 * @internal
 */
final class LegacyVersionCATrustTest extends TestCase
{
    private const NOT_V3 = 'Certificate is not a v3 certificate and cannot be verified as a CA certificate.';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $intermediateKey = null;

    private static ?Certificate $root = null;

    private static ?Certificate $leaf = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$intermediateKey = self::key('acme-interm-rsa');
        $leafKey = self::key('acme-rsa');
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        self::$root = TBSCertificate::create(
            Name::fromString('cn=Root'),
            self::$rootKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            self::validity()
        )
            ->withSerialNumber(1)
            ->withExtensions(Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            ))
            ->sign($algorithm, self::$rootKey);
        self::$leaf = TBSCertificate::create(
            Name::fromString('cn=Leaf'),
            $leafKey->publicKeyInfo(),
            Name::fromString('cn=Intermediate'),
            self::validity()
        )
            ->withSerialNumber(3)
            ->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, false)))
            ->sign($algorithm, self::$intermediateKey);
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$intermediateKey = null;
        self::$root = null;
        self::$leaf = null;
    }

    /**
     * @return Iterator<string, array{int, null|bool, string}>
     */
    public static function overreachingProvider(): Iterator
    {
        yield 'version field 3, basicConstraints cA:FALSE' => [3, false, self::versionNotice(3)];
        yield 'version field -1, basicConstraints cA:FALSE' => [-1, false, self::versionNotice(-1)];
        yield 'version 1, basicConstraints cA:FALSE' => [
            TBSCertificate::VERSION_1,
            false,
            self::extensionsNotice(1),
        ];
        yield 'version 2, basicConstraints cA:FALSE' => [
            TBSCertificate::VERSION_2,
            false,
            self::extensionsNotice(2),
        ];
        yield 'version 1, basicConstraints cA:TRUE' => [TBSCertificate::VERSION_1, true, self::extensionsNotice(1)];
        yield 'version field 3, no extensions' => [3, null, self::versionNotice(3)];
        yield 'version field 3, basicConstraints cA:TRUE' => [3, true, self::versionNotice(3)];
    }

    #[Test]
    #[DataProvider('overreachingProvider')]
    public function theFlagStillTrustsACertificateBeyondVersion1And2WithANotice(
        int $version,
        ?bool $cA,
        string $expectedNotice
    ): void {
        $intermediate = self::intermediate($version, $cA);

        [$result, $notices] = self::collect(static fn (): PathValidationResult => self::validate($intermediate, true));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([$expectedNotice], $notices);
    }

    /**
     * @return Iterator<string, array{int, null|bool}>
     */
    public static function overreachingCertificateProvider(): Iterator
    {
        foreach (self::overreachingProvider() as $name => [$version, $cA]) {
            yield $name => [$version, $cA];
        }
    }

    #[Test]
    #[DataProvider('overreachingCertificateProvider')]
    public function withoutTheFlagSuchACertificateIsStillRefused(int $version, ?bool $cA): void
    {
        $intermediate = self::intermediate($version, $cA);

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(self::NOT_V3);
        self::validate($intermediate, false);
    }

    #[Test]
    public function theFlagStillTrustsAVersion1CertificateSilently(): void
    {
        $intermediate = self::intermediate(TBSCertificate::VERSION_1, null);

        [$result, $notices] = self::collect(static fn (): PathValidationResult => self::validate($intermediate, true));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([], $notices);
    }

    #[Test]
    public function theFlagStillTrustsAVersion2CertificateSilently(): void
    {
        $intermediate = self::intermediate(TBSCertificate::VERSION_2, null, true);

        [$result, $notices] = self::collect(static fn (): PathValidationResult => self::validate($intermediate, true));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([], $notices);
    }

    #[Test]
    public function aVersion3EndEntityCertificateIsStillRefusedWithTheFlag(): void
    {
        $intermediate = self::intermediate(TBSCertificate::VERSION_3, false);

        [$exception, $notices] = self::collect(static function () use ($intermediate): ?PathValidationException {
            try {
                self::validate($intermediate, true);
            } catch (PathValidationException $e) {
                return $e;
            }
            return null;
        });

        static::assertInstanceOf(PathValidationException::class, $exception);
        static::assertSame('Certificate is not a CA certificate.', $exception->getMessage());
        static::assertSame([], $notices);
    }

    #[Test]
    public function aVersion3CACertificateValidatesSilentlyWithTheFlag(): void
    {
        $intermediate = self::intermediate(TBSCertificate::VERSION_3, true);

        [$result, $notices] = self::collect(static fn (): PathValidationResult => self::validate($intermediate, true));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([], $notices);
    }

    private static function validate(Certificate $intermediate, bool $legacyTrusted): PathValidationResult
    {
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-06-01 12:00:00', new DateTimeZone('UTC')), 3)
            ->withTrustAnchor(self::$root)
            ->withLegacyV1IntermediatesTrusted($legacyTrusted);

        return CertificationPath::create(self::$root, $intermediate, self::$leaf)->validate($config);
    }

    /**
     * The intermediate certificate as a relying party gets it: signed by the root, then decoded. Building and
     * decoding a certificate outside its version raise notices of their own, which are not the subject here.
     */
    private static function intermediate(int $version, ?bool $cA, bool $uniqueID = false): Certificate
    {
        $tbs = TBSCertificate::create(
            Name::fromString('cn=Intermediate'),
            self::$intermediateKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            self::validity()
        )->withSerialNumber(2);
        if ($cA !== null) {
            $tbs = $tbs->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, $cA)));
        }
        if ($uniqueID) {
            $tbs = $tbs->withSubjectUniqueID(UniqueIdentifier::fromString('intermediate'));
        }
        [$cert] = self::collect(
            static fn (): Certificate => Certificate::fromDER(
                $tbs->withVersion($version)
                    ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey)
                    ->toDER()
            )
        );

        return $cert;
    }

    /**
     * Run the callable, collecting the deprecation notices it raises.
     *
     * @template T
     *
     * @param callable(): T $callable
     *
     * @return array{T, list<string>}
     */
    private static function collect(callable $callable): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $callable();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function versionNotice(int $version): string
    {
        return sprintf(
            'Trusting a certificate with version field %d as a legacy version 1 CA certificate is deprecated and will '
            . 'be refused in 2.0.0. Only version 1 and 2 certificates without extensions can be trusted that way.',
            $version
        );
    }

    private static function extensionsNotice(int $version): string
    {
        return sprintf(
            'Trusting a version %d certificate carrying extensions as a legacy version 1 CA certificate is deprecated '
            . 'and will be refused in 2.0.0. Only version 1 and 2 certificates without extensions can be trusted that '
            . 'way.',
            $version
        );
    }

    private static function validity(): Validity
    {
        return Validity::fromStrings('2026-01-01 00:00:00', '2027-01-01 00:00:00', 'UTC');
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
