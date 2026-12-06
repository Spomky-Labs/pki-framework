<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Time;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

/**
 * PathValidationConfig::defaultConfig() read the clock once, when the configuration was built.
 *
 * A configuration built once and shared, by a DI container or across the requests of a worker, kept accepting
 * certificates that had expired since. The default configuration now reads the clock on every validation, and only
 * create() or withDateTime() pin the reference time.
 *
 * @internal
 */
final class PathValidationClockTest extends TestCase
{
    private static ?PrivateKeyInfo $key = null;

    public static function setUpBeforeClass(): void
    {
        self::$key = PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ca-rsa.pem'))
            ->privateKeyInfo();
    }

    public static function tearDownAfterClass(): void
    {
        self::$key = null;
    }

    #[Test]
    public function theDefaultConfigurationReadsTheClockOnEveryCall(): void
    {
        $config = PathValidationConfig::defaultConfig();

        $first = $config->dateTime();
        usleep(1100);
        $second = $config->dateTime();

        static::assertGreaterThan($first, $second);
    }

    #[Test]
    public function aConfigurationDerivedFromTheDefaultOneStillReadsTheClock(): void
    {
        $config = PathValidationConfig::defaultConfig()->withMaxLength(5)->withExplicitPolicy(true);

        $first = $config->dateTime();
        usleep(1100);
        $second = $config->dateTime();

        static::assertGreaterThan($first, $second);
    }

    #[Test]
    public function anExplicitReferenceTimeIsPinned(): void
    {
        $pinned = new DateTimeImmutable('2025-01-01', new DateTimeZone('UTC'));

        $config = PathValidationConfig::defaultConfig()->withDateTime($pinned);
        static::assertSame($pinned, $config->dateTime());
        static::assertSame($pinned, $config->withMaxLength(5)->dateTime());

        $config = PathValidationConfig::create($pinned, 3);
        static::assertSame($pinned, $config->dateTime());
    }

    #[Test]
    public function aKeptDefaultConfigurationRefusesACertificateThatExpiredSinceItWasBuilt(): void
    {
        $config = PathValidationConfig::defaultConfig();
        $builtAt = new DateTimeImmutable();
        $notAfter = new DateTimeImmutable('@' . ($builtAt->getTimestamp() + 1));
        [$root, $leaf] = self::path($notAfter);
        while (microtime(true) <= $notAfter->getTimestamp() + 0.01) {
            usleep(10000);
        }
        $path = CertificationPath::create($root, $leaf);

        static::assertSame(
            $leaf,
            $path->validate($config->withTrustAnchor($root)->withDateTime($builtAt))
                ->certificate()
        );
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('Certificate has expired.');
        $path->validate($config->withTrustAnchor($root));
    }

    /**
     * @return array{Certificate, Certificate}
     */
    private static function path(DateTimeImmutable $notAfter): array
    {
        $subject = Name::fromString('cn=Test Root');
        $root = TBSCertificate::create(
            $subject,
            self::$key->publicKeyInfo(),
            $subject,
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withSerialNumber('1')
            ->withAdditionalExtensions(BasicConstraintsExtension::create(true, true))
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$key);
        $leaf = TBSCertificate::create(
            Name::fromString('cn=leaf'),
            self::$key->publicKeyInfo(),
            $subject,
            Validity::create(Time::fromString('now - 1 hour'), Time::create($notAfter))
        )
            ->withSerialNumber('2')
            ->withIssuerCertificate($root)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$key);

        return [$root, $leaf];
    }
}
