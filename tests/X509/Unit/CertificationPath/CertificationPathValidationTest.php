<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Unit\CertificationPath;

use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidator;

/**
 * @internal
 */
final class CertificationPathValidationTest extends TestCase
{
    private static ?CertificationPath $_path;

    public static function setUpBeforeClass(): void
    {
        $certs = [
            Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ca.pem')),
            Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-interm-ecdsa.pem')),
            Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ecdsa.pem')),
        ];
        self::$_path = CertificationPath::create(...$certs);
    }

    public static function tearDownAfterClass(): void
    {
        self::$_path = null;
    }

    #[Test]
    public function validateDefault(): PathValidationResult
    {
        $config = PathValidationConfig::defaultConfig()
            ->withDateTime(new DateTimeImmutable('2025-01-01', new DateTimeZone('UTC')));
        $result = self::$_path->validate($config);
        static::assertInstanceOf(PathValidationResult::class, $result);
        return $result;
    }

    #[Test]
    #[Depends('validateDefault')]
    public function verifyResult(?PathValidationResult $result = null): void
    {
        $expected_cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ecdsa.pem'));
        static::assertEquals($expected_cert, $result->certificate());
    }

    #[Test]
    public function validateExpired(): void
    {
        $config = PathValidationConfig::defaultConfig()->withDateTime(new DateTimeImmutable('2026-01-03', new DateTimeZone('UTC')));
        $this->expectException(PathValidationException::class);
        self::$_path->validate($config);
    }

    #[Test]
    public function validateNotBeforeFail(): void
    {
        $config = PathValidationConfig::defaultConfig()->withDateTime(new DateTimeImmutable('2015-12-31', new DateTimeZone('UTC')));
        $this->expectException(PathValidationException::class);
        self::$_path->validate($config);
    }

    #[Test]
    public function validatePathLengthFail(): void
    {
        $config = PathValidationConfig::defaultConfig()
            ->withDateTime(new DateTimeImmutable('2025-01-01', new DateTimeZone('UTC')))
            ->withMaxLength(0);
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('Certification path length exceeded.');
        self::$_path->validate($config);
    }

    #[Test]
    public function noCertsFail(): void
    {
        $this->expectException(PathValidationException::class);
        PathValidator::create(Crypto::getDefault(), PathValidationConfig::defaultConfig());
    }

    #[Test]
    public function explicitTrustAnchor(): void
    {
        $config = PathValidationConfig::defaultConfig()
            ->withTrustAnchor(self::$_path->certificates()[0])
            ->withDateTime(new DateTimeImmutable('2025-01-01', new DateTimeZone('UTC')));
        $validator = PathValidator::create(Crypto::getDefault(), $config, ...self::$_path->certificates());
        static::assertInstanceOf(PathValidationResult::class, $validator->validate());
    }

    #[Test]
    public function explicitTrustAnchorWithIntermediateCA(): void
    {
        $trustAnchor = self::$_path->certificates()[1];
        $certs = [self::$_path->certificates()[2]];
        $config = PathValidationConfig::defaultConfig()
            ->withTrustAnchor($trustAnchor)
            ->withDateTime(new DateTimeImmutable('2025-01-01', new DateTimeZone('UTC')));
        $validator = PathValidator::create(Crypto::getDefault(), $config, ...$certs);
        static::assertInstanceOf(PathValidationResult::class, $validator->validate());
    }
}
