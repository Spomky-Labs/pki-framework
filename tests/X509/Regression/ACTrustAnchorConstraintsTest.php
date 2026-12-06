<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\Exception\ACValidationException;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

/**
 * The attribute certificate validator checks the holder and issuer paths with PathValidator, so the restrictions of a
 * trust anchor that the paths leave out have to hold there too: a keyUsage without keyCertSign or an expired anchor
 * no longer let an attribute authority certified under it through.
 *
 * @internal
 */
final class ACTrustAnchorConstraintsTest extends TestCase
{
    private const ROLE = 'urn:administrator';

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $aaKey = null;

    private static ?PrivateKeyInfo $holderKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$caKey = self::key('acme-ca-rsa');
        self::$aaKey = self::key('acme-interm-rsa');
        self::$holderKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$caKey = null;
        self::$aaKey = null;
        self::$holderKey = null;
    }

    /**
     * @return Iterator<string, array{Extensions, string}>
     */
    public static function restrictionProvider(): Iterator
    {
        yield 'keyUsage without keyCertSign' => [
            Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
            ),
            '2034-01-01 12:00:00 UTC',
        ];
        yield 'expired' => [
            Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            ),
            '2025-06-01 12:00:00 UTC',
        ];
    }

    #[Test]
    #[DataProvider('restrictionProvider')]
    public function theAnchorRestrictionHoldsWhenThePathsLeaveTheAnchorOut(
        Extensions $rootExtensions,
        string $rootNotAfter
    ): void {
        $root = self::certificate('cn=Root', self::$caKey, null, self::$caKey, $rootExtensions, $rootNotAfter);
        $this->expectException(ACValidationException::class);
        self::validate($root);
    }

    #[Test]
    public function anUnrestrictedAnchorStillValidates(): void
    {
        $root = self::certificate('cn=Root', self::$caKey, null, self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
        static::assertInstanceOf(AttributeCertificate::class, self::validate($root));
    }

    private static function validate(Certificate $root): AttributeCertificate
    {
        // an attribute authority is an end entity that may sign, never a CA
        $aa = self::certificate('cn=AA', self::$aaKey, 'cn=Root', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
        ));
        $holder = self::certificate('cn=Holder', self::$holderKey, 'cn=Root', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false)
        ));
        $ac = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($holder)),
            AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString(self::ROLE))
        )
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$aaKey);
        // the paths hold only the end-entity certificates; the anchor comes from the configuration
        $config = ACValidationConfig::create(CertificationPath::create($holder), CertificationPath::create($aa))
            ->withPathValidationConfig(
                PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3)->withTrustAnchor($root)
            )
            ->withEvaluationTime(new DateTimeImmutable('2026-01-01'));
        return ACValidator::create($ac, $config)->validate();
    }

    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        ?string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions,
        string $notAfter = '2034-01-01 12:00:00 UTC'
    ): Certificate {
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer ?? $subject),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', $notAfter)
        )
            ->withExtensions($extensions)
            ->withSerialNumber(1);

        return $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
