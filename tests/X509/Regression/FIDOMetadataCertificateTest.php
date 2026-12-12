<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\SerialNumberValue;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

/**
 * X.520 defines the serialNumber attribute (2.5.4.5) with PrintableString syntax, yet some deployed attestation roots
 * in the FIDO Alliance Metadata Service encode it as a primitive UTF8String. Those certificates must decode with their
 * original DER preserved, verify, and validate as trust anchors.
 *
 * @internal
 */
final class FIDOMetadataCertificateTest extends TestCase
{
    #[Test]
    public function theScsRootWithAUtf8SerialNumberVerifies(): void
    {
        $pem = PEM::fromFile(TEST_ASSETS_DIR . '/certs/fido-mds-scs-ca.pem');
        $cert = Certificate::fromDER($pem->data());
        $serialNumber = $cert->tbsCertificate()
            ->subject()
            ->firstValueOf('serialNumber');
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-06-01'), 5)
            ->withTrustAnchor($cert);

        static::assertSame($pem->data(), $cert->toDER());
        static::assertInstanceOf(SerialNumberValue::class, $serialNumber);
        static::assertSame('NEQ 1173488645 / CN 1064773-0 / BN 767349681RC0001', $serialNumber->stringValue());
        static::assertTrue($cert->isSelfIssued());
        static::assertTrue($cert->verify($cert->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertTrue(CertificationPath::create($cert)->validate($config)->certificate()->equals($cert));
    }
}
