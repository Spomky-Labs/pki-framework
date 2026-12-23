<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\SerialNumberValue;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

/**
 * X.520 and RFC 5280 (Appendix A.1) define the serialNumber attribute (2.5.4.5) with PrintableString syntax, yet some
 * deployed attestation roots in the FIDO Alliance Metadata Service encode it as a primitive UTF8String. Those
 * certificates must decode with their original DER preserved, verify, and validate as trust anchors.
 *
 * The fixture is the "Smart Card Security (SCS) CA" root as its issuer publishes it at
 * http://ca.smartcardsecurity.ca/cascs.crt, SHA-256 fingerprint
 * ce570fc25e9ac52c19f00d362bfff5181d488d18e35b780ec71f16d819e40171. The FIDO MDS3 BLOB no. 312 lists the same
 * certificate in attestationRootCertificates for AAGUID 5343502d-5343-5343-6172-644649444f32 (ESS Smart Card Inc.).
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

        static::assertSame(
            bin2hex(Sequence::fromDER($pem->data())->at(0)->asElement()->toDER()),
            bin2hex($cert->tbsCertificate()->toASN1()->toDER())
        );
        static::assertInstanceOf(SerialNumberValue::class, $serialNumber);
        static::assertSame('NEQ 1173488645 / CN 1064773-0 / BN 767349681RC0001', $serialNumber->stringValue());
        static::assertTrue($cert->isSelfIssued());
        static::assertTrue($cert->verify($cert->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertTrue(CertificationPath::create($cert)->validate($config)->certificate()->equals($cert));
    }
}
