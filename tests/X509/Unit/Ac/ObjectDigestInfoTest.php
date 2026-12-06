<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Unit\Ac;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Enumerated;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA1WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\X509\AttributeCertificate\ObjectDigestInfo;
use SpomkyLabs\Pki\X509\Certificate\Certificate;

/**
 * @internal
 */
final class ObjectDigestInfoTest extends TestCase
{
    #[Test]
    public function create(): ObjectDigestInfo
    {
        $odi = ObjectDigestInfo::create(
            ObjectDigestInfo::TYPE_PUBLIC_KEY,
            SHA1WithRSAEncryptionAlgorithmIdentifier::create(),
            BitString::create(hex2bin('ff'))
        );
        static::assertInstanceOf(ObjectDigestInfo::class, $odi);
        return $odi;
    }

    #[Test]
    #[Depends('create')]
    public function encode(ObjectDigestInfo $odi): string
    {
        $seq = $odi->toASN1();
        static::assertInstanceOf(Sequence::class, $seq);
        return $seq->toDER();
    }

    /**
     * @param string $data
     */
    #[Test]
    #[Depends('encode')]
    public function decode($data): ObjectDigestInfo
    {
        $odi = ObjectDigestInfo::fromASN1(Sequence::fromDER($data));
        static::assertInstanceOf(ObjectDigestInfo::class, $odi);
        return $odi;
    }

    #[Test]
    #[Depends('create')]
    #[Depends('decode')]
    public function recoded(ObjectDigestInfo $ref, ObjectDigestInfo $new): void
    {
        static::assertEquals($ref, $new);
    }

    #[Test]
    public function decodeWithOtherObjectTypeID(): ObjectDigestInfo
    {
        $algo = SHA1WithRSAEncryptionAlgorithmIdentifier::create();
        $seq = Sequence::create(
            Enumerated::create(ObjectDigestInfo::TYPE_OTHER_OBJECT_TYPES),
            ObjectIdentifier::create('1.3.6.1.3'),
            $algo->toASN1(),
            BitString::create('')
        );
        $odi = ObjectDigestInfo::fromASN1($seq);
        static::assertInstanceOf(ObjectDigestInfo::class, $odi);
        return $odi;
    }

    #[Test]
    #[Depends('decodeWithOtherObjectTypeID')]
    public function encodeWithOtherObjectTypeID(ObjectDigestInfo $odi): void
    {
        $seq = $odi->toASN1();
        static::assertInstanceOf(Sequence::class, $seq);
    }

    #[Test]
    #[Depends('decode')]
    public function fields(ObjectDigestInfo $odi): void
    {
        static::assertSame(ObjectDigestInfo::TYPE_PUBLIC_KEY, $odi->digestedObjectType());
        static::assertSame(AlgorithmIdentifier::OID_SHA1_WITH_RSA_ENCRYPTION, $odi->digestAlgorithm()->oid());
        static::assertSame(hex2bin('ff'), $odi->objectDigest()->string());
    }

    #[Test]
    public function identifiesTheCertificateOrItsPublicKey(): void
    {
        $cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));
        $other = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ecdsa.pem'));
        $key = ObjectDigestInfo::create(
            ObjectDigestInfo::TYPE_PUBLIC_KEY,
            SHA256AlgorithmIdentifier::create(),
            BitString::create(hash('sha256', $cert->tbsCertificate()->subjectPublicKeyInfo()->toDER(), true))
        );
        $certificate = ObjectDigestInfo::create(
            ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT,
            SHA384AlgorithmIdentifier::create(),
            BitString::create(hash('sha384', $cert->toDER(), true))
        );

        static::assertTrue($key->identifiesPKC($cert));
        static::assertFalse($key->identifiesPKC($other));
        static::assertTrue($certificate->identifiesPKC($cert));
        static::assertFalse($certificate->identifiesPKC($other));
    }

    #[Test]
    public function aDigestCarryingAnOtherObjectTypeIDIdentifiesNoCertificate(): void
    {
        $cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));
        $key = ObjectDigestInfo::create(
            ObjectDigestInfo::TYPE_PUBLIC_KEY,
            SHA256AlgorithmIdentifier::create(),
            BitString::create(hash('sha256', $cert->tbsCertificate()->subjectPublicKeyInfo()->toDER(), true)),
            '1.3.6.1.3'
        );
        $certificate = ObjectDigestInfo::create(
            ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT,
            SHA256AlgorithmIdentifier::create(),
            BitString::create(hash('sha256', $cert->toDER(), true)),
            '1.3.6.1.3'
        );

        static::assertFalse($key->identifiesPKC($cert));
        static::assertFalse($certificate->identifiesPKC($cert));
    }

    #[Test]
    public function anotherObjectTypeIdentifiesNoCertificate(): void
    {
        $cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));
        $odi = ObjectDigestInfo::create(
            ObjectDigestInfo::TYPE_OTHER_OBJECT_TYPES,
            SHA256AlgorithmIdentifier::create(),
            BitString::create(hash('sha256', $cert->toDER(), true)),
            '1.3.6.1.3'
        );

        static::assertFalse($odi->identifiesPKC($cert));
    }
}
