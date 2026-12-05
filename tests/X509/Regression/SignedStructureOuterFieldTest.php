<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use function count;
use function implode;
use function mb_strlen;
use function ord;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Component\Length;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Structure;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\MD5WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationRequest\Attribute\ExtensionRequestValue;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use UnexpectedValueException;

/**
 * A certificate, a certification request and an attribute certificate are a sequence of the signed part, the
 * signature algorithm and the signature value. Only the signed part is covered by the signature, yet decoding let
 * the other two vary: an element after the signature, a third element in the algorithm identifier, parameters other
 * than the signed ones, and unused bits declared in the signature were all accepted, each giving another byte
 * string for the same signed object. toDER(), toPEM() and equals() then worked on a re-encoding of the parsed
 * objects rather than on the bytes received, so a certificate whose signed part had been re-encoded compared equal
 * to the genuine one although its signature no longer verified, and fromASN1() checked the signature over such a
 * re-encoding as well.
 *
 * @internal
 */
final class SignedStructureOuterFieldTest extends TestCase
{
    #[Test]
    public function anElementAfterTheCertificateSignatureIsRefused(): void
    {
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Certificate must have 3 elements, got 4.');
        Certificate::fromDER(self::sequence($tbs, $algo, $signature, NullType::create()->toDER()));
    }

    #[Test]
    public function anElementAfterTheRequestSignatureIsRefused(): void
    {
        [$info, $algo, $signature] = self::parts(self::requestDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('CertificationRequest must have 3 elements, got 4.');
        CertificationRequest::fromDER(self::sequence($info, $algo, $signature, Integer::create(1)->toDER()));
    }

    #[Test]
    public function anElementAfterTheAttributeCertificateSignatureIsRefused(): void
    {
        [$info, $algo, $signature] = self::parts(self::attributeCertificateDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('AttributeCertificate must have 3 elements, got 4.');
        AttributeCertificate::fromDER(
            self::sequence($info, $algo, $signature, OctetString::create(str_repeat('A', 1024))->toDER())
        );
    }

    #[Test]
    public function anElementAfterTheSignatureIsRefusedByFromASN1(): void
    {
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Certificate must have 3 elements, got 4.');
        Certificate::fromASN1(
            Sequence::fromDER(self::sequence($tbs, $algo, $signature, NullType::create()->toDER()))
        );
    }

    #[Test]
    public function unusedBitsInTheCertificateSignatureAreRefused(): void
    {
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Certificate signature must not have unused bits.');
        Certificate::fromDER(self::sequence($tbs, $algo, self::withOneUnusedBit($signature)));
    }

    #[Test]
    public function unusedBitsInTheRequestSignatureAreRefused(): void
    {
        [$info, $algo, $signature] = self::parts(self::ecdsaRequestDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('CertificationRequest signature must not have unused bits.');
        CertificationRequest::fromDER(self::sequence($info, $algo, self::withOneUnusedBit($signature)));
    }

    #[Test]
    public function unusedBitsInTheAttributeCertificateSignatureAreRefused(): void
    {
        [$info, $algo, $signature] = self::parts(self::attributeCertificateDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('AttributeCertificate signature must not have unused bits.');
        AttributeCertificate::fromDER(self::sequence($info, $algo, self::withOneUnusedBit($signature)));
    }

    #[Test]
    public function aThirdElementInTheCertificateSignatureAlgorithmIsRefused(): void
    {
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());
        $null = NullType::create()->toDER();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('AlgorithmIdentifier must have at most 2 elements, got 3.');
        Certificate::fromDER(self::sequence($tbs, self::withParameters($algo, $null, $null), $signature));
    }

    #[Test]
    public function aThirdElementInTheRequestSignatureAlgorithmIsRefused(): void
    {
        // a request repeats its algorithm nowhere else, so the algorithm identifier itself has to be strict
        [$info, $algo, $signature] = self::parts(self::requestDER());
        $null = NullType::create()->toDER();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('AlgorithmIdentifier must have at most 2 elements, got 3.');
        CertificationRequest::fromDER(self::sequence($info, self::withParameters($algo, $null, $null), $signature));
    }

    #[Test]
    public function theCertificateSignatureAlgorithmMustBeEncodedAsTheSignedOne(): void
    {
        // the issuer signed sha256WithRSAEncryption with NULL parameters; RFC 4055 lets them be absent too, but the
        // copy outside the signed part has to be the one that was signed
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage(
            'Signature algorithm 1.2.840.113549.1.1.11 is not encoded as in the tbsCertificate.'
        );
        Certificate::fromDER(self::sequence($tbs, self::withParameters($algo), $signature));
    }

    #[Test]
    public function theAttributeCertificateSignatureAlgorithmMustBeEncodedAsTheSignedOne(): void
    {
        [$info, $algo, $signature] = self::parts(self::attributeCertificateDER());

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Signature algorithm 1.2.840.113549.1.1.11 is not encoded as in the acinfo.');
        AttributeCertificate::fromDER(self::sequence($info, self::withParameters($algo), $signature));
    }

    #[Test]
    public function rsaSignatureAlgorithmParametersOtherThanNullAreRefused(): void
    {
        // RFC 4055 section 5: the parameters MUST be NULL, and absent parameters are accepted as well
        [$info, $algo, $signature] = self::parts(self::sha256RequestDER());

        $this->expectException(UnexpectedValueException::class);
        CertificationRequest::fromDER(
            self::sequence($info, self::withParameters($algo, OctetString::create('x')->toDER()), $signature)
        );
    }

    #[Test]
    public function md5WithRsaParametersOtherThanNullAreRefused(): void
    {
        $this->expectException(UnexpectedValueException::class);
        AlgorithmIdentifier::fromASN1(
            Sequence::create(
                ObjectIdentifier::create(AlgorithmIdentifier::OID_MD5_WITH_RSA_ENCRYPTION),
                Integer::create(1)
            )
        );
    }

    #[Test]
    public function aCertificateKeepsTheEncodingItWasDecodedFrom(): void
    {
        // the issuer signed an explicit DEFAULT value, which the parsed objects re-encode without
        [$tbs, $algo] = self::parts(self::certificateDER());
        $tbs = self::withExplicitCriticalFalse($tbs, true);
        $der = self::sequence($tbs, $algo, self::sign($tbs, self::caKey()));
        $cert = Certificate::fromDER($der);

        static::assertTrue($cert->verify(self::caPublicKey()));
        static::assertSame($der, $cert->toDER());
        static::assertSame($der, $cert->toPEM()->data());
        static::assertSame($der, $cert->toASN1()->toDER());
        static::assertTrue(Certificate::fromDER($cert->toDER())->verify(self::caPublicKey()));
        static::assertTrue(Certificate::fromPEM($cert->toPEM())->equals($cert));
    }

    #[Test]
    public function aRequestKeepsTheEncodingItWasDecodedFrom(): void
    {
        $der = self::requestWithAnExplicitDefaultDER();
        $csr = CertificationRequest::fromDER($der);

        static::assertTrue($csr->verify());
        static::assertSame($der, $csr->toDER());
        static::assertSame($der, $csr->toPEM()->data());
        static::assertSame($der, $csr->toASN1()->toDER());
        static::assertTrue(CertificationRequest::fromDER($csr->toDER())->verify());
    }

    #[Test]
    public function anAttributeCertificateKeepsTheEncodingItWasDecodedFrom(): void
    {
        [$info, $algo] = self::parts(self::attributeCertificateDER());
        $info = self::withExplicitCriticalFalse($info, false);
        $der = self::sequence($info, $algo, self::sign($info, self::acIssuerKey()));
        $ac = AttributeCertificate::fromDER($der);

        static::assertTrue($ac->verify(self::acIssuerPublicKey()));
        static::assertSame($der, $ac->toDER());
        static::assertSame($der, $ac->toPEM()->data());
        static::assertSame($der, $ac->toASN1()->toDER());
        static::assertTrue(AttributeCertificate::fromDER($ac->toDER())->verify(self::acIssuerPublicKey()));
    }

    #[Test]
    public function aCertificateWhoseSignedPartWasReEncodedIsNotTheGenuineOne(): void
    {
        $genuine = Certificate::fromDER(self::certificateDER());
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());
        $altered = Certificate::fromDER(self::sequence(self::withExplicitCriticalFalse($tbs, true), $algo, $signature));

        static::assertFalse($altered->verify(self::caPublicKey()));
        static::assertFalse($altered->equals($genuine));
        static::assertFalse($genuine->equals($altered));
        static::assertFalse(CertificateBundle::create($genuine)->contains($altered));
    }

    #[Test]
    public function fromASN1ChecksTheCertificateSignatureOverTheElementsItIsGiven(): void
    {
        [$tbs, $algo, $signature] = self::parts(self::certificateDER());
        $altered = self::sequence(self::withExplicitCriticalFalse($tbs, true), $algo, $signature);

        static::assertFalse(Certificate::fromASN1(Sequence::fromDER($altered))->verify(self::caPublicKey()));
        static::assertTrue(
            Certificate::fromASN1(Sequence::fromDER(self::certificateDER()))->verify(self::caPublicKey())
        );
    }

    #[Test]
    public function fromASN1ChecksTheAttributeCertificateSignatureOverTheElementsItIsGiven(): void
    {
        [$info, $algo, $signature] = self::parts(self::attributeCertificateDER());
        $altered = self::sequence(self::withExplicitCriticalFalse($info, false), $algo, $signature);

        static::assertFalse(
            AttributeCertificate::fromASN1(Sequence::fromDER($altered))->verify(self::acIssuerPublicKey())
        );
        static::assertTrue(
            AttributeCertificate::fromASN1(Sequence::fromDER(self::attributeCertificateDER()))->verify(
                self::acIssuerPublicKey()
            )
        );
    }

    #[Test]
    public function fromASN1ChecksTheRequestSignatureOverTheElementsItIsGiven(): void
    {
        $der = self::requestWithAnExplicitDefaultDER();
        static::assertTrue(CertificationRequest::fromASN1(Sequence::fromDER($der))->verify());

        // the same request with the signature of its canonical re-encoding
        $canonical = CertificationRequest::fromDER($der)->certificationRequestInfo()
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::acIssuerKey());
        [$info, $algo] = self::parts($der);
        $altered = self::sequence($info, $algo, $canonical->signature()->bitString()->toDER());
        static::assertFalse(CertificationRequest::fromASN1(Sequence::fromDER($altered))->verify());
    }

    #[Test]
    public function theAssetsKeepTheirEncoding(): void
    {
        foreach (
            [
                'acme-ca.pem',
                'acme-interm-rsa.pem',
                'acme-rsa.pem',
                'acme-interm-ecdsa.pem',
                'acme-ecdsa.pem',
                'feitian-ca.pem',
            ] as $file
        ) {
            $der = PEM::fromFile(TEST_ASSETS_DIR . '/certs/' . $file)->data();
            $cert = Certificate::fromDER($der);
            static::assertSame($der, $cert->toDER(), $file);
            static::assertSame($der, $cert->toASN1()->toDER(), $file);
            static::assertTrue($cert->equals(Certificate::fromDER($der)), $file);
            static::assertTrue(Certificate::fromASN1($cert->toASN1())->equals($cert), $file);
        }
        foreach (['acme-rsa.csr', 'acme-ecdsa.csr', 'acme-interm-rsa.csr', 'acme-interm-ecdsa.csr'] as $file) {
            $der = PEM::fromFile(TEST_ASSETS_DIR . '/certs/' . $file)->data();
            $csr = CertificationRequest::fromDER($der);
            static::assertTrue($csr->verify(), $file);
            static::assertSame($der, $csr->toDER(), $file);
            static::assertTrue(CertificationRequest::fromASN1($csr->toASN1())->verify(), $file);
        }
        $ac = AttributeCertificate::fromDER(self::attributeCertificateDER());
        static::assertTrue($ac->verify(self::acIssuerPublicKey()));
        static::assertSame(self::attributeCertificateDER(), $ac->toDER());
        static::assertTrue(Certificate::fromDER(self::certificateDER())->verify(self::caPublicKey()));
    }

    #[Test]
    public function rsaSignatureAlgorithmParametersMayBeNullOrAbsent(): void
    {
        // the asset signs sha256WithRSAEncryption with NULL parameters, the library leaves them out: both verify
        static::assertTrue(Certificate::fromDER(self::certificateDER())->verify(self::caPublicKey()));
        $absent = self::sha256RequestDER();
        static::assertCount(1, Sequence::fromDER(self::parts($absent)[1]), 'parameters left out');
        static::assertTrue(CertificationRequest::fromDER($absent)->verify());

        $oid = ObjectIdentifier::create(AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION);
        foreach ([Sequence::create($oid), Sequence::create($oid, NullType::create())] as $seq) {
            $algo = AlgorithmIdentifier::fromASN1($seq);
            static::assertInstanceOf(SHA256WithRSAEncryptionAlgorithmIdentifier::class, $algo);
            static::assertSame($seq->toDER(), $algo->toASN1()->toDER());
        }
        $md5 = AlgorithmIdentifier::fromASN1(
            Sequence::create(
                ObjectIdentifier::create(AlgorithmIdentifier::OID_MD5_WITH_RSA_ENCRYPTION),
                NullType::create()
            )
        );
        static::assertInstanceOf(MD5WithRSAEncryptionAlgorithmIdentifier::class, $md5);
    }

    #[Test]
    public function structuresBuiltInMemoryAreEncodedFromTheirFields(): void
    {
        $key = self::caKey();
        $cert = TBSCertificate::create(
            Name::fromString('cn=Test'),
            $key->publicKeyInfo(),
            Name::fromString('cn=Test'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $key);
        static::assertSame($cert->toASN1()->toDER(), $cert->toDER());
        static::assertTrue($cert->verify($key->publicKeyInfo()));
        static::assertTrue(Certificate::fromDER($cert->toDER())->equals($cert));
        static::assertTrue(Certificate::fromDER($cert->toDER())->verify($key->publicKeyInfo()));

        $csr = CertificationRequest::fromDER(self::sha256RequestDER());
        $rebuilt = CertificationRequest::create(
            $csr->certificationRequestInfo(),
            $csr->signatureAlgorithm(),
            $csr->signature()
        );
        static::assertSame(self::sha256RequestDER(), $rebuilt->toDER());
        static::assertTrue($rebuilt->verify());
    }

    private static function certificateDER(): string
    {
        // signed by acme-ca with sha256WithRSAEncryption, NULL parameters; the last octet of the signature is even
        return PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-interm-rsa.pem')->data();
    }

    private static function requestDER(): string
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.csr')->data();
    }

    private static function ecdsaRequestDER(): string
    {
        // the last octet of the signature is even
        return PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ecdsa.csr')->data();
    }

    private static function attributeCertificateDER(): string
    {
        // signed with the acme-rsa key, sha256WithRSAEncryption with NULL parameters; the last octet is even
        return PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem')->data();
    }

    private static function sha256RequestDER(): string
    {
        return CertificationRequestInfo::create(Name::fromString('cn=Test'), self::acIssuerKey()->publicKeyInfo())
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::acIssuerKey())
            ->toDER();
    }

    /**
     * A request whose extension request carries a non-critical extension with its DEFAULT critical flag spelled
     * out, signed as such.
     */
    private static function requestWithAnExplicitDefaultDER(): string
    {
        $key = self::acIssuerKey();
        $info = Sequence::create(
            Integer::create(0),
            Name::fromString('cn=Test')->toASN1(),
            $key->publicKeyInfo()
                ->toASN1(),
            ImplicitlyTaggedType::create(
                0,
                Set::create(
                    Sequence::create(
                        ObjectIdentifier::create(ExtensionRequestValue::OID),
                        Set::create(
                            Sequence::create(
                                Sequence::create(
                                    ObjectIdentifier::create(Extension::OID_SUBJECT_KEY_IDENTIFIER),
                                    Boolean::create(false),
                                    OctetString::create(OctetString::create('id')->toDER())
                                )
                            )
                        )
                    )
                )
            )
        )->toDER();
        return self::sequence(
            $info,
            SHA256WithRSAEncryptionAlgorithmIdentifier::create()->toASN1()
                ->toDER(),
            self::sign($info, $key)
        );
    }

    private static function caKey(): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ca-rsa.pem'))->privateKeyInfo();
    }

    private static function caPublicKey(): PublicKeyInfo
    {
        return Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ca.pem'))->tbsCertificate()
            ->subjectPublicKeyInfo();
    }

    private static function acIssuerKey(): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem'))->privateKeyInfo();
    }

    private static function acIssuerPublicKey(): PublicKeyInfo
    {
        return self::acIssuerKey()->publicKeyInfo();
    }

    /**
     * Sign with sha256WithRSAEncryption and return the BIT STRING of the signature.
     */
    private static function sign(string $data, PrivateKeyInfo $key): string
    {
        return Crypto::getDefault()->sign($data, $key, SHA256WithRSAEncryptionAlgorithmIdentifier::create())
            ->bitString()
            ->toDER();
    }

    /**
     * @return string[]
     */
    private static function parts(string $der): array
    {
        return Structure::explodeDER($der);
    }

    /**
     * Rebuild an algorithm identifier with its OID and the given parameter elements.
     */
    private static function withParameters(string $algo, string ...$parameters): string
    {
        return self::sequence(Structure::explodeDER($algo)[0], ...$parameters);
    }

    /**
     * Declare one unused bit in a BIT STRING whose last bit is already clear, so the value still decodes.
     */
    private static function withOneUnusedBit(string $bitString): string
    {
        static::assertSame(0, ord($bitString[mb_strlen($bitString, '8bit') - 1]) & 1, 'last bit must be clear');
        $offset = 0;
        Identifier::fromDER($bitString, $offset);
        Length::expectFromDER($bitString, $offset);
        $bitString[$offset] = "\x01";
        return $bitString;
    }

    /**
     * Spell out the DEFAULT critical flag of the first non-critical extension of a signed part whose last element
     * holds the extensions, explicitly tagged [3] in a tbsCertificate and untagged in an acinfo.
     */
    private static function withExplicitCriticalFalse(string $signedPart, bool $tagged): string
    {
        $fields = Structure::explodeDER($signedPart);
        $last = count($fields) - 1;
        $extensions = Structure::explodeDER($tagged ? Structure::explodeDER($fields[$last])[0] : $fields[$last]);
        foreach ($extensions as $i => $extension) {
            $parts = Structure::explodeDER($extension);
            if (count($parts) === 2) {
                $extensions[$i] = self::sequence($parts[0], Boolean::create(false)->toDER(), $parts[1]);
                break;
            }
        }
        $sequence = self::sequence(...$extensions);
        $fields[$last] = $tagged ? self::tlv("\xa3", $sequence) : $sequence;
        return self::sequence(...$fields);
    }

    private static function sequence(string ...$parts): string
    {
        return self::tlv("\x30", implode('', $parts));
    }

    private static function tlv(string $identifier, string $content): string
    {
        return $identifier . Length::create(mb_strlen($content, '8bit'))->toDER() . $content;
    }
}
