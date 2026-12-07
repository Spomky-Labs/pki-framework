<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use ArrayObject;
use Closure;
use DateInterval;
use const E_USER_DEPRECATED;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA44AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use UnexpectedValueException;

/**
 * The parameters of an ML-DSA algorithm identifier must be absent. Before ML-DSA was supported, a signature algorithm
 * identifier with the ML-DSA OID and parameters named an unknown algorithm, and every signed structure refused it.
 * Read as ML-DSA, with the deprecation that keeps such parameters readable in a key, it would have let a certificate
 * that has them be verified and validated. It is refused, as it was, and the parameter-free twin still verifies.
 *
 * The files of tests/assets/ml-dsa were made with OpenSSL 3.5 from the example key of RFC 9881, appendix C.1:
 *
 *     openssl req -x509 -key rfc9881/ml-dsa-44-seed.pem -subj "/CN=ML-DSA-44 Self-Signed" -days 3650 \
 *         -out ml-dsa/self-signed.pem
 *     openssl req -new -key rfc9881/ml-dsa-44-seed.pem -subj "/CN=ML-DSA-44 Request" -out ml-dsa/request.pem
 *
 * self-signed-null-parameters.pem is self-signed.pem with the signature field of the tbsCertificate and the
 * signatureAlgorithm both rewritten as SEQUENCE { id-ml-dsa-44, NULL } (300d06096086480165030403110500), and the new
 * tbsCertificate signed again with `openssl pkeyutl -sign -rawin -inkey rfc9881/ml-dsa-44-seed.pem -in tbs.der`.
 * Its signature is valid, and `openssl verify` accepts it.
 *
 * @internal
 */
final class MLDSASignatureAlgorithmParametersTest extends TestCase
{
    private const REFUSAL = 'Unsupported signature algorithm 2.16.840.1.101.3.4.3.17: the parameters of an ML-DSA '
        . 'algorithm identifier must be absent.';

    /**
     * @return Iterator<string, array{Closure(Sequence): object, string}>
     */
    public static function provideSignatureAlgorithmsWithParameters(): Iterator
    {
        $certificate = self::sequence('ml-dsa/self-signed');
        $request = self::sequence('ml-dsa/request');
        $attributeCertificate = self::sequence('ac/acme-ac');
        $acinfo = $attributeCertificate->at(0)
            ->asSequence();

        yield 'certificate signed again by OpenSSL' => [
            Certificate::fromASN1(...),
            self::sequence('ml-dsa/self-signed-null-parameters')->toDER(),
        ];
        yield 'signature field of the tbsCertificate' => [
            TBSCertificate::fromASN1(...),
            self::sequence('ml-dsa/self-signed-null-parameters')->at(0)->asSequence()->toDER(),
        ];
        yield 'signatureAlgorithm of the certificate' => [
            Certificate::fromASN1(...),
            $certificate->withReplaced(1, self::withParameters())->toDER(),
        ];
        yield 'signatureAlgorithm of the request' => [
            CertificationRequest::fromASN1(...),
            $request->withReplaced(1, self::withParameters())->toDER(),
        ];
        yield 'signature field of the acinfo' => [
            AttributeCertificateInfo::fromASN1(...),
            $acinfo->withReplaced(3, self::withParameters())->toDER(),
        ];
        yield 'both fields of the attribute certificate' => [
            AttributeCertificate::fromASN1(...),
            $attributeCertificate
                ->withReplaced(0, $acinfo->withReplaced(3, self::withParameters()))
                ->withReplaced(1, self::withParameters())
                ->toDER(),
        ];
        yield 'signatureAlgorithm of the attribute certificate' => [
            AttributeCertificate::fromASN1(...),
            $attributeCertificate
                ->withReplaced(0, $acinfo->withReplaced(3, self::withoutParameters()))
                ->withReplaced(1, self::withParameters())
                ->toDER(),
        ];
    }

    /**
     * @param Closure(Sequence): object $decode
     */
    #[Test]
    #[DataProvider('provideSignatureAlgorithmsWithParameters')]
    public function aSignatureAlgorithmWithParametersIsRefused(Closure $decode, string $der): void
    {
        $notices = self::collectNotices();

        try {
            $this->expectException(UnexpectedValueException::class);
            $this->expectExceptionMessage(self::REFUSAL);
            $decode(Sequence::fromDER($der));
        } finally {
            restore_error_handler();
            static::assertSame([], $notices->getArrayCopy());
        }
    }

    #[Test]
    public function theTwinsWithoutParametersAreRead(): void
    {
        $notices = self::collectNotices();

        try {
            $certificate = Certificate::fromPEM(self::pem('ml-dsa/self-signed'));
            $request = CertificationRequest::fromPEM(self::pem('ml-dsa/request'));
        } finally {
            restore_error_handler();
        }

        static::assertSame([], $notices->getArrayCopy());
        static::assertInstanceOf(MLDSA44AlgorithmIdentifier::class, $certificate->signatureAlgorithm());
        static::assertInstanceOf(MLDSA44AlgorithmIdentifier::class, $request->signatureAlgorithm());
        static::assertSame(self::pem('ml-dsa/self-signed')->data(), $certificate->toDER());
        static::assertSame(self::pem('ml-dsa/request')->data(), $request->toDER());
    }

    #[Test]
    public function theTwinsWithoutParametersVerifyAndValidate(): void
    {
        self::requireSupport();
        $certificate = Certificate::fromPEM(self::pem('ml-dsa/self-signed'));
        $config = PathValidationConfig::create(
            $certificate->tbsCertificate()
                ->validity()
                ->notBefore()
                ->dateTime()
                ->add(new DateInterval('PT1M')),
            5
        )->withTrustAnchor($certificate);

        static::assertTrue($certificate->verify($certificate->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertTrue(CertificationRequest::fromPEM(self::pem('ml-dsa/request'))->verify());
        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($certificate)->validate($config)
        );
        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($certificate)->validate(
                $config->withAllowedSignatureAlgorithms(...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS)
            )
        );
    }

    /**
     * The refusal is about the identifier: the signature the refused certificate carries is a good one.
     */
    #[Test]
    public function theRefusedCertificateCarriesAValidSignature(): void
    {
        self::requireSupport();
        $refused = self::sequence('ml-dsa/self-signed-null-parameters');
        $publicKey = Certificate::fromPEM(self::pem('ml-dsa/self-signed'))->tbsCertificate()
            ->subjectPublicKeyInfo();

        static::assertTrue((new OpenSSLCrypto())->verify(
            $refused->at(0)
                ->asSequence()
                ->toDER(),
            Signature::fromSignatureData(
                $refused->at(2)
                    ->asBitString()
                    ->string(),
                MLDSA44AlgorithmIdentifier::create()
            ),
            $publicKey,
            MLDSA44AlgorithmIdentifier::create()
        ));
    }

    /**
     * An identifier built in code with parameters is refused by the engine too, whatever the runtime.
     */
    #[Test]
    public function theEngineRefusesToSignWithParameters(): void
    {
        $algo = self::identifierWithParameters();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage(self::REFUSAL);
        (new OpenSSLCrypto())->sign('data', PrivateKeyInfo::fromPEM(self::pem('rfc9881/ml-dsa-44-seed')), $algo);
    }

    #[Test]
    public function theEngineRefusesToVerifyWithParameters(): void
    {
        $algo = self::identifierWithParameters();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage(self::REFUSAL);
        (new OpenSSLCrypto())->verify(
            'data',
            Signature::fromSignatureData('signature', $algo),
            PublicKeyInfo::fromPEM(self::pem('rfc9881/ml-dsa-44-public')),
            $algo
        );
    }

    /**
     * Built in code, the identifier raises the deprecation of a key with parameters.
     */
    private static function identifierWithParameters(): MLDSA44AlgorithmIdentifier
    {
        $notices = self::collectNotices();
        try {
            $algo = MLDSA44AlgorithmIdentifier::fromASN1Params(UnspecifiedType::create(NullType::create()));
        } finally {
            restore_error_handler();
        }
        static::assertCount(1, $notices);

        return $algo;
    }

    /**
     * @return ArrayObject<int, string>
     */
    private static function collectNotices(): ArrayObject
    {
        $notices = new ArrayObject();
        set_error_handler(static function (int $errno, string $message) use ($notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        return $notices;
    }

    private static function requireSupport(): void
    {
        if (! (new OpenSSLCrypto())->supportsSignatureAlgorithm(MLDSA44AlgorithmIdentifier::create())) {
            static::markTestSkipped('This runtime cannot sign and verify ML-DSA: it needs PHP 8.4 and OpenSSL 3.5.');
        }
    }

    private static function withParameters(): Sequence
    {
        return Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_ML_DSA_44), NullType::create());
    }

    private static function withoutParameters(): Sequence
    {
        return Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_ML_DSA_44));
    }

    private static function sequence(string $name): Sequence
    {
        return Sequence::fromDER(self::pem($name)->data());
    }

    private static function pem(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/' . $name . '.pem');
    }
}
