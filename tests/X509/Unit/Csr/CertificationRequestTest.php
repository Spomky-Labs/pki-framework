<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Unit\Csr;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\GenericAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\OneAsymmetricKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use function strval;
use UnexpectedValueException;

/**
 * @internal
 */
final class CertificationRequestTest extends TestCase
{
    private static ?Name $_subject = null;

    private static ?OneAsymmetricKey $_privateKeyInfo = null;

    public static function setUpBeforeClass(): void
    {
        self::$_subject = Name::fromString('cn=Subject');
        self::$_privateKeyInfo = PrivateKeyInfo::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/rsa/private_key.pem'));
    }

    public static function tearDownAfterClass(): void
    {
        self::$_subject = null;
        self::$_privateKeyInfo = null;
    }

    #[Test]
    public function create(): CertificationRequest
    {
        $pkinfo = self::$_privateKeyInfo->publicKeyInfo();
        $cri = CertificationRequestInfo::create(self::$_subject, $pkinfo);
        $data = $cri->toASN1()
            ->toDER();
        $algo = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $signature = Crypto::getDefault()->sign($data, self::$_privateKeyInfo, $algo);
        $cr = CertificationRequest::create($cri, $algo, $signature);
        static::assertInstanceOf(CertificationRequest::class, $cr);
        return $cr;
    }

    #[Test]
    #[Depends('create')]
    public function encode(CertificationRequest $cr): string
    {
        $seq = $cr->toASN1();
        static::assertInstanceOf(Sequence::class, $seq);
        return $seq->toDER();
    }

    /**
     * @param string $der
     */
    #[Test]
    #[Depends('encode')]
    public function decode($der): CertificationRequest
    {
        $cr = CertificationRequest::fromASN1(Sequence::fromDER($der));
        static::assertInstanceOf(CertificationRequest::class, $cr);
        return $cr;
    }

    #[Test]
    #[Depends('create')]
    #[Depends('decode')]
    public function recoded(CertificationRequest $ref, CertificationRequest $new): void
    {
        // the decoded object also keeps the encoding it was decoded from, so compare what it holds
        static::assertEquals($ref->certificationRequestInfo(), $new->certificationRequestInfo());
        static::assertEquals($ref->signatureAlgorithm(), $new->signatureAlgorithm());
        static::assertEquals($ref->signature(), $new->signature());
        static::assertSame($ref->toDER(), $new->toDER());
    }

    #[Test]
    #[Depends('create')]
    public function certificationRequestInfo(CertificationRequest $cr): void
    {
        static::assertInstanceOf(CertificationRequestInfo::class, $cr->certificationRequestInfo());
    }

    #[Test]
    #[Depends('create')]
    public function algo(CertificationRequest $cr): void
    {
        static::assertInstanceOf(SHA256WithRSAEncryptionAlgorithmIdentifier::class, $cr->signatureAlgorithm());
    }

    #[Test]
    #[Depends('create')]
    public function signature(CertificationRequest $cr): void
    {
        static::assertInstanceOf(Signature::class, $cr->signature());
    }

    #[Test]
    #[Depends('create')]
    public function verify(CertificationRequest $cr): void
    {
        static::assertTrue($cr->verify());
    }

    #[Test]
    #[Depends('create')]
    public function invalidAlgoFail(CertificationRequest $cr): void
    {
        $seq = $cr->toASN1();
        $algo = GenericAlgorithmIdentifier::create('1.3.6.1.3');
        $seq = $seq->withReplaced(1, $algo->toASN1());
        $this->expectException(UnexpectedValueException::class);
        CertificationRequest::fromASN1($seq);
    }

    #[Test]
    #[Depends('create')]
    public function toPEM(CertificationRequest $cr)
    {
        $pem = $cr->toPEM();
        static::assertInstanceOf(PEM::class, $pem);
        return $pem;
    }

    #[Test]
    #[Depends('create')]
    public function toStringMethod(CertificationRequest $cr): void
    {
        static::assertIsString(strval($cr));
    }

    #[Test]
    #[Depends('toPEM')]
    public function pEMType(PEM $pem): void
    {
        static::assertSame(PEM::TYPE_CERTIFICATE_REQUEST, $pem->type());
    }

    #[Test]
    #[Depends('toPEM')]
    public function fromPEM(PEM $pem)
    {
        $cr = CertificationRequest::fromPEM($pem);
        static::assertInstanceOf(CertificationRequest::class, $cr);
        return $cr;
    }

    #[Test]
    #[Depends('create')]
    #[Depends('fromPEM')]
    public function pEMRecoded(CertificationRequest $ref, CertificationRequest $new): void
    {
        // Compared on the encoding rather than on the object graph: a request decoded from DER also carries the
        // certificationRequestInfo bytes it was decoded from, which one built in memory has no reason to have.
        // The two are the same request all the same.
        static::assertSame($ref->toDER(), $new->toDER());
    }

    #[Test]
    public function fromInvalidPEMFail(): void
    {
        $this->expectException(UnexpectedValueException::class);
        CertificationRequest::fromPEM(PEM::create('nope', ''));
    }
}
