<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use Closure;
use InvalidArgumentException;
use Iterator;
use const PHP_INT_MIN;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\ECPublicKeyAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\RC2CBCAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\Ed25519Signature;
use SpomkyLabs\Pki\CryptoTypes\Signature\Ed448Signature;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use function sprintf;
use Throwable;
use UnexpectedValueException;

/**
 * Values read from an algorithm identifier, a public key or a signature value are refused with the exceptions the
 * decoder documents.
 *
 * A negative RC2 parameter version fell outside the RFC 2268 table and raised a TypeError, which escapes
 * catch (Exception); every AlgorithmIdentifier goes through the factory, so it reached every entry point. An Ed25519
 * or Ed448 signature value of the wrong length, and an EC point that does not start with 02, 03 or 04, raised the
 * InvalidArgumentException their constructors use for a bad argument, which is no decoding failure the callers of
 * Certificate::fromDER() or PublicKeyInfo::publicKey() are told to expect.
 *
 * @internal
 */
final class CryptoTypesDecodingContractTest extends TestCase
{
    /**
     * Generated with `openssl req -x509` (OpenSSL 3.5) on an Ed25519 key.
     */
    private const ED25519_CERTIFICATE = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIBJzCB2qADAgECAgEBMAUGAytlcDASMRAwDgYDVQQDDAdlZDI1NTE5MCAXDTI2
MTIwNTE3NDQwN1oYDzIxMjYxMTExMTc0NDA3WjASMRAwDgYDVQQDDAdlZDI1NTE5
MCowBQYDK2VwAyEAbrQTKFlZWmnWR8fDViY9hneq+meubHFoqZFP50sTmnmjUzBR
MB0GA1UdDgQWBBQ1E2jrgTlUITAx9kd3L25yCHwrbTAfBgNVHSMEGDAWgBQ1E2jr
gTlUITAx9kd3L25yCHwrbTAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAH221grH
wvO4F4cw94wjzWnXgyB44YVQ/3HfYT6SVX9Dy0t7IUY2E2g0fbM2RxnZ2XHvNKxt
hDDoYvJfZMTJxwo=
-----END CERTIFICATE-----
PEM;

    /**
     * Generated with `openssl req -x509` (OpenSSL 3.5) on an Ed448 key.
     */
    private const ED448_CERTIFICATE = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIBbjCB76ADAgECAgEBMAUGAytlcTAQMQ4wDAYDVQQDDAVlZDQ0ODAgFw0yNjEy
MDUxNzQ0MDdaGA8yMTI2MTExMTE3NDQwN1owEDEOMAwGA1UEAwwFZWQ0NDgwQzAF
BgMrZXEDOgAbs52NThaaHAUvUg6dCfKpaYwwAoRDMVAM50lO4OQucAMbh3B4ZQR2
/qa6cscuvlJcaxRHLJS8wwCjUzBRMB0GA1UdDgQWBBS/etXH6Fu9BqCGdzBhrJT1
fsnjpTAfBgNVHSMEGDAWgBS/etXH6Fu9BqCGdzBhrJT1fsnjpTAPBgNVHRMBAf8E
BTADAQH/MAUGAytlcQNzAHUl9mGRkgyux/PzgkIM3j2J4em1bIIQmh3w6JbMsGtp
sMjcXXaqi9/8RD+czrTxLVm0eEZx1XzaABRMfjKfzKTNNi2MNfTT29hTFjayvfjo
xlsnJnArmPvaA3JItwRFu4EYAYo9t+oI3bveEQ9FDSwjAA==
-----END CERTIFICATE-----
PEM;

    /**
     * A P-256 public key in compressed form, written by `openssl ec -pubout -conv_form compressed`.
     */
    private const P256_COMPRESSED_PUBLIC_KEY = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgACvoR7TBNlREOVRclNWY+hIUPCyL/8
2ujCldFE7/UK2KQ=
-----END PUBLIC KEY-----
PEM;

    /**
     * @return Iterator<string, array{int}>
     */
    public static function negativeVersionProvider(): Iterator
    {
        yield 'first value below the table' => [-1];
        yield 'smallest one-octet integer' => [-128];
        yield 'largest two-octet negative integer' => [-129];
        yield 'smallest int' => [PHP_INT_MIN];
    }

    #[Test]
    #[DataProvider('negativeVersionProvider')]
    public function aNegativeRc2VersionIsRefused(int $version): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('RC2 parameter version');
        AlgorithmIdentifier::fromASN1(self::rc2Identifier($version));
    }

    /**
     * @return Iterator<string, array{Closure(Sequence): mixed}>
     */
    public static function algorithmIdentifierEntryPointProvider(): Iterator
    {
        yield 'PublicKeyInfo::fromDER()' => [
            static fn (Sequence $algo): PublicKeyInfo => PublicKeyInfo::fromDER(
                Sequence::create($algo, BitString::create(''))->toDER()
            ),
        ];
        yield 'Certificate::fromDER(), subjectPublicKeyInfo' => [
            static fn (Sequence $algo): Certificate => Certificate::fromDER(
                self::replaceInFirst(
                    self::der('/certs/acme-rsa.pem'),
                    6,
                    Sequence::create($algo, BitString::create(''))
                )
            ),
        ];
        yield 'Certificate::fromDER(), signatureAlgorithm' => [
            static fn (Sequence $algo): Certificate => Certificate::fromDER(
                self::replace(self::der('/certs/acme-rsa.pem'), 1, $algo)
            ),
        ];
        yield 'CertificationRequest::fromDER()' => [
            static fn (Sequence $algo): CertificationRequest => CertificationRequest::fromDER(
                self::replace(self::der('/certs/acme-rsa.csr'), 1, $algo)
            ),
        ];
        yield 'PrivateKeyInfo::fromDER()' => [
            static fn (Sequence $algo): PrivateKeyInfo => PrivateKeyInfo::fromDER(
                self::replace(self::der('/rsa/private_key.pem'), 1, $algo)
            ),
        ];
        yield 'AttributeCertificate::fromDER()' => [
            static fn (Sequence $algo): AttributeCertificate => AttributeCertificate::fromDER(
                self::replace(self::der('/ac/acme-ac.pem'), 1, $algo)
            ),
        ];
    }

    /**
     * @param Closure(Sequence): mixed $decode
     */
    #[Test]
    #[DataProvider('algorithmIdentifierEntryPointProvider')]
    public function aNegativeRc2VersionIsCatchableWhereverTheIdentifierSits(Closure $decode): void
    {
        try {
            $decode(self::rc2Identifier(-1));
            static::fail('A negative RC2 version must be refused.');
        } catch (UnexpectedValueException $e) {
            static::assertStringContainsString('RC2 parameter version', $e->getMessage());
        } catch (Throwable $e) {
            static::fail(sprintf('%s escaped the decoding contract: %s', $e::class, $e->getMessage()));
        }
    }

    /**
     * @return Iterator<string, array{int, int}>
     */
    public static function rfc2268VersionProvider(): Iterator
    {
        // RFC 2268 section 6: the version for 40, 64 and 128 effective key bits
        yield '40 bits' => [160, 40];
        yield '64 bits' => [120, 64];
        yield '128 bits' => [58, 128];
        // the ends of the table: version 0 is the last value the table maps before the negative ones
        yield 'version 0' => [0, 93];
        yield 'version 255' => [255, 253];
        // from 256 on, the version is the number of effective key bits
        yield 'version 256' => [256, 256];
        yield 'version 1024' => [1024, 1024];
    }

    #[Test]
    #[DataProvider('rfc2268VersionProvider')]
    public function rc2VersionsFromZeroUpKeepTheirMeaning(int $version, int $effectiveKeyBits): void
    {
        $seq = self::rc2Identifier($version);
        $algo = AlgorithmIdentifier::fromASN1($seq);

        static::assertInstanceOf(RC2CBCAlgorithmIdentifier::class, $algo);
        static::assertSame($effectiveKeyBits, $algo->effectiveKeyBits());
        static::assertSame($seq->toDER(), $algo->toASN1()->toDER());
    }

    #[Test]
    public function everyRc2VersionOfTheTableStillParses(): void
    {
        $bits = [];
        for ($version = 0; $version <= 255; ++$version) {
            $algo = AlgorithmIdentifier::fromASN1(self::rc2Identifier($version));
            static::assertInstanceOf(RC2CBCAlgorithmIdentifier::class, $algo);
            $bits[] = $algo->effectiveKeyBits();
        }

        // the table is a permutation: each of the 256 versions maps to a distinct number of effective key bits
        static::assertCount(256, array_unique($bits));
    }

    #[Test]
    public function rc2ParametersWithoutAVersionStillParse(): void
    {
        $iv = str_repeat("\x5a", 8);
        $sequence = AlgorithmIdentifier::fromASN1(
            Sequence::create(
                ObjectIdentifier::create(AlgorithmIdentifier::OID_RC2_CBC),
                Sequence::create(OctetString::create($iv))
            )
        );
        $ivOnly = AlgorithmIdentifier::fromASN1(
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_RC2_CBC), OctetString::create($iv))
        );

        foreach ([$sequence, $ivOnly] as $algo) {
            static::assertInstanceOf(RC2CBCAlgorithmIdentifier::class, $algo);
            static::assertSame(32, $algo->effectiveKeyBits());
            static::assertSame($iv, $algo->initializationVector());
        }
    }

    /**
     * @return Iterator<string, array{string, int, string}>
     */
    public static function edDSASignatureLengthProvider(): Iterator
    {
        yield 'Ed25519, empty' => [self::ED25519_CERTIFICATE, 0, 'Ed25519'];
        yield 'Ed25519, one octet short' => [self::ED25519_CERTIFICATE, 63, 'Ed25519'];
        yield 'Ed25519, one octet over' => [self::ED25519_CERTIFICATE, 65, 'Ed25519'];
        yield 'Ed448, empty' => [self::ED448_CERTIFICATE, 0, 'Ed448'];
        yield 'Ed448, one octet short' => [self::ED448_CERTIFICATE, 113, 'Ed448'];
        yield 'Ed448, one octet over' => [self::ED448_CERTIFICATE, 115, 'Ed448'];
    }

    #[Test]
    #[DataProvider('edDSASignatureLengthProvider')]
    public function anEdDSASignatureOfTheWrongLengthIsADecodingFailure(string $pem, int $length, string $name): void
    {
        $der = self::replace(
            PEM::fromString($pem)->data(),
            2,
            BitString::create(str_repeat("\x01", $length))
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage($name . ' signature must be');
        Certificate::fromDER($der);
    }

    #[Test]
    #[DataProvider('edDSASignatureLengthProvider')]
    public function aRequestWithAnEdDSASignatureOfTheWrongLengthIsADecodingFailure(
        string $pem,
        int $length,
        string $name
    ): void {
        $algo = Certificate::fromPEM(PEM::fromString($pem))->signatureAlgorithm()->toASN1();
        $der = self::replace(
            self::replace(self::der('/certs/acme-rsa.csr'), 1, $algo),
            2,
            BitString::create(str_repeat("\x01", $length))
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage($name . ' signature must be');
        CertificationRequest::fromDER($der);
    }

    #[Test]
    public function edDSASignaturesOfTheRightLengthStillDecode(): void
    {
        $ed25519 = Certificate::fromPEM(PEM::fromString(self::ED25519_CERTIFICATE));
        $ed448 = Certificate::fromPEM(PEM::fromString(self::ED448_CERTIFICATE));

        static::assertInstanceOf(Ed25519Signature::class, $ed25519->signatureValue());
        static::assertSame(64, mb_strlen($ed25519->signatureValue()->bitString()->string(), '8bit'));
        static::assertInstanceOf(Ed448Signature::class, $ed448->signatureValue());
        static::assertSame(114, mb_strlen($ed448->signatureValue()->bitString()->string(), '8bit'));
        static::assertSame(PEM::fromString(self::ED25519_CERTIFICATE)->data(), $ed25519->toDER());
        static::assertSame(PEM::fromString(self::ED448_CERTIFICATE)->data(), $ed448->toDER());
    }

    #[Test]
    public function theSignatureConstructorsStillRefuseABadArgumentAsBefore(): void
    {
        // Only decoding reports the length as a decoding failure: a caller building the value keeps the
        // exception the constructor documents.
        foreach ([
            static fn (): Ed25519Signature => Ed25519Signature::create(str_repeat("\0", 63)),
            static fn (): Ed448Signature => Ed448Signature::create(str_repeat("\0", 113)),
        ] as $create) {
            try {
                $create();
                static::fail('The constructor must refuse a signature of the wrong length.');
            } catch (InvalidArgumentException) {
                static::addToAssertionCount(1);
            }
        }
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function invalidECPointProvider(): Iterator
    {
        yield 'empty' => [''];
        yield 'point at infinity' => ["\x00"];
        yield 'hybrid form' => ["\x06" . str_repeat("\x01", 64)];
        yield 'not a point at all' => [str_repeat("\x30", 65)];
    }

    #[Test]
    #[DataProvider('invalidECPointProvider')]
    public function anInvalidECPointInAPublicKeyInfoIsADecodingFailure(string $point): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Invalid ECPoint');
        PublicKeyInfo::fromDER(self::ecPublicKeyInfo($point))->publicKey();
    }

    #[Test]
    #[DataProvider('invalidECPointProvider')]
    public function anInvalidECPointInAPublicKeyPEMIsADecodingFailure(string $point): void
    {
        $pem = PEM::create(PEM::TYPE_PUBLIC_KEY, self::ecPublicKeyInfo($point));

        foreach ([
            static fn (): PublicKey => PublicKey::fromPEM($pem),
            static fn (): ECPublicKey => ECPublicKey::fromPEM($pem),
        ] as $decode) {
            try {
                $decode();
                static::fail('An invalid EC point must be refused.');
            } catch (UnexpectedValueException $e) {
                static::assertStringContainsString('Invalid ECPoint', $e->getMessage());
            }
        }
    }

    #[Test]
    #[DataProvider('invalidECPointProvider')]
    public function anInvalidECPointInAPrivateKeyIsADecodingFailure(string $point): void
    {
        $key = ECPrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ec/ec_private_key.pem'));
        $der = Sequence::create(
            Integer::create(1),
            OctetString::create($key->privateKeyOctets()),
            ExplicitlyTaggedType::create(0, ObjectIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1)),
            ExplicitlyTaggedType::create(1, BitString::create($point))
        )->toDER();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Invalid ECPoint');
        ECPrivateKey::fromDER($der)->publicKey();
    }

    #[Test]
    public function validECPointsStillDecode(): void
    {
        $uncompressed = PublicKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ec/public_key.pem'));
        $compressed = PublicKey::fromPEM(PEM::fromString(self::P256_COMPRESSED_PUBLIC_KEY));
        $fromPrivate = ECPrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ec/ec_private_key.pem'))->publicKey();
        $fromCertificate = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ecdsa.pem'))
            ->tbsCertificate()
            ->subjectPublicKeyInfo()
            ->publicKey();

        static::assertInstanceOf(ECPublicKey::class, $uncompressed);
        static::assertFalse($uncompressed->isCompressed());
        static::assertInstanceOf(ECPublicKey::class, $compressed);
        static::assertTrue($compressed->isCompressed());
        static::assertSame(33, mb_strlen($compressed->ECPoint(), '8bit'));
        static::assertInstanceOf(ECPublicKey::class, $fromPrivate);
        static::assertInstanceOf(ECPublicKey::class, $fromCertificate);
        static::assertSame(65, mb_strlen($fromCertificate->ECPoint(), '8bit'));
        static::assertInstanceOf(
            ECPublicKey::class,
            ECPublicKey::fromPEM(PEM::fromString(self::P256_COMPRESSED_PUBLIC_KEY))
        );
    }

    #[Test]
    public function theECPublicKeyConstructorStillRefusesABadArgumentAsBefore(): void
    {
        $this->expectException(InvalidArgumentException::class);
        ECPublicKey::create("\x00");
    }

    private static function rc2Identifier(int $version): Sequence
    {
        return Sequence::create(
            ObjectIdentifier::create(AlgorithmIdentifier::OID_RC2_CBC),
            Sequence::create(Integer::create($version), OctetString::create(str_repeat("\0", 8)))
        );
    }

    private static function ecPublicKeyInfo(string $point): string
    {
        return Sequence::create(
            ECPublicKeyAlgorithmIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1)->toASN1(),
            BitString::create($point)
        )->toDER();
    }

    private static function der(string $asset): string
    {
        return PEM::fromFile(TEST_ASSETS_DIR . $asset)->data();
    }

    /**
     * Replace one element of the outer sequence of a DER encoding.
     */
    private static function replace(string $der, int $index, Element $element): string
    {
        return Sequence::fromDER($der)->withReplaced($index, $element)->toDER();
    }

    /**
     * Replace one element of the first element of the outer sequence: the tbsCertificate of a certificate.
     */
    private static function replaceInFirst(string $der, int $index, Element $element): string
    {
        $outer = Sequence::fromDER($der);
        $first = $outer->at(0)
            ->asSequence()
            ->withReplaced($index, $element);

        return $outer->withReplaced(0, $first)->toDER();
    }
}
