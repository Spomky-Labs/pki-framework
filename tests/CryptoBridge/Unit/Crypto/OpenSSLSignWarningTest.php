<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoBridge\Unit\Crypto;

use function chr;
use const E_ALL;
use const E_DEPRECATED;
use const E_USER_DEPRECATED;
use ErrorException;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed25519AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed448AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\MD2WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use function sprintf;
use function strlen;
use UnexpectedValueException;

/**
 * openssl_sign() warns when the private key cannot be loaded, and an application turning warnings into
 * ErrorException (Laravel, Symfony debug) got that exception instead of the RuntimeException sign() reports a failed
 * signature with.
 *
 * OpenSSL refuses a PKCS#8 key whose inner structure it cannot decode: an RSA or EC key that is an empty SEQUENCE,
 * an Ed25519 or Ed448 key of the wrong length on the runtimes that sign EdDSA. Each one is covered, directly and
 * through every object that signs. Next to them, a good key of each type must still sign, a key OpenSSL loads but
 * cannot sign with must still fail in openssl_sign(), and an unsupported digest must still be reported first.
 *
 * Every call runs under an error handler that throws on any warning, even one silenced with @, so that a warning
 * left anywhere on the way fails the test.
 *
 * @internal
 */
final class OpenSSLSignWarningTest extends TestCase
{
    /**
     * RFC 8032 sect. 7.1 test 1 and sect. 7.4 "Blank": the private key and its signature of the empty message.
     */
    private const EDDSA_VECTORS = [
        'ed25519' => [
            'key' => '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
            'signature' => 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970'
                . '1cf9b46bd25bf5f0595bbe24655141438e7a100b',
        ],
        'ed448' => [
            'key' => '6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b9449'
                . '2f8f032e7549a20098f95b',
            'signature' => '533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22'
                . 'ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530'
                . 'a113a0f4dbb61149f05a7363268c71d95808ff2e652600',
        ],
    ];

    /**
     * @return Iterator<string, array{string}>
     */
    public static function provideKeyTypes(): Iterator
    {
        yield 'RSA' => ['rsa'];
        yield 'EC' => ['ec'];
        yield 'Ed25519' => ['ed25519'];
        yield 'Ed448' => ['ed448'];
    }

    #[Test]
    #[DataProvider('provideKeyTypes')]
    public function signThrowsARuntimeExceptionForAPrivateKeyOpenSSLCannotLoad(string $type): void
    {
        $key = self::unloadablePrivateKey($type);
        $algo = self::signatureAlgorithm($type);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Failed to load the private key');
        self::underErrorExceptionHandler(static fn (): Signature => (new OpenSSLCrypto())->sign('', $key, $algo));
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function provideSigners(): Iterator
    {
        yield 'certificate' => ['certificate'];
        yield 'certification request' => ['request'];
        yield 'attribute certificate' => ['attribute certificate'];
    }

    #[Test]
    #[DataProvider('provideSigners')]
    public function everyObjectThatSignsReportsAPrivateKeyOpenSSLCannotLoad(string $signer): void
    {
        $key = self::unloadablePrivateKey('rsa');
        $algo = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $sign = match ($signer) {
            'certificate' => static fn (): Certificate => TBSCertificate::create(
                Name::fromString('cn=subject'),
                self::privateKey('rsa')->publicKeyInfo(),
                Name::fromString('cn=issuer'),
                Validity::fromStrings('now - 1 hour', 'now + 1 hour')
            )->sign($algo, $key),
            'request' => static fn (): CertificationRequest => CertificationRequestInfo::create(
                Name::fromString('cn=subject'),
                self::privateKey('rsa')->publicKeyInfo()
            )->sign($algo, $key),
            default => static fn (): AttributeCertificate => AttributeCertificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem'))
                ->acinfo()
                ->sign($algo, $key),
        };

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Failed to load the private key');
        self::underErrorExceptionHandler($sign);
    }

    /**
     * An RSA or EC signature is checked by verifying it. EdDSA is deterministic, so the signature of the empty
     * message with RFC 8032's key must be RFC 8032's.
     */
    #[Test]
    #[DataProvider('provideKeyTypes')]
    public function aGoodKeyStillSigns(string $type): void
    {
        $crypto = new OpenSSLCrypto();
        $key = self::privateKey($type);
        $algo = self::signatureAlgorithm($type);

        $signature = self::underErrorExceptionHandler(static fn (): Signature => $crypto->sign('', $key, $algo));

        if ($type === 'rsa' || $type === 'ec') {
            static::assertTrue($crypto->verify('', $signature, $key->publicKeyInfo(), $algo));
        } else {
            static::assertSame(self::EDDSA_VECTORS[$type]['signature'], bin2hex($signature->bitString()->string()));
        }
    }

    /**
     * This RSA key decodes, so OpenSSL loads it, and only fails to sign with it: that failure is still the one of
     * openssl_sign().
     */
    #[Test]
    public function aKeyOpenSSLLoadsButCannotSignWithStillFailsInOpenSSLSign(): void
    {
        $key = RSAPrivateKey::create('0', '0', '0', '0', '0', '0', '0', '0')->privateKeyInfo();
        $algo = SHA256WithRSAEncryptionAlgorithmIdentifier::create();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('openssl_sign() failed');
        self::underErrorExceptionHandler(static fn (): Signature => (new OpenSSLCrypto())->sign('', $key, $algo));
    }

    #[Test]
    public function anUnsupportedDigestIsStillReportedBeforeTheKey(): void
    {
        $key = self::unloadablePrivateKey('rsa');
        $algo = MD2WithRSAEncryptionAlgorithmIdentifier::create();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Digest method');
        self::underErrorExceptionHandler(static fn (): Signature => (new OpenSSLCrypto())->sign('', $key, $algo));
    }

    /**
     * Runs the call under an error handler that turns any warning or notice into an ErrorException, without
     * checking error_reporting(), so that a warning silenced with @ throws as well, then restores the previous
     * handler whatever happens. Deprecations are left to PHPUnit, since frameworks log them rather than throw.
     *
     * @template T
     *
     * @param callable(): T $call
     *
     * @return T
     */
    private static function underErrorExceptionHandler(callable $call): mixed
    {
        set_error_handler(static function (int $no, string $str, string $file, int $line): never {
            throw new ErrorException($str, 0, $no, $file, $line);
        }, E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);
        try {
            return $call();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * A good private key of the given type. The EdDSA ones are RFC 8032's, and skip the test where the runtime
     * cannot sign with them, which sign() reports before it looks at the key.
     */
    private static function privateKey(string $type): PrivateKeyInfo
    {
        if ($type === 'rsa' || $type === 'ec') {
            $file = $type === 'rsa' ? '/certs/keys/acme-ca-rsa.pem' : '/certs/keys/acme-ec.pem';

            return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . $file))->privateKeyInfo();
        }
        $seed = (string) hex2bin(self::EDDSA_VECTORS[$type]['key']);
        $key = PrivateKeyInfo::create(self::keyAlgorithm($type), "\x04" . chr(strlen($seed)) . $seed);
        try {
            (new OpenSSLCrypto())->sign('', $key, self::signatureAlgorithm($type));
        } catch (UnexpectedValueException) {
            static::markTestSkipped(sprintf('This runtime cannot sign %s.', self::keyAlgorithm($type)->name()));
        }

        return $key;
    }

    /**
     * A private key with the algorithm of a good key of the given type and an inner structure OpenSSL cannot decode:
     * an empty SEQUENCE for RSA and EC, a curve private key one octet short for EdDSA.
     */
    private static function unloadablePrivateKey(string $type): PrivateKeyInfo
    {
        $key = self::privateKey($type);
        if ($type === 'rsa' || $type === 'ec') {
            return PrivateKeyInfo::create($key->algorithmIdentifier(), Sequence::create()->toDER());
        }
        $seed = substr((string) hex2bin(self::EDDSA_VECTORS[$type]['key']), 1);

        return PrivateKeyInfo::create($key->algorithmIdentifier(), "\x04" . chr(strlen($seed)) . $seed);
    }

    private static function keyAlgorithm(string $type): Ed25519AlgorithmIdentifier|Ed448AlgorithmIdentifier
    {
        return $type === 'ed25519' ? Ed25519AlgorithmIdentifier::create() : Ed448AlgorithmIdentifier::create();
    }

    private static function signatureAlgorithm(string $type): SignatureAlgorithmIdentifier
    {
        return match ($type) {
            'rsa' => SHA256WithRSAEncryptionAlgorithmIdentifier::create(),
            'ec' => ECDSAWithSHA256AlgorithmIdentifier::create(),
            default => self::keyAlgorithm($type),
        };
    }
}
