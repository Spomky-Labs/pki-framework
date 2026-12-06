<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoBridge\Unit\Crypto;

use function chr;
use DateTimeImmutable;
use const E_ALL;
use const E_DEPRECATED;
use const E_USER_DEPRECATED;
use ErrorException;
use Iterator;
use function ord;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed25519AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed448AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use function sprintf;
use function strlen;

/**
 * openssl_verify() warns when the public key cannot be loaded, and an application turning warnings into
 * ErrorException (Laravel, Symfony debug) got an exception that is neither the false of a bad signature nor a
 * RuntimeException out of verify().
 *
 * OpenSSL refuses a key for several reasons: an RSAPublicKey missing its exponent or carrying an extra INTEGER, an
 * EC point off its curve, an EdDSA key of the wrong length. Each one is covered, through every object that verifies
 * a signature and through path validation. Next to them, a good signature of each key type must still verify and an
 * altered one must not, so that answering false to everything cannot pass.
 *
 * @internal
 */
final class OpenSSLVerifyWarningTest extends TestCase
{
    #[Test]
    public function anUnloadableKeyFailsTheVerificationUnderAnErrorExceptionHandler(): void
    {
        $csr = self::csrWithUnloadableKey();
        $cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));
        $issuer = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-interm-rsa.pem'));

        static::assertFalse(self::underErrorExceptionHandler(static fn (): bool => $csr->verify()));
        static::assertFalse(self::underErrorExceptionHandler(
            static fn (): bool => $cert->verify($csr->certificationRequestInfo()->subjectPKInfo())
        ));
        static::assertTrue(self::underErrorExceptionHandler(
            static fn (): bool => $cert->verify($issuer->tbsCertificate()->subjectPublicKeyInfo())
        ));
    }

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
    public function aCertificateFailsTheVerificationWithAnIssuerKeyOpenSSLCannotLoad(string $type): void
    {
        [$cert, $key] = self::certificateWithUnloadableIssuerKey($type);

        static::assertFalse(self::underErrorExceptionHandler(static fn (): bool => $cert->verify($key)));
    }

    #[Test]
    #[DataProvider('provideKeyTypes')]
    public function aGoodSignatureStillVerifiesAndAnAlteredOneDoesNot(string $type): void
    {
        $cert = self::selfSignedCertificate($type);
        $key = $cert->tbsCertificate()
            ->subjectPublicKeyInfo();
        $altered = self::withAlteredSignature($cert);

        static::assertTrue(self::underErrorExceptionHandler(static fn (): bool => $cert->verify($key)));
        static::assertFalse(self::underErrorExceptionHandler(static fn (): bool => $altered->verify($key)));
    }

    #[Test]
    public function anAttributeCertificateFailsTheVerificationWithASignerKeyOpenSSLCannotLoad(): void
    {
        $ac = AttributeCertificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem'));
        $key = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'))
            ->tbsCertificate()
            ->subjectPublicKeyInfo();
        $unloadable = self::unloadableCopyOf($key);

        static::assertTrue(self::underErrorExceptionHandler(static fn (): bool => $ac->verify($key)));
        static::assertFalse(self::underErrorExceptionHandler(static fn (): bool => $ac->verify($unloadable)));
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function provideAnchorKeyTypes(): Iterator
    {
        yield 'RSAPublicKey with a third INTEGER' => ['rsa'];
        yield 'EC point off the curve' => ['ec'];
    }

    /**
     * The anchor key has to reach openssl_verify(). PathValidator decodes it first to measure it, so an RSAPublicKey
     * missing its exponent is refused before OpenSSL is asked; an extra INTEGER or a point off the curve goes through.
     */
    #[Test]
    #[DataProvider('provideAnchorKeyTypes')]
    public function aPathFailsTheValidationWhenOpenSSLCannotLoadTheAnchorKey(string $type): void
    {
        $key = self::privateKey($type);
        $leaf = self::certificate('cn=leaf', $key->publicKeyInfo(), 'cn=anchor', $type, $key);
        $goodAnchor = self::certificate('cn=anchor', $key->publicKeyInfo(), 'cn=anchor', $type, $key);
        $unloadable = self::unloadableCopyOf($key->publicKeyInfo());
        $badAnchor = self::certificate('cn=anchor', $unloadable, 'cn=anchor', $type, $key);
        $path = CertificationPath::create($leaf);
        $good = PathValidationConfig::create(new DateTimeImmutable(), 3)->withTrustAnchor($goodAnchor);
        $bad = PathValidationConfig::create(new DateTimeImmutable(), 3)->withTrustAnchor($badAnchor);

        static::assertInstanceOf(
            PathValidationResult::class,
            self::underErrorExceptionHandler(static fn (): PathValidationResult => $path->validate($good))
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Certificate signature doesn't match.");
        self::underErrorExceptionHandler(static fn (): PathValidationResult => $path->validate($bad));
    }

    /**
     * Runs the call under an error handler that turns a PHP warning or notice into an ErrorException, as Laravel does
     * and Symfony does in debug mode, then restores the previous handler and reporting level whatever happens.
     *
     * Like theirs, it lets an error silenced with @ through: on PHP 8.3 and older, the EdDSA probe of OpenSSLCrypto
     * raises one the first time it runs in a process. PHPUnit lowers error_reporting() while a test runs, which would
     * make every error look silenced, so the call runs with E_ALL as in an application. Deprecations are left to
     * PHPUnit, since frameworks log them rather than throw.
     *
     * @template T
     *
     * @param callable(): T $call
     *
     * @return T
     */
    private static function underErrorExceptionHandler(callable $call): mixed
    {
        $level = error_reporting(E_ALL);
        set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
            if ((error_reporting() & $no) === 0) {
                return true;
            }
            throw new ErrorException($str, 0, $no, $file, $line);
        }, E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);
        try {
            return $call();
        } finally {
            restore_error_handler();
            error_reporting($level);
        }
    }

    /**
     * A CSR whose rsaEncryption key is an RSAPublicKey holding a single INTEGER, which OpenSSL cannot load.
     */
    private static function csrWithUnloadableKey(): CertificationRequest
    {
        return CertificationRequest::fromDER(hex2bin(
            '308188303402010030143112301006035504030c097265717565737465723017300d06092a864886f70d01010105000306'
            . '003003020105a000300d06092a864886f70d01010b0500034100' . str_repeat('02', 64)
        ));
    }

    /**
     * A certificate signed with the algorithm of the given key type, and an issuer key of that type OpenSSL cannot
     * load.
     *
     * The RSA and EC certificates carry a real signature. An EdDSA key is refused before the signature is read, on
     * the runtimes that verify through OpenSSL as on those that go through ext-sodium or cannot verify at all, so a
     * placeholder of the right length is enough there.
     *
     * @return array{Certificate, PublicKeyInfo}
     */
    private static function certificateWithUnloadableIssuerKey(string $type): array
    {
        if ($type === 'rsa' || $type === 'ec') {
            $key = self::privateKey($type);

            return [
                self::certificate('cn=leaf', $key->publicKeyInfo(), 'cn=issuer', $type, $key),
                self::unloadableCopyOf($key->publicKeyInfo()),
            ];
        }
        $algo = $type === 'ed25519' ? Ed25519AlgorithmIdentifier::create() : Ed448AlgorithmIdentifier::create();
        $key = PublicKeyInfo::create($algo, BitString::create(str_repeat("\x01", $type === 'ed25519' ? 31 : 56)));
        $tbs = TBSCertificate::create(
            Name::fromString('cn=leaf'),
            $key,
            Name::fromString('cn=issuer'),
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withSerialNumber('1')
            ->withSignature($algo)
            ->withVersion(TBSCertificate::VERSION_1);
        $signature = BitString::create(str_repeat("\x02", $type === 'ed25519' ? 64 : 114));

        return [Certificate::fromDER(Sequence::create($tbs->toASN1(), $algo->toASN1(), $signature)->toDER()), $key];
    }

    /**
     * A self-signed certificate of the given key type.
     *
     * OpenSSL is the only EdDSA signer available here, so the EdDSA certificates are generated with its command line
     * tool, as in EdDSASignatureTest, and skipped where the runtime cannot verify them.
     */
    private static function selfSignedCertificate(string $type): Certificate
    {
        if ($type === 'rsa' || $type === 'ec') {
            $key = self::privateKey($type);

            return self::certificate('cn=self', $key->publicKeyInfo(), 'cn=self', $type, $key);
        }
        $identifier = $type === 'ed25519' ? Ed25519AlgorithmIdentifier::create() : Ed448AlgorithmIdentifier::create();
        if (! (new OpenSSLCrypto())->supportsSignatureAlgorithm($identifier)) {
            static::markTestSkipped(sprintf('This runtime cannot verify %s.', $identifier->name()));
        }
        $dir = sys_get_temp_dir() . '/pki-unloadable-key-' . bin2hex(random_bytes(8));
        mkdir($dir);
        try {
            exec(sprintf(
                'openssl genpkey -algorithm %s -out %s/key.pem 2>/dev/null',
                escapeshellarg($type),
                escapeshellarg($dir)
            ));
            exec(sprintf(
                'openssl req -new -x509 -key %s/key.pem -subj /CN=eddsa -days 1 -out %s/cert.pem 2>/dev/null',
                escapeshellarg($dir),
                escapeshellarg($dir)
            ));
            if (! file_exists($dir . '/cert.pem')) {
                static::markTestSkipped(sprintf('The available OpenSSL cannot generate an %s key.', $type));
            }

            return Certificate::fromPEM(PEM::fromFile($dir . '/cert.pem'));
        } finally {
            array_map(unlink(...), glob($dir . '/*') ?: []);
            rmdir($dir);
        }
    }

    private static function certificate(
        string $subject,
        PublicKeyInfo $subjectKey,
        string $issuer,
        string $type,
        PrivateKeyInfo $signer
    ): Certificate {
        return TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey,
            Name::fromString($issuer),
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withRandomSerialNumber()
            ->sign(self::signatureAlgorithm($type), $signer);
    }

    private static function privateKey(string $type): PrivateKeyInfo
    {
        $file = $type === 'rsa' ? '/certs/keys/acme-ca-rsa.pem' : '/certs/keys/acme-ec.pem';

        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . $file))->privateKeyInfo();
    }

    private static function signatureAlgorithm(string $type): SignatureAlgorithmIdentifier
    {
        return $type === 'rsa'
            ? SHA256WithRSAEncryptionAlgorithmIdentifier::create()
            : ECDSAWithSHA256AlgorithmIdentifier::create();
    }

    /**
     * The same RSA key with a third INTEGER after the modulus and the exponent, which this library reads past and
     * OpenSSL refuses; for an EC key, the point (1, 1) on the same curve, which is not on it.
     */
    private static function unloadableCopyOf(PublicKeyInfo $key): PublicKeyInfo
    {
        $data = $key->publicKeyData()
            ->string();
        if ($key->algorithmIdentifier()->oid() === AlgorithmIdentifier::OID_RSA_ENCRYPTION) {
            $rsa = UnspecifiedType::fromDER($data)->asSequence();
            $data = Sequence::create($rsa->at(0)->asElement(), $rsa->at(1)->asElement(), Integer::create(1))->toDER();

            return PublicKeyInfo::create($key->algorithmIdentifier(), BitString::create($data));
        }
        $coordinate = str_repeat("\x00", intdiv(strlen($data) - 1, 2) - 1) . "\x01";

        $point = "\x04" . $coordinate . $coordinate;

        return PublicKeyInfo::create($key->algorithmIdentifier(), BitString::create($point));
    }

    /**
     * The same certificate with the last bit of its signature flipped.
     */
    private static function withAlteredSignature(Certificate $cert): Certificate
    {
        $seq = UnspecifiedType::fromDER($cert->toDER())->asSequence();
        $signature = $seq->at(2)
            ->asBitString()
            ->string();
        $signature = substr($signature, 0, -1) . chr(ord($signature[-1]) ^ 1);

        return Certificate::fromDER(
            Sequence::create($seq->at(0)->asElement(), $seq->at(1)->asElement(), BitString::create($signature))->toDER()
        );
    }
}
