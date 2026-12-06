<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA44AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA65AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA87AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSAAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\MLDSA\MLDSAPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\MLDSA\MLDSAPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use function sprintf;

/**
 * A certificate signed with ML-DSA could not be read: the identifiers of RFC 9881 were unknown, so the signature
 * algorithm was refused as unsupported when the certificate was parsed. Only an ML-DSA key in a certificate that a
 * classical CA had signed could be read, as a key of an unknown algorithm.
 *
 * The example certificates are those of RFC 9881 appendix C.3, checked with `openssl verify` (OpenSSL 3.5) before
 * they were adopted. They are valid from 2020 to 2040: the path validation is pinned at a date in between.
 *
 * @internal
 */
final class MLDSACertificateTest extends TestCase
{
    private const EXAMPLES_VALIDATION_TIME = '2026-01-01 00:00:00';

    /**
     * @return Iterator<string, array{string, class-string<MLDSAAlgorithmIdentifier>}>
     */
    public static function provideExampleCertificates(): Iterator
    {
        yield 'ML-DSA-44' => ['ml-dsa-44', MLDSA44AlgorithmIdentifier::class];
        yield 'ML-DSA-65' => ['ml-dsa-65', MLDSA65AlgorithmIdentifier::class];
        yield 'ML-DSA-87' => ['ml-dsa-87', MLDSA87AlgorithmIdentifier::class];
    }

    /**
     * @param class-string<MLDSAAlgorithmIdentifier> $class
     */
    #[Test]
    #[DataProvider('provideExampleCertificates')]
    public function anExampleCertificateIsRead(string $name, string $class): void
    {
        $pem = self::pem($name . '-certificate');
        $cert = Certificate::fromPEM($pem);
        $publicKey = $cert->tbsCertificate()
            ->subjectPublicKeyInfo()
            ->publicKey();

        static::assertInstanceOf($class, $cert->signatureAlgorithm());
        static::assertInstanceOf($class, $cert->tbsCertificate()->signature());
        static::assertInstanceOf(MLDSAPublicKey::class, $publicKey);
        static::assertSame(
            PublicKeyInfo::fromPEM(self::pem($name . '-public'))->publicKeyData()->string(),
            $publicKey->subjectPublicKey()
                ->string()
        );
        static::assertSame($pem->string(), $cert->toPEM()->string());
    }

    #[Test]
    #[DataProvider('provideExampleCertificates')]
    public function anExampleCertificateVerifiesAndValidates(string $name, string $class): void
    {
        self::requireSupport($class::create());
        $cert = Certificate::fromPEM(self::pem($name . '-certificate'));

        static::assertTrue($cert->verify($cert->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($cert)->validate(self::config($cert, self::EXAMPLES_VALIDATION_TIME))
        );
        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($cert)->validate(
                self::config($cert, self::EXAMPLES_VALIDATION_TIME)->withAllowedSignatureAlgorithms(
                    ...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS
                )
            )
        );
    }

    #[Test]
    #[DataProvider('provideExampleCertificates')]
    public function anUnsupportedRuntimeFailsClosed(string $name, string $class): void
    {
        if ((new OpenSSLCrypto())->supportsSignatureAlgorithm($class::create())) {
            static::markTestSkipped('This runtime verifies ML-DSA.');
        }
        $cert = Certificate::fromPEM(self::pem($name . '-certificate'));
        $errors = [];
        set_error_handler(static function (int $errno, string $message) use (&$errors): bool {
            $errors[] = $message;
            return true;
        });

        try {
            static::assertFalse($cert->verify($cert->tbsCertificate()->subjectPublicKeyInfo()));
            $this->expectException(PathValidationException::class);
            CertificationPath::create($cert)->validate(self::config($cert, self::EXAMPLES_VALIDATION_TIME));
        } finally {
            restore_error_handler();
            static::assertSame([], $errors);
        }
    }

    #[Test]
    public function aClassicalRootIssuesAnMLDSALeafOnEveryRuntime(): void
    {
        $rootKey = PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ca-rsa.pem'))
            ->privateKeyInfo();
        $root = self::certificate('Classical Root', $rootKey->publicKeyInfo(), null, $rootKey, true);
        $leaf = self::certificate(
            'ML-DSA Leaf',
            PublicKeyInfo::fromPEM(self::pem('ml-dsa-65-public')),
            $root,
            $rootKey,
            false
        );

        $result = CertificationPath::create($root, $leaf)->validate(self::config($root));

        static::assertInstanceOf(MLDSAPublicKey::class, $result->getPublicKeyInfo()->publicKey());
    }

    #[Test]
    public function anMLDSARootIssuesTheChain(): void
    {
        self::requireSupport(MLDSA87AlgorithmIdentifier::create());
        [$root, $ca, $leaf] = self::mldsaChain();

        $result = CertificationPath::create($root, $ca, $leaf)->validate(self::config($root));

        static::assertInstanceOf(MLDSAPublicKey::class, $result->getPublicKeyInfo()->publicKey());
        static::assertInstanceOf(MLDSA65AlgorithmIdentifier::class, $leaf->signatureAlgorithm());
    }

    #[Test]
    public function aLeafSignedByAnotherKeyIsRefused(): void
    {
        self::requireSupport(MLDSA65AlgorithmIdentifier::create());
        [$root, $ca] = self::mldsaChain();
        $impostor = MLDSAPrivateKey::create(MLDSA65AlgorithmIdentifier::create(), random_bytes(32))->privateKeyInfo();
        $leaf = self::certificate(
            'ML-DSA-44 Leaf',
            self::privateKeyInfo('ml-dsa-44-seed')->publicKeyInfo(),
            $ca,
            $impostor,
            false
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Certificate signature doesn't match.");
        CertificationPath::create($root, $ca, Certificate::fromDER($leaf->toDER()))->validate(self::config($root));
    }

    #[Test]
    public function openSSLAcceptsTheChainThisLibrarySigns(): void
    {
        self::requireSupport(MLDSA87AlgorithmIdentifier::create());
        [$root, $ca, $leaf] = self::mldsaChain();
        $dir = self::openSSLWorkDirectory();

        try {
            file_put_contents($dir . '/root.pem', $root->toPEM()->string());
            file_put_contents($dir . '/ca.pem', $ca->toPEM()->string());
            file_put_contents($dir . '/leaf.pem', $leaf->toPEM()->string());
            exec(sprintf(
                'openssl verify -CAfile %1$s/root.pem -untrusted %1$s/ca.pem %1$s/leaf.pem 2>&1',
                escapeshellarg($dir)
            ), $output, $status);

            static::assertSame(0, $status, implode("\n", $output));
        } finally {
            self::removeDirectory($dir);
        }
    }

    #[Test]
    public function thisLibraryAcceptsTheChainOpenSSLSigns(): void
    {
        self::requireSupport(MLDSA87AlgorithmIdentifier::create());
        $dir = self::openSSLWorkDirectory();

        try {
            $ok = self::openSSL(
                'openssl req -x509 -newkey ML-DSA-87 -nodes -keyout %1$s/root.key -out %1$s/root.pem -subj /CN=root '
                . '-days 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign',
                $dir
            ) && self::openSSL(
                'openssl req -new -newkey ML-DSA-44 -nodes -keyout %1$s/leaf.key -out %1$s/leaf.csr -subj /CN=leaf',
                $dir
            ) && self::openSSL(
                'openssl x509 -req -in %1$s/leaf.csr -CA %1$s/root.pem -CAkey %1$s/root.key -set_serial 2 -days 1 '
                . '-out %1$s/leaf.pem',
                $dir
            );
            if (! $ok) {
                static::markTestSkipped('The available OpenSSL command cannot issue ML-DSA certificates.');
            }
            $root = Certificate::fromPEM(PEM::fromFile($dir . '/root.pem'));
            $leaf = Certificate::fromPEM(PEM::fromFile($dir . '/leaf.pem'));

            $result = CertificationPath::create($root, $leaf)->validate(self::config($root));

            static::assertInstanceOf(MLDSA87AlgorithmIdentifier::class, $leaf->signatureAlgorithm());
            static::assertInstanceOf(MLDSAPublicKey::class, $result->getPublicKeyInfo()->publicKey());
        } finally {
            self::removeDirectory($dir);
        }
    }

    #[Test]
    public function mlDSAIsInBothAllowedSets(): void
    {
        foreach ([
            AlgorithmIdentifier::OID_ML_DSA_44,
            AlgorithmIdentifier::OID_ML_DSA_65,
            AlgorithmIdentifier::OID_ML_DSA_87,
        ] as $oid) {
            static::assertContains($oid, PathValidationConfig::DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS);
            static::assertContains($oid, PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS);
        }
    }

    /**
     * ML-DSA-87 root, ML-DSA-65 intermediate CA and ML-DSA-44 leaf, from the three forms of the example keys.
     *
     * @return array{Certificate, Certificate, Certificate}
     */
    private static function mldsaChain(): array
    {
        $rootKey = self::privateKeyInfo('ml-dsa-87-seed');
        $caKey = self::privateKeyInfo('ml-dsa-65-both');
        $root = self::certificate('ML-DSA-87 Root', $rootKey->publicKeyInfo(), null, $rootKey, true);
        $ca = self::certificate('ML-DSA-65 CA', $caKey->publicKeyInfo(), $root, $rootKey, true);
        $leaf = self::certificate(
            'ML-DSA-44 Leaf',
            self::privateKeyInfo('ml-dsa-44-expanded')->publicKeyInfo(),
            $ca,
            $caKey,
            false
        );

        return [
            Certificate::fromDER($root->toDER()),
            Certificate::fromDER($ca->toDER()),
            Certificate::fromDER($leaf->toDER()),
        ];
    }

    private static function certificate(
        string $name,
        PublicKeyInfo $publicKey,
        ?Certificate $issuer,
        PrivateKeyInfo $issuerKey,
        bool $ca
    ): Certificate {
        $subject = Name::fromString('cn=' . $name);
        $tbs = TBSCertificate::create(
            $subject,
            $publicKey,
            $issuer?->tbsCertificate()
                ->subject() ?? $subject,
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withRandomSerialNumber()
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, $ca),
                KeyUsageExtension::create(
                    true,
                    $ca
                        ? KeyUsageExtension::KEY_CERT_SIGN | KeyUsageExtension::CRL_SIGN
                        : KeyUsageExtension::DIGITAL_SIGNATURE
                )
            );
        $algo = $issuerKey->algorithmIdentifier() instanceof SignatureAlgorithmIdentifier
            ? $issuerKey->algorithmIdentifier()
            : SHA256WithRSAEncryptionAlgorithmIdentifier::create();

        return $tbs->sign($algo, $issuerKey);
    }

    /**
     * The example certificates are validated at a fixed date within their validity, those built here now.
     */
    private static function config(Certificate $anchor, string $at = 'now'): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable($at), 5)->withTrustAnchor($anchor);
    }

    private static function requireSupport(MLDSAAlgorithmIdentifier $algo): void
    {
        if (! (new OpenSSLCrypto())->supportsSignatureAlgorithm($algo)) {
            static::markTestSkipped('This runtime cannot sign and verify ML-DSA: it needs PHP 8.4 and OpenSSL 3.5.');
        }
    }

    private static function pem(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rfc9881/' . $name . '.pem');
    }

    private static function privateKeyInfo(string $name): PrivateKeyInfo
    {
        return PrivateKeyInfo::fromPEM(self::pem($name));
    }

    private static function openSSLWorkDirectory(): string
    {
        $dir = sys_get_temp_dir() . '/pki-ml-dsa-' . bin2hex(random_bytes(8));
        mkdir($dir);

        return $dir;
    }

    private static function openSSL(string $command, string $dir): bool
    {
        exec(sprintf($command, escapeshellarg($dir)) . ' 2>/dev/null', $output, $status);

        return $status === 0;
    }

    private static function removeDirectory(string $dir): void
    {
        array_map(unlink(...), glob($dir . '/*') ?: []);
        rmdir($dir);
    }
}
