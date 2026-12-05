<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use InvalidArgumentException;
use Iterator;
use LogicException;
use const OPENSSL_KEYTYPE_EC;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoEncoding\PEMBundle;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\ECPublicKeyAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\RSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\CipherAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Signature\RSASignature;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\Exception\ACValidationException;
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
 * The signature policy measured RSA moduli and nothing else.
 *
 * A CA key on a curve whose discrete logarithm is within reach (secp112r1 was solved in 2009) was accepted under any
 * configuration, the hardened one included, and so was an RSA key whose public exponent is 1: with e = 1 a value is
 * its own signature, so anyone could sign under such a key without holding anything. The attribute certificate
 * validator applied the same policy and was open the same way. A key that did not decode escaped validate() as the
 * decoder's exception, because the key was read outside the block that reports a failure as a validation failure.
 *
 * Each file of tests/assets/certs/curves holds the public key of a sub-CA on the curve it is named after, and a leaf
 * certificate signed with that key, so that the curves are exercised on runtimes that could not sign with them.
 *
 * @internal
 */
final class SignatureKeyStrengthTest extends TestCase
{
    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $ecKey = null;

    private static ?PrivateKeyInfo $rsaKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$ecKey = self::key('acme-ec');
        self::$rsaKey = self::key('acme-interm-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$ecKey = null;
        self::$rsaKey = null;
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function curveBelowTheDefaultFloorProvider(): Iterator
    {
        yield 'secp112r1' => ['secp112r1', 112];
        yield 'secp128r1' => ['secp128r1', 128];
        // a binary curve, absent from the table of curves the EC key classes know
        yield 'sect113r1' => ['sect113r1', 113];
    }

    #[Test]
    #[DataProvider('curveBelowTheDefaultFloorProvider')]
    public function aCAKeyOnACurveBelowTheDefaultFloorIsRefused(string $curve, int $bits): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(sprintf('EC key size %d of curve', $bits));
        self::curvePath($curve)->validate(self::defaultConfig());
    }

    #[Test]
    #[DataProvider('curveBelowTheDefaultFloorProvider')]
    public function theHardenedPolicyRefusesThemToo(string $curve, int $bits): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(sprintf('EC key size %d of curve', $bits));
        self::curvePath($curve)->validate(self::hardenedConfig());
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function curveAtOrAboveTheDefaultFloorProvider(): Iterator
    {
        // 160 bits, the floor itself
        yield 'brainpoolP160r1' => ['brainpoolP160r1'];
        yield 'secp160r1' => ['secp160r1'];
        yield 'prime192v1' => ['prime192v1'];
        yield 'secp224r1' => ['secp224r1'];
        yield 'brainpoolP256r1' => ['brainpoolP256r1'];
    }

    #[Test]
    #[DataProvider('curveAtOrAboveTheDefaultFloorProvider')]
    public function aCAKeyOnACurveAtOrAboveTheDefaultFloorStillValidates(string $curve): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::curvePath($curve)->validate(self::defaultConfig()));
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function curveBelowTheHardenedFloorProvider(): Iterator
    {
        yield 'brainpoolP160r1' => ['brainpoolP160r1', 160];
        yield 'secp160r1' => ['secp160r1', 161];
        // 192 bits, the last size below the floor among the curves in use
        yield 'prime192v1' => ['prime192v1', 192];
    }

    #[Test]
    #[DataProvider('curveBelowTheHardenedFloorProvider')]
    public function theHardenedFloorRefusesWhatTheDefaultAccepts(string $curve, int $bits): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(sprintf('EC key size %d of curve', $bits));
        self::curvePath($curve)->validate(self::hardenedConfig());
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function curveAtOrAboveTheHardenedFloorProvider(): Iterator
    {
        // 224 bits, the floor itself
        yield 'secp224r1' => ['secp224r1'];
        yield 'brainpoolP256r1' => ['brainpoolP256r1'];
    }

    #[Test]
    #[DataProvider('curveAtOrAboveTheHardenedFloorProvider')]
    public function aCAKeyAtOrAboveTheHardenedFloorStillValidates(string $curve): void
    {
        static::assertInstanceOf(
            PathValidationResult::class,
            self::curvePath($curve)->validate(self::hardenedConfig())
        );
    }

    #[Test]
    public function theShippedP256ChainValidatesUnderTheHardenedPolicy(): void
    {
        $root = self::selfSigned(self::$ecKey, ECDSAWithSHA256AlgorithmIdentifier::create());
        $leaf = self::issue($root, self::$ecKey, self::$rsaKey->publicKeyInfo(), 'cn=leaf', false);

        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($root, $leaf)->validate(self::hardenedConfig())
        );
    }

    /**
     * For every curve the runtime can sign and verify with, a sub-CA key on that curve is accepted exactly when the
     * size OpenSSL reports for it reaches the floor, so the curve sizes the policy knows are OpenSSL's.
     */
    #[Test]
    public function everyCurveOfTheRuntimeIsMeasuredAsOpenSSLMeasuresIt(): void
    {
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());
        $exercised = [];
        $mismatches = [];
        foreach (openssl_get_curve_names() ?: [] as $name) {
            $key = openssl_pkey_new([
                'private_key_type' => OPENSSL_KEYTYPE_EC,
                'curve_name' => $name,
            ]);
            $details = $key === false ? false : openssl_pkey_get_details($key);
            // OpenSSL lists curves it cannot make a key on, such as Oakley-EC2N-3
            if ($details === false || ! openssl_pkey_export($key, $pem)) {
                continue;
            }
            $subKey = PrivateKey::fromPEM(PEM::fromString($pem))->privateKeyInfo();
            $sub = self::issue($root, self::$rootKey, $subKey->publicKeyInfo(), 'cn=Sub CA', true);
            try {
                $leaf = self::issue($sub, $subKey, self::$ecKey->publicKeyInfo(), 'cn=leaf', false);
                $path = CertificationPath::create($root, $sub, $leaf);
                $path->validate(self::defaultConfig()->withMinimumECKeySize(0));
            } catch (RuntimeException) {
                // a curve the runtime cannot sign or verify ECDSA on, such as SM2
                continue;
            }
            $exercised[] = $name;
            foreach ([
                PathValidationConfig::DEFAULT_MINIMUM_EC_KEY_SIZE,
                PathValidationConfig::HARDENED_MINIMUM_EC_KEY_SIZE,
            ] as $floor) {
                try {
                    $path->validate(self::defaultConfig()->withMinimumECKeySize($floor));
                    $accepted = true;
                } catch (PathValidationException) {
                    $accepted = false;
                }
                if ($accepted !== $details['bits'] >= $floor) {
                    $mismatches[] = sprintf(
                        '%s (%d bits) %s under a floor of %d bits',
                        $name,
                        $details['bits'],
                        $accepted ? 'accepted' : 'refused',
                        $floor
                    );
                }
            }
        }

        static::assertSame([], $mismatches);
        foreach (['prime256v1', 'secp384r1', 'secp521r1'] as $name) {
            static::assertContains($name, $exercised);
        }
    }

    /**
     * The roots of a real bundle verify their own signature, as the issuer of the next certificate of a path,
     * under the default policy and under the hardened EC floor. They hold RSA keys with the exponents 3, 40409,
     * 43147 and 65537, and keys on P-256 and P-384.
     */
    #[Test]
    public function theRootsOfARealBundleStillVerifyTheirOwnSignature(): void
    {
        $failures = [];
        $keys = [];
        foreach ([TEST_ASSETS_DIR . '/cacert.pem', TEST_ASSETS_DIR . '/certs/feitian-ca.pem'] as $file) {
            foreach (PEMBundle::fromFile($file)->all() as $pem) {
                $cert = Certificate::fromPEM($pem);
                $tbs = $cert->tbsCertificate();
                // a root that another CA certified is not signed with its own key
                if (! $tbs->issuer()->equals($tbs->subject())) {
                    continue;
                }
                $config = PathValidationConfig::create($tbs->validity()->notBefore()->dateTime()->modify('+1 day'), 3)
                    ->withTrustAnchor($cert)
                    ->withLegacyV1IntermediatesTrusted(true)
                    ->withAllowedSignatureAlgorithms($cert->signatureAlgorithm()->oid());
                foreach ([
                    $config,
                    $config->withMinimumECKeySize(PathValidationConfig::HARDENED_MINIMUM_EC_KEY_SIZE),
                ] as $policy) {
                    try {
                        CertificationPath::create($cert, $cert)->validate($policy);
                    } catch (PathValidationException $e) {
                        $failures[] = $tbs->subject()
                            ->toString() . ': ' . $e->getMessage();
                    }
                }
                $algo = $tbs->subjectPublicKeyInfo()
                    ->algorithmIdentifier();
                $keys[] = $algo instanceof ECPublicKeyAlgorithmIdentifier
                    ? $algo->namedCurve()
                    : 'e=' . RSAPublicKey::fromDER($tbs->subjectPublicKeyInfo()->publicKeyData()->string())
                        ->publicExponent();
            }
        }

        static::assertSame([], $failures);
        foreach ([
            'e=3',
            'e=40409',
            'e=43147',
            'e=65537',
            ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1,
            ECPublicKeyAlgorithmIdentifier::CURVE_SECP384R1,
        ] as $key) {
            static::assertContains($key, $keys);
        }
    }

    #[Test]
    public function theECFloorCanBeDisabled(): void
    {
        $config = self::defaultConfig()->withMinimumECKeySize(0);

        static::assertSame(0, $config->minimumECKeySize());
        static::assertInstanceOf(PathValidationResult::class, self::curvePath('secp112r1')->validate($config));
    }

    #[Test]
    public function aNegativeECFloorIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        PathValidationConfig::defaultConfig()->withMinimumECKeySize(-1);
    }

    #[Test]
    public function theECFloorsMatchTheStrengthOfTheRSAFloors(): void
    {
        // 160 bit curves and 1024 bit RSA give about 80 bits of security, 224 bit curves and 2048 bit RSA about 112
        static::assertSame(160, PathValidationConfig::DEFAULT_MINIMUM_EC_KEY_SIZE);
        static::assertSame(224, PathValidationConfig::HARDENED_MINIMUM_EC_KEY_SIZE);
        static::assertSame(
            PathValidationConfig::DEFAULT_MINIMUM_EC_KEY_SIZE,
            PathValidationConfig::defaultConfig()->minimumECKeySize()
        );
    }

    #[Test]
    public function aCurveOfUnknownSizeIsRefusedWhileAFloorIsSet(): void
    {
        $pem = PEMBundle::fromFile(TEST_ASSETS_DIR . '/certs/curves/secp224r1.pem')->all();
        $key = PublicKeyInfo::create(
            ECPublicKeyAlgorithmIdentifier::create('1.3.6.1.3.1'),
            PublicKeyInfo::fromPEM($pem[0])->publicKeyData()
        );
        $path = self::subCAPath($key, Certificate::fromPEM($pem[1]));

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('EC curve 1.3.6.1.3.1 has no known key size');
        $path->validate(self::defaultConfig());
    }

    #[Test]
    public function rsaPathsAreNotAffectedByTheECFloor(): void
    {
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());
        $leaf = self::issue($root, self::$rootKey, self::$ecKey->publicKeyInfo(), 'cn=leaf', false);

        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($root, $leaf)
                ->validate(self::hardenedConfig()->withMinimumECKeySize(521))
        );
    }

    #[Test]
    public function aLeafForgedUnderAnExponentOneKeyIsRefused(): void
    {
        $path = self::forgedPath('1');

        foreach ([self::defaultConfig(), self::hardenedConfig()] as $config) {
            try {
                $path->validate($config);
                static::fail('A certificate forged under a key whose exponent is 1 must be refused.');
            } catch (PathValidationException $e) {
                static::assertSame('RSA public exponent 1 is not an odd number of at least 3.', $e->getMessage());
            }
        }
    }

    #[Test]
    public function theExponentIsCheckedWithTheSizeCheckDisabled(): void
    {
        // the exponent makes the key a non-key, not a weak one: no floor setting lets it through
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('RSA public exponent 1 is not');
        self::forgedPath('1')->validate(self::defaultConfig()->withMinimumRSAKeySize(0));
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function invalidExponentProvider(): Iterator
    {
        yield 'zero' => ['0'];
        yield 'negative' => ['-3'];
        yield 'two' => ['2'];
        yield 'even' => ['65536'];
        yield 'even and large' => ['65538'];
    }

    #[Test]
    #[DataProvider('invalidExponentProvider')]
    public function anRSAKeyWithAnExponentThatIsNoRSAExponentIsRefused(string $exponent): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(sprintf('RSA public exponent %s is not an odd number of at least 3.', $exponent));
        self::forgedPath($exponent)->validate(self::defaultConfig());
    }

    #[Test]
    public function exponentsThreeAnd65537StillValidate(): void
    {
        $e3 = self::key('rsa-exponent-3');
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());

        foreach ([['3', $e3], ['65537', self::$rsaKey]] as [$exponent, $key]) {
            static::assertSame(
                $exponent,
                RSAPublicKey::fromDER($key->publicKeyInfo()->publicKeyData()->string())->publicExponent()
            );
            $sub = self::issue($root, self::$rootKey, $key->publicKeyInfo(), 'cn=Sub CA', true);
            $leaf = self::issue($sub, $key, self::$ecKey->publicKeyInfo(), 'cn=leaf', false);
            static::assertInstanceOf(
                PathValidationResult::class,
                CertificationPath::create($root, $sub, $leaf)->validate(self::hardenedConfig())
            );
        }
    }

    #[Test]
    public function anIssuerKeyThatDoesNotDecodeFailsTheValidation(): void
    {
        $key = PublicKeyInfo::create(RSAEncryptionAlgorithmIdentifier::create(), BitString::create("\x30\x03\x02\x01"));
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());
        $sub = self::issue($root, self::$rootKey, $key, 'cn=Sub CA', true);
        $leaf = self::issue($sub, self::$rsaKey, self::$ecKey->publicKeyInfo(), 'cn=leaf', false);

        try {
            CertificationPath::create($root, $sub, $leaf)->validate(self::defaultConfig());
            static::fail('A path whose issuer key does not decode must be refused.');
        } catch (PathValidationException $e) {
            static::assertInstanceOf(DecodeException::class, $e->getPrevious());
        }
    }

    #[Test]
    public function anAttributeCertificateForgedUnderAnExponentOneAuthorityIsRefused(): void
    {
        $n = RSAPublicKey::fromDER(self::$rsaKey->publicKeyInfo()->publicKeyData()->string())->modulus();
        $aaKey = RSAPublicKey::create($n, '1')->publicKeyInfo();
        [$root, $holder, $aa] = self::attributeChain($aaKey);
        $ac = self::attributeCertificate($holder, $aa, self::$ecKey, self::forger());

        $this->expectException(ACValidationException::class);
        $this->expectExceptionMessage('RSA public exponent 1 is not an odd number of at least 3.');
        self::validateAttributeCertificate($ac, $root, $holder, $aa, self::hardenedConfig());
    }

    #[Test]
    public function anAttributeAuthorityKeyBelowTheECFloorIsRefused(): void
    {
        // the authority's key is on P-256, so a floor above it stands in for a weak curve
        [$root, $holder, $aa] = self::attributeChain(self::$ecKey->publicKeyInfo());
        $ac = self::attributeCertificate($holder, $aa, self::$ecKey);

        $this->expectException(ACValidationException::class);
        $this->expectExceptionMessage('EC key size 256 of curve');
        self::validateAttributeCertificate(
            $ac,
            $root,
            $holder,
            $aa,
            self::defaultConfig()->withMinimumECKeySize(384)
        );
    }

    #[Test]
    public function anECAttributeAuthorityStillValidatesUnderTheHardenedPolicy(): void
    {
        [$root, $holder, $aa] = self::attributeChain(self::$ecKey->publicKeyInfo());
        $ac = self::attributeCertificate($holder, $aa, self::$ecKey);

        static::assertInstanceOf(
            AttributeCertificate::class,
            self::validateAttributeCertificate($ac, $root, $holder, $aa, self::hardenedConfig())
        );
    }

    #[Test]
    public function anAttributeAuthorityKeyThatDoesNotDecodeFailsTheValidation(): void
    {
        $key = PublicKeyInfo::create(RSAEncryptionAlgorithmIdentifier::create(), BitString::create("\x30\x03\x02\x01"));
        [$root, $holder, $aa] = self::attributeChain($key);
        $ac = self::attributeCertificate($holder, $aa, self::$rsaKey);

        try {
            self::validateAttributeCertificate($ac, $root, $holder, $aa, self::defaultConfig());
            static::fail('An attribute certificate whose authority key does not decode must be refused.');
        } catch (ACValidationException $e) {
            static::assertInstanceOf(DecodeException::class, $e->getPrevious());
        }
    }

    private static function defaultConfig(): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable(), 5);
    }

    private static function hardenedConfig(): PathValidationConfig
    {
        return self::defaultConfig()
            ->withAllowedSignatureAlgorithms(...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS)
            ->withMinimumRSAKeySize(PathValidationConfig::HARDENED_MINIMUM_RSA_KEY_SIZE)
            ->withMinimumECKeySize(PathValidationConfig::HARDENED_MINIMUM_EC_KEY_SIZE);
    }

    /**
     * Root, sub-CA on the given curve, and the leaf that sub-CA signed.
     */
    private static function curvePath(string $curve): CertificationPath
    {
        [$key, $leaf] = PEMBundle::fromFile(TEST_ASSETS_DIR . '/certs/curves/' . $curve . '.pem')->all();

        return self::subCAPath(PublicKeyInfo::fromPEM($key), Certificate::fromPEM($leaf));
    }

    private static function subCAPath(PublicKeyInfo $subKey, Certificate $leaf): CertificationPath
    {
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());
        $sub = self::issue($root, self::$rootKey, $subKey, 'cn=Sub CA', true);

        return CertificationPath::create($root, $sub, $leaf);
    }

    /**
     * A path whose leaf was "signed" under a sub-CA key with the given exponent, without any private key.
     */
    private static function forgedPath(string $exponent): CertificationPath
    {
        $n = RSAPublicKey::fromDER(self::$rsaKey->publicKeyInfo()->publicKeyData()->string())->modulus();
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());
        $subKey = RSAPublicKey::create($n, $exponent)->publicKeyInfo();
        $sub = self::issue($root, self::$rootKey, $subKey, 'cn=Sub CA', true);
        $leaf = TBSCertificate::create(
            Name::fromString('cn=victim.example'),
            self::$ecKey->publicKeyInfo(),
            $sub->tbsCertificate()
                ->subject(),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(3)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$ecKey, self::forger());

        return CertificationPath::create($root, $sub, Certificate::fromDER($leaf->toDER()));
    }

    /**
     * A crypto engine that signs without the private key: under an RSA key whose exponent is 1, s^e mod n is s, so
     * the EMSA-PKCS1-v1_5 encoding of the digest is its own signature. The key it is handed is ignored.
     */
    private static function forger(): Crypto
    {
        return new class() extends Crypto {
            public function sign(
                string $data,
                PrivateKeyInfo $privkey_info,
                SignatureAlgorithmIdentifier $algo
            ): Signature {
                $digestInfo = hex2bin('3031300d060960864801650304020105000420') . hash('sha256', $data, true);

                return RSASignature::fromSignatureString(
                    "\x00\x01" . str_repeat("\xff", 256 - 3 - mb_strlen($digestInfo, '8bit')) . "\x00" . $digestInfo
                );
            }

            public function verify(
                string $data,
                Signature $signature,
                PublicKeyInfo $pubkey_info,
                SignatureAlgorithmIdentifier $algo
            ): bool {
                return (new OpenSSLCrypto())->verify($data, $signature, $pubkey_info, $algo);
            }

            public function encrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                throw new LogicException('Not used.');
            }

            public function decrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                throw new LogicException('Not used.');
            }
        };
    }

    private static function selfSigned(PrivateKeyInfo $key, SignatureAlgorithmIdentifier $algo): Certificate
    {
        return TBSCertificate::create(
            Name::fromString('cn=Root'),
            $key->publicKeyInfo(),
            Name::fromString('cn=Root'),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            )
            ->sign($algo, $key);
    }

    private static function issue(
        Certificate $issuer,
        PrivateKeyInfo $issuerKey,
        PublicKeyInfo $subjectKey,
        string $subject,
        bool $ca
    ): Certificate {
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey,
            $issuer->tbsCertificate()
                ->subject(),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )->withSerialNumber(2);
        if ($ca) {
            $tbs = $tbs->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            );
        }
        $algo = $issuerKey->algorithmIdentifier()
            ->oid() === RSAEncryptionAlgorithmIdentifier::OID_RSA_ENCRYPTION
            ? SHA256WithRSAEncryptionAlgorithmIdentifier::create()
            : ECDSAWithSHA256AlgorithmIdentifier::create();

        return $tbs->sign($algo, $issuerKey);
    }

    /**
     * @return array{Certificate, Certificate, Certificate} Root, holder and attribute authority
     */
    private static function attributeChain(PublicKeyInfo $aaKey): array
    {
        $root = self::selfSigned(self::$rootKey, SHA256WithRSAEncryptionAlgorithmIdentifier::create());
        $holder = self::issue($root, self::$rootKey, self::$rsaKey->publicKeyInfo(), 'cn=Holder', false);
        $aa = TBSCertificate::create(
            Name::fromString('cn=AA'),
            $aaKey,
            $root->tbsCertificate()
                ->subject(),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(4)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, false),
                KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);

        return [$root, $holder, $aa];
    }

    private static function attributeCertificate(
        Certificate $holder,
        Certificate $aa,
        PrivateKeyInfo $key,
        ?Crypto $crypto = null
    ): AttributeCertificate {
        $algo = $key->algorithmIdentifier()
            ->oid() === RSAEncryptionAlgorithmIdentifier::OID_RSA_ENCRYPTION || $crypto !== null
            ? SHA256WithRSAEncryptionAlgorithmIdentifier::create()
            : ECDSAWithSHA256AlgorithmIdentifier::create();
        $ac = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($holder)),
            AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('now - 1 hour', 'now + 1 day'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )
            ->withSerialNumber(5)
            ->sign($algo, $key, $crypto);

        return AttributeCertificate::fromDER($ac->toDER());
    }

    private static function validateAttributeCertificate(
        AttributeCertificate $ac,
        Certificate $root,
        Certificate $holder,
        Certificate $aa,
        PathValidationConfig $config
    ): AttributeCertificate {
        return ACValidator::create(
            $ac,
            ACValidationConfig::create(CertificationPath::create($root, $holder), CertificationPath::create($root, $aa))
                ->withPathValidationConfig($config)
        )->validate();
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
