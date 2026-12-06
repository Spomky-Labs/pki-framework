<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\CipherAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA1WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\Certificate\CertificateChain;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePoliciesExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;

/**
 * The constraints a trust anchor certificate carries were applied or ignored depending on how the path was built.
 *
 * CertificationPath::toTarget() heads the path with the anchor, which was then processed as a certificate of the path,
 * so its name constraints and pathLenConstraint applied. A path built with create() or fromCertificateChain() without
 * the anchor ignored them, so the peer decided by including the root in the chain or leaving it out. Processing the
 * anchor as a certificate of the path also refused a version 1 root, and the SHA-1 self-signature of a root under the
 * hardened algorithm policy, although nothing relies on that signature.
 *
 * PathValidationConfig::withTrustAnchorConstraintsEnforced() now chooses one behaviour for every construction. Without
 * a choice, every outcome is kept, and a path that validates only because the constraints did not apply is announced.
 *
 * @internal
 */
final class TrustAnchorConstraintsTest extends TestCase
{
    private const NOT_PERMITTED = "Name 'www.bank.tld' is not within the permitted subtrees.";

    private const PATH_TOO_LONG = 'Certification path length exceeded.';

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $intermKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$caKey = self::key('acme-ca-rsa');
        self::$intermKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$caKey = null;
        self::$intermKey = null;
        self::$leafKey = null;
    }

    #[Test]
    public function theChoiceIsUnsetByDefault(): void
    {
        $config = self::config();

        static::assertNull($config->trustAnchorConstraintsEnforced());
        static::assertTrue($config->withTrustAnchorConstraintsEnforced(true)->trustAnchorConstraintsEnforced());
        static::assertFalse($config->withTrustAnchorConstraintsEnforced(false)->trustAnchorConstraintsEnforced());
        static::assertNull($config->trustAnchorConstraintsEnforced());
    }

    #[Test]
    public function byDefaultTheNameConstraintsOfTheAnchorApplyOnlyToAPathThatStartsWithIt(): void
    {
        [$root, $leaf] = self::nameConstrainedPath();
        $config = self::config();

        static::assertSame(
            [self::NOT_PERMITTED, []],
            self::outcome(CertificationPath::toTarget($leaf, CertificateBundle::create($root)), $config)
        );
        static::assertSame(
            [self::NOT_PERMITTED, []],
            self::outcome(CertificationPath::create($root, $leaf), $config->withTrustAnchor($root))
        );
        static::assertSame(
            [self::NOT_PERMITTED, []],
            self::outcome(
                CertificationPath::fromCertificateChain(CertificateChain::create($leaf, $root)),
                $config->withTrustAnchor($root)
            )
        );

        [$refusal, $deprecations] = self::outcome(CertificationPath::create($leaf), $config->withTrustAnchor($root));
        static::assertNull($refusal);
        static::assertCount(1, $deprecations);
        static::assertSame(
            'The constraints of the trust anchor certificate refuse this path: ' . self::NOT_PERMITTED . ' They were '
            . 'not applied because the path does not start with that certificate. Accepting the path is deprecated '
            . 'and it will be refused by default in 2.0.0. Call '
            . 'PathValidationConfig::withTrustAnchorConstraintsEnforced() with true to apply them to every path, or '
            . 'with false to ignore them for every path.',
            $deprecations[0]
        );

        [$refusal, $deprecations] = self::outcome(
            CertificationPath::fromCertificateChain(CertificateChain::create($leaf)),
            $config->withTrustAnchor($root)
        );
        static::assertNull($refusal);
        static::assertCount(1, $deprecations);
    }

    #[Test]
    public function byDefaultThePathLengthConstraintOfTheAnchorAppliesOnlyToAPathThatStartsWithIt(): void
    {
        [$root, $interm, $leaf] = self::lengthConstrainedPath();
        $config = self::config();

        static::assertSame(
            [self::PATH_TOO_LONG, []],
            self::outcome(
                CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create($interm)),
                $config
            )
        );

        [$refusal, $deprecations] = self::outcome(
            CertificationPath::create($interm, $leaf),
            $config->withTrustAnchor($root)
        );
        static::assertNull($refusal);
        static::assertCount(1, $deprecations);
        static::assertStringContainsString(self::PATH_TOO_LONG, $deprecations[0]);
    }

    #[Test]
    public function byDefaultTheExcludedSubtreesOfTheAnchorAreAnnouncedToo(): void
    {
        $root = self::root([
            self::ca(),
            NameConstraintsExtension::create(
                true,
                null,
                GeneralSubtrees::create(GeneralSubtree::create(DNSName::create('bank.tld')))
            ),
        ]);
        $leaf = self::leaf($root, [self::san('www.bank.tld')]);

        [$refusal, $deprecations] = self::outcome(
            CertificationPath::create($leaf),
            self::config()->withTrustAnchor($root)
        );

        static::assertNull($refusal);
        static::assertCount(1, $deprecations);
        static::assertStringContainsString(
            "refuse this path: Name 'www.bank.tld' is within an excluded subtree.",
            $deprecations[0]
        );
    }

    #[Test]
    public function byDefaultThePathIsValidatedTwiceOnlyWhenTheAnchorCarriesConstraints(): void
    {
        $anchors = [
            'no constraint' => [self::root([self::ca()]), 1],
            'pathLenConstraint above the maximum length' => [self::root([self::ca(5)]), 1],
            'pathLenConstraint below the maximum length' => [self::root([self::ca(4)]), 2],
            'name constraints' => [self::root([self::ca(), self::permitsDns('example.com')]), 2],
        ];

        foreach ($anchors as $label => [$root, $expected]) {
            $crypto = self::countingCrypto();
            $path = CertificationPath::create(self::leaf($root, [self::san('www.example.com')]));

            $path->validate(self::config()->withTrustAnchor($root), $crypto);
            static::assertSame($expected, $crypto->verifications, $label);

            $crypto->verifications = 0;
            $path->validate(self::config()->withTrustAnchor($root)->withTrustAnchorConstraintsEnforced(false), $crypto);
            static::assertSame(1, $crypto->verifications, $label);
        }
    }

    #[Test]
    public function byDefaultAnAnchorThatToTargetRefusesIsStillRefused(): void
    {
        [$root, $sub, $leaf] = self::legacyRootPath();
        $path = CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create($sub));

        static::assertSame(
            ['Certificate is not a v3 certificate and cannot be verified as a CA certificate.', []],
            self::outcome($path, self::config())
        );
        static::assertSame(
            ['Signature algorithm sha1-with-rsa-signature is not allowed.', []],
            self::outcome($path, self::hardened(self::config()->withLegacyV1IntermediatesTrusted(true)))
        );
    }

    #[Test]
    public function byDefaultAnAnchorThatWouldRefuseThePathIsAnnounced(): void
    {
        $expired = self::root([self::ca()], self::validity('2020-01-01', '2021-01-01'));
        $leaf = self::leaf($expired);

        [$refusal, $deprecations] = self::outcome(
            CertificationPath::create($leaf),
            self::config()->withTrustAnchor($expired)
        );

        static::assertNull($refusal);
        static::assertCount(1, $deprecations);
        static::assertStringContainsString('refuse this path: Certificate has expired.', $deprecations[0]);
    }

    #[Test]
    public function byDefaultAnAnchorWhoseConstraintsThePathMeetsIsSilent(): void
    {
        $root = self::root([self::ca(1), self::permitsDns('example.com')]);
        $leaf = self::leaf($root, [self::san('www.example.com')]);

        static::assertSame(
            [null, []],
            self::outcome(CertificationPath::create($leaf), self::config()->withTrustAnchor($root))
        );
    }

    #[Test]
    public function byDefaultAnAnchorWithoutConstraintsIsSilent(): void
    {
        $root = self::root([self::ca()]);
        $leaf = self::leaf($root, [self::san('www.bank.tld')]);

        static::assertSame(
            [null, []],
            self::outcome(CertificationPath::create($leaf), self::config()->withTrustAnchor($root))
        );
    }

    #[Test]
    public function enforcedConstraintsApplyToEveryPath(): void
    {
        [$root, $leaf] = self::nameConstrainedPath();
        $config = self::config()->withTrustAnchorConstraintsEnforced(true);

        foreach (self::constructions($root, $leaf) as $label => [$path, $pathConfig]) {
            static::assertSame([self::NOT_PERMITTED, []], self::outcome($path, $pathConfig($config)), $label);
        }

        [$root, $interm, $leaf] = self::lengthConstrainedPath();
        static::assertSame(
            [self::PATH_TOO_LONG, []],
            self::outcome(
                CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create($interm)),
                $config
            )
        );
        static::assertSame(
            [self::PATH_TOO_LONG, []],
            self::outcome(CertificationPath::create($interm, $leaf), $config->withTrustAnchor($root))
        );
    }

    #[Test]
    public function ignoredConstraintsApplyToNoPath(): void
    {
        [$root, $leaf] = self::nameConstrainedPath();
        $config = self::config()->withTrustAnchorConstraintsEnforced(false);

        foreach (self::constructions($root, $leaf) as $label => [$path, $pathConfig]) {
            static::assertSame([null, []], self::outcome($path, $pathConfig($config)), $label);
        }

        [$root, $interm, $leaf] = self::lengthConstrainedPath();
        static::assertSame(
            [null, []],
            self::outcome(
                CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create($interm)),
                $config
            )
        );
    }

    #[Test]
    public function enforcedConstraintsRefuseAnAnchorThatDeniesBeingAValidCA(): void
    {
        $anchors = [
            'Certificate has expired.' => self::root([self::ca()], self::validity('2020-01-01', '2021-01-01')),
            'Certificate validity period has not started.' => self::root(
                [self::ca()],
                self::validity('2027-01-01', '2030-01-01')
            ),
            'Certificate is not a CA certificate.' => self::root([BasicConstraintsExtension::create(true, false)]),
            'keyCertSign usage not set.' => self::root(
                [self::ca(), KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)]
            ),
            'Certificate contains an unhandled critical extension: 1.3.6.1.4.1.99999.1.' => self::root(
                [self::ca(), UnknownExtension::create('1.3.6.1.4.1.99999.1', true, NullType::create())]
            ),
        ];

        foreach ($anchors as $message => $anchor) {
            $leaf = self::leaf($anchor);
            $enforced = self::config()->withTrustAnchorConstraintsEnforced(true);
            $ignored = self::config()->withTrustAnchorConstraintsEnforced(false);

            static::assertSame(
                [$message, []],
                self::outcome(CertificationPath::create($leaf), $enforced->withTrustAnchor($anchor)),
                $message
            );
            static::assertSame(
                [$message, []],
                self::outcome(CertificationPath::toTarget($leaf, CertificateBundle::create($anchor)), $enforced),
                $message
            );
            static::assertSame(
                [null, []],
                self::outcome(CertificationPath::toTarget($leaf, CertificateBundle::create($anchor)), $ignored),
                $message
            );
        }
    }

    #[Test]
    public function onceChosenTheAnchorIsNotProcessedAsACertificateOfThePath(): void
    {
        [$root, $sub, $leaf] = self::legacyRootPath();
        $path = CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create($sub));
        $noBasicConstraints = self::root([]);
        $intermediate = self::issued($noBasicConstraints, self::$caKey, 'cn=Interm', self::$intermKey, [self::ca()]);
        $leafOfIntermediate = self::issued($intermediate, self::$intermKey, 'cn=leaf', self::$leafKey, []);

        foreach ([true, false] as $flag) {
            $config = self::config()->withTrustAnchorConstraintsEnforced($flag);

            static::assertSame([null, []], self::outcome($path, self::hardened($config)));
            static::assertSame(
                [null, []],
                self::outcome(
                    CertificationPath::toTarget(self::leaf($noBasicConstraints), CertificateBundle::create(
                        $noBasicConstraints
                    )),
                    $config
                )
            );
            static::assertSame(
                [null, []],
                self::outcome(
                    CertificationPath::toTarget($leafOfIntermediate, CertificateBundle::create($intermediate)),
                    $config
                )
            );
        }
    }

    #[Test]
    public function enforcedConstraintsLeaveThePolicyExtensionsOfTheAnchorOut(): void
    {
        $policy = '1.3.6.1.4.1.99999.3';
        $root = self::root([self::ca()]);
        $leaf = self::leaf($root, [CertificatePoliciesExtension::create(false, PolicyInformation::create($policy))]);
        $path = CertificationPath::toTarget($leaf, CertificateBundle::create($root));
        $config = self::config()
            ->withExplicitPolicy(true)
            ->withPolicySet($policy);

        static::assertSame(['No valid policies.', []], self::outcome($path, $config));

        $result = $path->validate($config->withTrustAnchorConstraintsEnforced(true));
        static::assertSame(
            [$policy],
            array_map(static fn (PolicyInformation $info) => $info->oid(), $result->policies())
        );
    }

    #[Test]
    public function anAnchorValidatedAsItsOwnTargetIsNotAnAnchorToCheck(): void
    {
        $subject = Name::fromString('cn=Pinned');
        $pinned = TBSCertificate::create($subject, self::$leafKey->publicKeyInfo(), $subject, self::validity())
            ->withSerialNumber('9')
            ->withAdditionalExtensions(BasicConstraintsExtension::create(true, false))
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$leafKey);

        foreach ([true, false] as $flag) {
            static::assertSame(
                [null, []],
                self::outcome(
                    CertificationPath::create($pinned),
                    self::config()->withTrustAnchor($pinned)->withTrustAnchorConstraintsEnforced($flag)
                )
            );
        }
    }

    /**
     * @return array<string, array{CertificationPath, callable(PathValidationConfig): PathValidationConfig}>
     */
    private static function constructions(Certificate $root, Certificate $leaf): array
    {
        $anchored = static fn (PathValidationConfig $config): PathValidationConfig => $config->withTrustAnchor($root);
        $unchanged = static fn (PathValidationConfig $config): PathValidationConfig => $config;

        return [
            'toTarget' => [CertificationPath::toTarget($leaf, CertificateBundle::create($root)), $unchanged],
            'create without the anchor' => [CertificationPath::create($leaf), $anchored],
            'create with the anchor' => [CertificationPath::create($root, $leaf), $anchored],
            'chain without the anchor' => [
                CertificationPath::fromCertificateChain(CertificateChain::create($leaf)),
                $anchored,
            ],
            'chain with the anchor' => [
                CertificationPath::fromCertificateChain(CertificateChain::create($leaf, $root)),
                $anchored,
            ],
        ];
    }

    private static function countingCrypto(): Crypto
    {
        return new class() extends Crypto {
            public int $verifications = 0;

            private readonly OpenSSLCrypto $crypto;

            public function __construct()
            {
                $this->crypto = new OpenSSLCrypto();
            }

            public function sign(
                string $data,
                PrivateKeyInfo $privkey_info,
                SignatureAlgorithmIdentifier $algo
            ): Signature {
                return $this->crypto->sign($data, $privkey_info, $algo);
            }

            public function verify(
                string $data,
                Signature $signature,
                PublicKeyInfo $pubkey_info,
                SignatureAlgorithmIdentifier $algo
            ): bool {
                ++$this->verifications;
                return $this->crypto->verify($data, $signature, $pubkey_info, $algo);
            }

            public function encrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                return $this->crypto->encrypt($data, $key, $algo);
            }

            public function decrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                return $this->crypto->decrypt($data, $key, $algo);
            }
        };
    }

    /**
     * @return array{?string, list<string>} The refusal message, or null when the path validates, and the deprecations
     */
    private static function outcome(CertificationPath $path, PathValidationConfig $config): array
    {
        $deprecations = [];
        set_error_handler(static function (int $errno, string $message) use (&$deprecations): bool {
            $deprecations[] = $message;
            return true;
        }, E_USER_DEPRECATED);
        try {
            $path->validate($config);
            $refusal = null;
        } catch (PathValidationException $e) {
            $refusal = $e->getMessage();
        } finally {
            restore_error_handler();
        }

        return [$refusal, $deprecations];
    }

    /**
     * @return array{Certificate, Certificate}
     */
    private static function nameConstrainedPath(): array
    {
        $root = self::root([self::ca(), self::permitsDns('example.com')]);

        return [$root, self::leaf($root, [self::san('www.bank.tld')])];
    }

    /**
     * @return array{Certificate, Certificate, Certificate}
     */
    private static function lengthConstrainedPath(): array
    {
        $root = self::root([self::ca(0)]);
        $interm = self::issued($root, self::$caKey, 'cn=Interm', self::$intermKey, [self::ca()]);

        return [$root, $interm, self::issued($interm, self::$intermKey, 'cn=leaf', self::$leafKey, [])];
    }

    /**
     * A version 1 root with a SHA-1 self-signature, a sub-CA and a leaf.
     *
     * @return array{Certificate, Certificate, Certificate}
     */
    private static function legacyRootPath(): array
    {
        $subject = Name::fromString('cn=Legacy Root');
        $root = TBSCertificate::create($subject, self::$caKey->publicKeyInfo(), $subject, self::validity())
            ->withSerialNumber('1')
            ->withVersion(TBSCertificate::VERSION_1)
            ->sign(SHA1WithRSAEncryptionAlgorithmIdentifier::create(), self::$caKey);
        $sub = self::issued($root, self::$caKey, 'cn=Sub', self::$intermKey, [self::ca()]);

        return [$root, $sub, self::issued($sub, self::$intermKey, 'cn=leaf', self::$leafKey, [])];
    }

    /**
     * @param list<Extension> $extensions
     */
    private static function root(array $extensions, ?Validity $validity = null): Certificate
    {
        $subject = Name::fromString('cn=Root');
        $tbs = TBSCertificate::create(
            $subject,
            self::$caKey->publicKeyInfo(),
            $subject,
            $validity ?? self::validity()
        )->withSerialNumber('1');
        if ($extensions !== []) {
            $tbs = $tbs->withAdditionalExtensions(...$extensions);
        }

        return $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$caKey);
    }

    /**
     * @param list<Extension> $extensions
     */
    private static function leaf(Certificate $issuer, array $extensions = []): Certificate
    {
        return self::issued($issuer, self::$caKey, 'cn=leaf', self::$leafKey, $extensions);
    }

    /**
     * @param list<Extension> $extensions
     */
    private static function issued(
        Certificate $issuer,
        PrivateKeyInfo $issuerKey,
        string $subject,
        PrivateKeyInfo $key,
        array $extensions
    ): Certificate {
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $key->publicKeyInfo(),
            $issuer->tbsCertificate()
                ->subject(),
            self::validity()
        )
            ->withSerialNumber('2')
            ->withIssuerCertificate($issuer);
        if ($extensions !== []) {
            $tbs = $tbs->withAdditionalExtensions(...$extensions);
        }

        return $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
    }

    private static function ca(?int $pathLen = null): BasicConstraintsExtension
    {
        return BasicConstraintsExtension::create(true, true, $pathLen);
    }

    private static function permitsDns(string $name): NameConstraintsExtension
    {
        return NameConstraintsExtension::create(
            true,
            GeneralSubtrees::create(GeneralSubtree::create(DNSName::create($name)))
        );
    }

    private static function san(string $name): SubjectAlternativeNameExtension
    {
        return SubjectAlternativeNameExtension::create(false, GeneralNames::create(DNSName::create($name)));
    }

    private static function validity(string $from = '2026-01-01', string $to = '2030-01-01'): Validity
    {
        return Validity::fromStrings($from . ' 00:00:00 UTC', $to . ' 00:00:00 UTC');
    }

    private static function config(): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable('2026-06-01 00:00:00 UTC'), 5);
    }

    private static function hardened(PathValidationConfig $config): PathValidationConfig
    {
        return $config->withAllowedSignatureAlgorithms(...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
