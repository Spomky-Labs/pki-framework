<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use Iterator;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePoliciesExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappings\PolicyMapping;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappingsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

/**
 * policyConstraints carries counts of certificates, which a certificate may nevertheless encode as negative numbers.
 * The path validation copies such a value into its policy_mapping state variable, where it counts as 0: the mappings
 * of the following certificates are not applied, and the nodes of the policies they map are deleted, as with an
 * inhibitPolicyMapping of 0. A negative requireExplicitPolicy in the end-entity certificate likewise requires an
 * explicit policy, as 0 does.
 *
 * The paths are signed and validated through CertificationPath::validate(). The trust anchor asserts anyPolicy, CA1
 * carries the policyConstraints under test and asserts P, CA2 asserts P and maps P to Q, and the end entity asserts P
 * or Q. The user-initial-policy-set is {P} and an explicit policy is required. OpenSSL 3.5 reaches the same verdict
 * with -explicit_policy -policy P for every value from 0 up, and for an absent field.
 *
 * @internal
 */
final class NegativePolicyCounterTest extends TestCase
{
    private const P = '1.3.6.1.4.1.99999.1.1';

    private const Q = '1.3.6.1.4.1.99999.1.2';

    private const ANY_POLICY = '2.5.29.32.0';

    private static ?PrivateKeyInfo $anchorKey = null;

    private static ?PrivateKeyInfo $ca1Key = null;

    private static ?PrivateKeyInfo $ca2Key = null;

    private static int $serial = 1;

    public static function setUpBeforeClass(): void
    {
        self::$anchorKey = self::key('acme-ca-rsa');
        self::$ca1Key = self::key('acme-interm-rsa');
        self::$ca2Key = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$anchorKey = null;
        self::$ca1Key = null;
        self::$ca2Key = null;
    }

    /**
     * @return Iterator<string, array{int}>
     */
    public static function negativeProvider(): Iterator
    {
        yield 'value -1' => [-1];
        yield 'value -128' => [-128];
        yield 'value PHP_INT_MIN' => [PHP_INT_MIN];
    }

    /**
     * @return Iterator<string, array{null|int, string, null|string}>
     */
    public static function conformingProvider(): Iterator
    {
        yield 'absent, end entity P' => [null, self::P, null];
        yield 'absent, end entity Q' => [null, self::Q, self::Q];
        yield '0, end entity P' => [0, self::P, null];
        yield '0, end entity Q' => [0, self::Q, null];
        yield '1, end entity P' => [1, self::P, null];
        yield '1, end entity Q' => [1, self::Q, self::Q];
        yield '2, end entity Q' => [2, self::Q, self::Q];
        yield 'PHP_INT_MAX, end entity Q' => [PHP_INT_MAX, self::Q, self::Q];
    }

    #[Test]
    #[DataProvider('negativeProvider')]
    public function aNegativeInhibitPolicyMappingDeletesTheMappedPolicyAsZeroDoes(int $inhibitPolicyMapping): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validateMappingPath($inhibitPolicyMapping, self::P);
    }

    #[Test]
    #[DataProvider('negativeProvider')]
    public function aNegativeInhibitPolicyMappingDoesNotApplyTheMapping(int $inhibitPolicyMapping): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validateMappingPath($inhibitPolicyMapping, self::Q);
    }

    #[Test]
    #[DataProvider('conformingProvider')]
    public function aConformingInhibitPolicyMappingKeepsItsMeaning(
        ?int $inhibitPolicyMapping,
        string $endEntityPolicy,
        ?string $expectedPolicy
    ): void {
        if ($expectedPolicy === null) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage('No valid policies.');
        }

        $policies = self::validateMappingPath($inhibitPolicyMapping, $endEntityPolicy);

        static::assertSame([$expectedPolicy], $policies);
    }

    /**
     * @return Iterator<string, array{null|int, bool}>
     */
    public static function endEntityProvider(): Iterator
    {
        yield 'absent' => [null, true];
        yield 'requireExplicitPolicy 0' => [0, false];
        yield 'requireExplicitPolicy 1' => [1, true];
        yield 'requireExplicitPolicy PHP_INT_MAX' => [PHP_INT_MAX, true];
    }

    #[Test]
    #[DataProvider('negativeProvider')]
    public function aNegativeRequireExplicitPolicyInTheEndEntityRequiresAnExplicitPolicyAsZeroDoes(
        int $requireExplicitPolicy
    ): void {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validateEndEntityPath($requireExplicitPolicy);
    }

    #[Test]
    #[DataProvider('endEntityProvider')]
    public function aConformingRequireExplicitPolicyInTheEndEntityKeepsItsMeaning(
        ?int $requireExplicitPolicy,
        bool $valid
    ): void {
        if (! $valid) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage('No valid policies.');
        }

        static::assertSame([], self::validateEndEntityPath($requireExplicitPolicy));
    }

    #[Test]
    public function aPathBuiltInMemoryWithANegativeInhibitPolicyMappingDeletesTheMappedPolicy(): void
    {
        $validity = Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC');
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $anchor = TBSCertificate::create(
            Name::fromString('cn=Anchor'),
            self::$anchorKey->publicKeyInfo(),
            Name::fromString('cn=Anchor'),
            $validity
        )
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                CertificatePoliciesExtension::create(false, PolicyInformation::create(self::ANY_POLICY))
            )
            ->sign($algorithm, self::$anchorKey);
        $ca1 = TBSCertificate::create(
            Name::fromString('cn=CA1'),
            self::$ca1Key->publicKeyInfo(),
            Name::fromString('cn=Anchor'),
            $validity
        )
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                CertificatePoliciesExtension::create(false, PolicyInformation::create(self::P)),
                PolicyConstraintsExtension::create(true, null, -1)
            )
            ->sign($algorithm, self::$anchorKey);
        $ca2 = TBSCertificate::create(
            Name::fromString('cn=CA2'),
            self::$ca2Key->publicKeyInfo(),
            Name::fromString('cn=CA1'),
            $validity
        )
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                CertificatePoliciesExtension::create(false, PolicyInformation::create(self::P)),
                PolicyMappingsExtension::create(true, PolicyMapping::create(self::P, self::Q))
            )
            ->sign($algorithm, self::$ca1Key);
        $endEntity = TBSCertificate::create(
            Name::fromString('cn=EE'),
            self::$ca1Key->publicKeyInfo(),
            Name::fromString('cn=CA2'),
            $validity
        )
            ->withAdditionalExtensions(
                CertificatePoliciesExtension::create(false, PolicyInformation::create(self::P))
            )
            ->sign($algorithm, self::$ca2Key);

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        CertificationPath::create($anchor, $ca1, $ca2, $endEntity)->validate(self::config($anchor));
    }

    /**
     * @return list<string> The policies of the end entity
     */
    private static function validateMappingPath(?int $inhibitPolicyMapping, string $endEntityPolicy): array
    {
        $ca1Extensions = [self::basicConstraints(), self::policies(self::P)];
        if ($inhibitPolicyMapping !== null) {
            $ca1Extensions[] = self::extension(
                Extension::OID_POLICY_CONSTRAINTS,
                Sequence::create(ImplicitlyTaggedType::create(1, Integer::create($inhibitPolicyMapping)))
            );
        }
        $certificates = array_map(Certificate::fromDER(...), [
            self::certificate('cn=Anchor', self::$anchorKey, 'cn=Anchor', self::$anchorKey, [
                self::basicConstraints(),
                self::policies(self::ANY_POLICY),
            ]),
            self::certificate('cn=CA1', self::$ca1Key, 'cn=Anchor', self::$anchorKey, $ca1Extensions),
            self::certificate('cn=CA2', self::$ca2Key, 'cn=CA1', self::$ca1Key, [
                self::basicConstraints(),
                self::policies(self::P),
                self::extension(
                    Extension::OID_POLICY_MAPPINGS,
                    Sequence::create(
                        Sequence::create(ObjectIdentifier::create(self::P), ObjectIdentifier::create(self::Q))
                    )
                ),
            ]),
            self::certificate('cn=EE', self::$ca1Key, 'cn=CA2', self::$ca2Key, [self::policies($endEntityPolicy)]),
        ]);

        $result = CertificationPath::create(...$certificates)->validate(self::config($certificates[0]));

        return array_map(static fn (PolicyInformation $policy): string => $policy->oid(), $result->policies());
    }

    /**
     * Validate anchor, CA1 and an end entity that asserts no policy and carries the given requireExplicitPolicy, with
     * no explicit policy required by the configuration.
     *
     * @return list<string> The policies of the end entity
     */
    private static function validateEndEntityPath(?int $requireExplicitPolicy): array
    {
        $endEntityExtensions = [];
        if ($requireExplicitPolicy !== null) {
            $endEntityExtensions[] = self::extension(
                Extension::OID_POLICY_CONSTRAINTS,
                Sequence::create(ImplicitlyTaggedType::create(0, Integer::create($requireExplicitPolicy)))
            );
        }
        $certificates = array_map(Certificate::fromDER(...), [
            self::certificate('cn=Anchor', self::$anchorKey, 'cn=Anchor', self::$anchorKey, [
                self::basicConstraints(),
                self::policies(self::ANY_POLICY),
            ]),
            self::certificate('cn=CA1', self::$ca1Key, 'cn=Anchor', self::$anchorKey, [
                self::basicConstraints(),
                self::policies(self::P),
            ]),
            self::certificate('cn=EE', self::$ca2Key, 'cn=CA1', self::$ca1Key, $endEntityExtensions),
        ]);
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-06-01'), 5)
            ->withTrustAnchor($certificates[0]);

        $result = CertificationPath::create(...$certificates)->validate($config);

        return array_map(static fn (PolicyInformation $policy): string => $policy->oid(), $result->policies());
    }

    private static function config(Certificate $anchor): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable('2026-06-01'), 5)
            ->withTrustAnchor($anchor)
            ->withExplicitPolicy(true)
            ->withPolicySet(self::P);
    }

    private static function basicConstraints(): Sequence
    {
        return self::extension(Extension::OID_BASIC_CONSTRAINTS, Sequence::create(Boolean::create(true)));
    }

    private static function policies(string $oid): Sequence
    {
        return self::extension(
            Extension::OID_CERTIFICATE_POLICIES,
            Sequence::create(Sequence::create(ObjectIdentifier::create($oid)))
        );
    }

    /**
     * A critical Extension SEQUENCE carrying the given value as it is, so that a negative value reaches the decoder.
     */
    private static function extension(string $oid, Element $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create($oid), Boolean::create(true), OctetString::create(
            $value->toDER()
        ));
    }

    /**
     * Build a certificate whose extensions are the given raw elements, signed over exactly the bytes produced.
     *
     * @param Sequence[] $extensions
     */
    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        string $issuer,
        PrivateKeyInfo $issuerKey,
        array $extensions
    ): string {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(self::$serial++)
            ->withSignature($algorithm)
            ->withVersion(TBSCertificate::VERSION_3);
        $elements = [];
        foreach ($tbs->toASN1()->elements() as $element) {
            $elements[] = $element->asElement();
        }
        if ($extensions !== []) {
            $elements[] = ExplicitlyTaggedType::create(3, Sequence::create(...$extensions));
        }
        $signed = Sequence::create(...$elements);
        $signature = Crypto::getDefault()->sign($signed->toDER(), $issuerKey, $algorithm);

        return Sequence::create($signed, $algorithm->toASN1(), $signature->bitString())->toDER();
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
