<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePoliciesExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\InhibitAnyPolicyExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappings\PolicyMapping;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappingsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;

/**
 * The state that RFC 5280 section 6.1 carries from one certificate to the next: the policy counters that
 * policyConstraints and inhibitAnyPolicy set and every non-self-issued certificate counts down, the initial policy
 * inputs, the remaining path length, the issuer name and the name constraints.
 *
 * OpenSSL gives the same verdict for every path here, under two conditions. It must be given the initial policy set
 * of the validator, anyPolicy (`-policy 2.5.29.32.0`), since `-explicit_policy` refuses every path without it. The
 * certificates must carry key identifiers, since without them OpenSSL reads a self-issued end entity as self-signed
 * and picks the wrong issuer for a self-issued CA.
 *
 * @internal
 */
final class PathValidationStateTest extends TestCase
{
    private const ANY_POLICY = '2.5.29.32.0';

    private const P1 = '1.3.6.1.4.1.99999.1';

    private const P2 = '1.3.6.1.4.1.99999.2';

    private const P3 = '1.3.6.1.4.1.99999.3';

    /**
     * @var list<PrivateKeyInfo>
     */
    private static array $keys = [];

    public static function setUpBeforeClass(): void
    {
        self::$keys = array_map(self::key(...), ['acme-ca-rsa', 'acme-interm-rsa', 'acme-rsa', 'rsa-exponent-3']);
    }

    public static function tearDownAfterClass(): void
    {
        self::$keys = [];
    }

    /**
     * RFC 5280 section 6.1.5 (a): the counter reaches 0 at the end entity, which asserts no policy.
     */
    #[Test]
    public function requireExplicitPolicyOfOneAppliesToTheNextCertificate(): void
    {
        $this->expectNoValidPolicies();
        self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), PolicyConstraintsExtension::create(true, 1)]],
            ['Leaf', 2, []],
        ]);
    }

    /**
     * RFC 5280 section 6.1.4 (h)(1): skipCerts 2 lets CA2 through and applies to the end entity.
     */
    #[Test]
    public function requireExplicitPolicyIsCountedDownByEachCertificate(): void
    {
        $this->expectNoValidPolicies();
        self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), PolicyConstraintsExtension::create(true, 2)]],
            ['CA2', 3, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['Leaf', 2, []],
        ]);
    }

    #[Test]
    public function requireExplicitPolicyBeyondTheEndEntityIsNotApplied(): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), PolicyConstraintsExtension::create(true, 3)]],
            ['CA2', 3, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['Leaf', 2, []],
        ]));
    }

    /**
     * RFC 5280 section 6.1.4 (h)(2): the mapping of CA2 is honoured, the one of CA3 deletes P2 and the end entity's P3
     * is unknown.
     */
    #[Test]
    public function inhibitPolicyMappingIsCountedDownByEachCertificate(): void
    {
        $this->expectNoValidPolicies();
        self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::P1), PolicyConstraintsExtension::create(true, null, 1)]],
            ['CA2', 3, [...self::ca(), self::policies(self::P1), self::mapping(self::P1, self::P2)]],
            ['CA3', 1, [...self::ca(), self::policies(self::P2), self::mapping(self::P2, self::P3)]],
            ['Leaf', 2, [self::policies(self::P3)]],
        ], true);
    }

    /**
     * RFC 5280 section 6.1.4 (h)(3): skipCerts 1 lets CA2 assert anyPolicy, but not the end entity.
     */
    #[Test]
    public function inhibitAnyPolicyIsCountedDownByEachCertificate(): void
    {
        $this->expectNoValidPolicies();
        self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), InhibitAnyPolicyExtension::create(true, 1)]],
            ['CA2', 3, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['Leaf', 2, [self::policies(self::ANY_POLICY)]],
        ], true);
    }

    #[Test]
    public function theInitialAnyPolicyInhibitInputIsApplied(): void
    {
        $this->expectNoValidPolicies();
        self::validate(
            [['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]], ['Leaf', 2, [self::policies(self::ANY_POLICY)]]],
            true,
            static fn (PathValidationConfig $config): PathValidationConfig => $config->withAnyPolicyInhibit(true)
        );
    }

    /**
     * RFC 5280 section 6.1.3 (d)(2): only a self-issued certificate that is not the last one may still assert
     * anyPolicy.
     */
    #[Test]
    public function aSelfIssuedEndEntityMayNotAssertAnInhibitedAnyPolicy(): void
    {
        $this->expectNoValidPolicies();
        self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), InhibitAnyPolicyExtension::create(true, 0)]],
            ['CA1', 2, [self::policies(self::ANY_POLICY)]],
        ], true);
    }

    /**
     * RFC 5280 section 6.1.4 (a).
     */
    #[Test]
    public function aMappingOfAnyPolicyIsRefused(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('anyPolicy mapping found.');
        self::validate([
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), self::mapping(self::ANY_POLICY, self::P1)]],
            ['Leaf', 2, [self::policies(self::P1)]],
        ]);
    }

    /**
     * @return iterable<string, array{list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}>, bool}>
     */
    public static function pathLengths(): iterable
    {
        yield 'one more CA than the pathLenConstraint allows' => [[
            ['Root', 0, self::ca()],
            ['CA1', 1, self::ca(1)],
            ['CA2', 3, self::ca()],
            ['CA3', 1, self::ca()],
            ['Leaf', 2, []],
        ], false];
        yield 'as many CAs as the pathLenConstraint allows' => [[
            ['Root', 0, self::ca()],
            ['CA1', 1, self::ca(1)],
            ['CA2', 3, self::ca()],
            ['Leaf', 2, []],
        ], true];
        yield 'as many CAs as a pathLenConstraint of 2 allows' => [[
            ['Root', 0, self::ca()],
            ['CA1', 1, self::ca(2)],
            ['CA2', 3, self::ca()],
            ['CA3', 1, self::ca()],
            ['Leaf', 2, []],
        ], true];
    }

    /**
     * @param list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}> $chain
     */
    #[Test]
    #[DataProvider('pathLengths')]
    public function thePathLengthConstraintIsCountedDownByEachCertificate(array $chain, bool $valid): void
    {
        if (! $valid) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage('Certification path length exceeded.');
        }
        static::assertInstanceOf(PathValidationResult::class, self::validate($chain));
    }

    /**
     * RFC 5280 section 6.1.3 (b) and (c) skip only self-issued certificates that are not the last one.
     */
    #[Test]
    public function nameConstraintsStillApplyToASelfIssuedEndEntity(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'evil.test' is not within the permitted subtrees.");
        self::validate([
            ['Root', 0, self::ca()],
            ['CA', 1, [...self::ca(), NameConstraintsExtension::create(
                true,
                GeneralSubtrees::create(GeneralSubtree::create(DNSName::create('example.com')))
            )]],
            ['CA', 2, [SubjectAlternativeNameExtension::create(
                false,
                GeneralNames::create(DNSName::create('evil.test'))
            )]],
        ]);
    }

    /**
     * RFC 5280 section 6.1.3 (a)(4), even though the signature verifies with the key of the CA.
     */
    #[Test]
    public function anIssuerNameThatIsNotTheSubjectOfTheCAIsRefused(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('Certification issuer mismatch.');
        self::validate([['Root', 0, self::ca()], ['CA', 1, self::ca()], ['Leaf', 2, [], 'Other', 1]]);
    }

    /**
     * @return iterable<string, array{list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}>}>
     */
    public static function policyCountersOfTwo(): iterable
    {
        yield 'inhibitPolicyMapping' => [[
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::P1), PolicyConstraintsExtension::create(true, null, 2)]],
            ['CA2', 3, [...self::ca(), self::policies(self::P1), self::mapping(self::P1, self::P2)]],
            ['CA3', 1, [...self::ca(), self::policies(self::P2), self::mapping(self::P2, self::P3)]],
            ['Leaf', 2, [self::policies(self::P3)]],
        ]];
        yield 'inhibitAnyPolicy' => [[
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), InhibitAnyPolicyExtension::create(true, 2)]],
            ['CA2', 3, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA3', 1, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['Leaf', 2, [self::policies(self::P1)]],
        ]];
    }

    /**
     * RFC 5280 section 6.1.4 (h)(2) and (h)(3): each certificate counts policy_mapping and inhibit_anyPolicy down by
     * one, so a skipCerts of 2 still lets CA3 map a policy or assert anyPolicy.
     *
     * @param list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}> $chain
     */
    #[Test]
    #[DataProvider('policyCountersOfTwo')]
    public function aPolicyCounterLetsThroughEveryCertificateItAllows(array $chain): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validate($chain, true));
    }

    /**
     * @return iterable<string, array{list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}>, bool}>
     */
    public static function countersASelfIssuedCertificateLeavesAlone(): iterable
    {
        yield 'requireExplicitPolicy' => [[
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), PolicyConstraintsExtension::create(true, 2)]],
            ['CA1', 3, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['Leaf', 2, []],
        ], false];
        yield 'inhibitPolicyMapping' => [[
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::P1), PolicyConstraintsExtension::create(true, null, 1)]],
            ['CA1', 3, [...self::ca(), self::policies(self::P1)]],
            ['CA2', 1, [...self::ca(), self::policies(self::P1), self::mapping(self::P1, self::P2)]],
            ['Leaf', 2, [self::policies(self::P2)]],
        ], true];
        yield 'inhibitAnyPolicy' => [[
            ['Root', 0, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA1', 1, [...self::ca(), self::policies(self::ANY_POLICY), InhibitAnyPolicyExtension::create(true, 1)]],
            ['CA1', 3, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['CA2', 1, [...self::ca(), self::policies(self::ANY_POLICY)]],
            ['Leaf', 2, [self::policies(self::P1)]],
        ], true];
    }

    /**
     * RFC 5280 section 6.1.4 (h): only a certificate that is not self-issued counts down explicit_policy,
     * policy_mapping and inhibit_anyPolicy, so a CA that renews its key does not use up what the CA above it allowed.
     * Each path runs out if the self-issued certificate is counted.
     *
     * @param list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}> $chain
     */
    #[Test]
    #[DataProvider('countersASelfIssuedCertificateLeavesAlone')]
    public function aSelfIssuedCertificateDoesNotCountDownThePolicyCounters(array $chain, bool $explicitPolicy): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validate($chain, $explicitPolicy));
    }

    /**
     * RFC 5280 section 6.1.3 (b) and (c): a self-issued certificate that is not the last one is not checked against
     * the name constraints, so a constrained CA that renews its key keeps its own name.
     */
    #[Test]
    public function nameConstraintsSkipASelfIssuedIntermediate(): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validate([
            ['Root', 0, self::ca()],
            ['CA', 1, [...self::ca(), NameConstraintsExtension::create(
                true,
                GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::create(Name::fromString('cn=Leaf'))))
            )]],
            ['CA', 3, self::ca()],
            ['Leaf', 2, []],
        ]));
    }

    /**
     * RFC 5280 section 6.1.3 (b): a name is checked against the permitted subtrees of its own form, wherever they stand
     * among the subtrees of other forms.
     */
    #[Test]
    public function aNameOutsideThePermittedSubtreesOfItsFormIsRefusedBehindAnotherForm(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'cn=Other' is not within the permitted subtrees.");
        self::validate([
            ['Root', 0, self::ca()],
            ['CA', 1, [...self::ca(), NameConstraintsExtension::create(true, self::subtreesOfTwoForms())]],
            ['Other', 2, []],
        ]);
    }

    /**
     * RFC 5280 section 6.1.3 (c): a name is checked against the excluded subtrees of its own form, wherever they stand
     * among the subtrees of other forms.
     */
    #[Test]
    public function aNameWithinTheExcludedSubtreesOfItsFormIsRefusedBehindAnotherForm(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'cn=Leaf' is within an excluded subtree.");
        self::validate([
            ['Root', 0, self::ca()],
            ['CA', 1, [...self::ca(), NameConstraintsExtension::create(true, null, self::subtreesOfTwoForms())]],
            ['Leaf', 2, []],
        ]);
    }

    /**
     * RFC 5280 section 6.1.5 (g)(i): without a valid_policy_tree the intersection with the user-initial-policy-set is
     * empty, and a path that requires no explicit policy still validates.
     */
    #[Test]
    public function aPathWithoutPoliciesStillValidatesAgainstAnInitialPolicySet(): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validate(
            [['Root', 0, self::ca()], ['CA', 1, self::ca()], ['Leaf', 2, []]],
            false,
            static fn (PathValidationConfig $config): PathValidationConfig => $config->withPolicySet(self::P1)
        ));
    }

    private function expectNoValidPolicies(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
    }

    /**
     * Builds the path from the trust anchor down. Each certificate is issued by the one before it unless an issuer
     * name and key index are given.
     *
     * @param list<array{0: string, 1: int, 2: list<Extension>, 3?: string, 4?: int}> $chain Subject CN, key index,
     *                                                                                    extensions, issuer CN, issuer
     *                                                                                    key index
     * @param null|callable(PathValidationConfig): PathValidationConfig $tweak
     */
    private static function validate(array $chain, bool $explicitPolicy = false, ?callable $tweak = null): PathValidationResult
    {
        $certificates = [];
        $previous = null;
        foreach ($chain as $i => $spec) {
            $issuer = $spec[3] ?? ($previous[0] ?? $spec[0]);
            $issuerKey = $spec[4] ?? ($previous[1] ?? $spec[1]);
            $certificates[] = TBSCertificate::create(
                Name::fromString('cn=' . $spec[0]),
                self::$keys[$spec[1]]->publicKeyInfo(),
                Name::fromString('cn=' . $issuer),
                Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
            )
                ->withExtensions(Extensions::create(...$spec[2]))
                ->withSerialNumber($i + 1)
                ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$keys[$issuerKey]);
            $previous = $spec;
        }
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-06-01'), 10)
            ->withTrustAnchor($certificates[0])
            ->withExplicitPolicy($explicitPolicy);
        if ($tweak !== null) {
            $config = $tweak($config);
        }

        return CertificationPath::create(...$certificates)->validate($config);
    }

    /**
     * @return list<Extension>
     */
    private static function ca(?int $pathLength = null): array
    {
        return [
            BasicConstraintsExtension::create(true, true, $pathLength),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
        ];
    }

    private static function policies(string ...$oids): CertificatePoliciesExtension
    {
        return CertificatePoliciesExtension::create(
            false,
            ...array_map(static fn (string $oid): PolicyInformation => PolicyInformation::create($oid), $oids)
        );
    }

    private static function mapping(string $issuerPolicy, string $subjectPolicy): PolicyMappingsExtension
    {
        return PolicyMappingsExtension::create(true, PolicyMapping::create($issuerPolicy, $subjectPolicy));
    }

    /**
     * A dNSName subtree, then a directoryName one: a directory name meets a subtree of another form first.
     */
    private static function subtreesOfTwoForms(): GeneralSubtrees
    {
        return GeneralSubtrees::create(
            GeneralSubtree::create(DNSName::create('example.com')),
            GeneralSubtree::create(DirectoryName::create(Name::fromString('cn=Leaf')))
        );
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
