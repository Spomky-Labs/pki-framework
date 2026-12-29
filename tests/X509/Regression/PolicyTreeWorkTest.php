<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePoliciesExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\CPSQualifier;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\InhibitAnyPolicyExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappings\PolicyMapping;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappingsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;

/**
 * The node bound of the valid policy tree limits what the tree holds, not the work done on it. A level of a few
 * thousand nodes was walked again for every policy of the next certificate, a long path of self-issued certificates
 * walked every level from the root again for every certificate, and a policy mapping gave each of thousands of nodes
 * its own copy of thousands of expected policies. A chain of a few tens of kilobytes, every signature of which
 * verifies, took seconds to minutes, or more memory than PHP allows by default.
 *
 * The tree now walks each level once per step of the algorithm, indexes its lookups, and counts the steps of the whole
 * path against a bound. The results of the policy processing are unchanged.
 *
 * @internal
 */
final class PolicyTreeWorkTest extends TestCase
{
    private const STEP_BOUND_MESSAGE = 'Processing the certificate policies of the path takes too many steps.';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    private static ?Certificate $root = null;

    private static int $serial = 0;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$caKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
        self::$root = self::sign('cn=Root', self::$rootKey, 'cn=Root', self::$rootKey, ...self::ca());
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$caKey = null;
        self::$leafKey = null;
        self::$root = null;
    }

    #[Test]
    public function aPathTakingOneStepMoreThanTheBoundIsRefused(): void
    {
        // the bound is 262 144 steps: the 64 nodes of 1.6.0 receive 2041 expected policies each, which the leaf
        // reads again (2 x 64 x 2041), the walks of the tree take 13 x 64 + 24, and each policy of the leaf one
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(self::STEP_BOUND_MESSAGE);
        self::validate(...self::mappedFanOut(64, 2041, 41));
    }

    #[Test]
    public function aPathTakingExactlyTheBoundStillValidates(): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validate(...self::mappedFanOut(64, 2041, 40)));
    }

    #[Test]
    public function expectedPoliciesHandedOutByAMappingCountWhereTheyAreHandedOut(): void
    {
        // 128 nodes times 2100 expected policies go past the bound in the mapping itself, before any certificate
        // reads them: the leaf asserts no policy at all
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(self::STEP_BOUND_MESSAGE);
        self::validate(...self::mappedFanOut(128, 2100, 0));
    }

    #[Test]
    public function theBoundAppliesToTheWholePath(): void
    {
        // 50 branches carried through 80 self-issued certificates: each certificate stays far below the bound, but
        // each one walks the whole tree, and the path goes past it before the tree reaches its node bound
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(self::STEP_BOUND_MESSAGE);
        self::validate(...self::branches(50, 80));
    }

    #[Test]
    public function aLongPathOfOrdinarySizeStillValidates(): void
    {
        $result = self::validate(...self::branches(50, 20));
        static::assertSame(self::oids('1.2.', 50), self::policyOids($result));
    }

    #[Test]
    public function theWidestTreeTheNodeBoundAllowsStillValidates(): void
    {
        // 2400 policies under anyPolicy, copied a level down by anyPolicy, then a leaf with 200 policies that match
        // nothing and two that do: 4802 nodes, walked once per certificate rather than once per policy
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[self::anyPolicy()]);
        $b = self::sign('cn=B', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[self::policies('1.2.', 2400)]);
        $c = self::sign('cn=C', self::$caKey, 'cn=B', self::$caKey, ...self::ca(), ...[self::anyPolicy()]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=C', self::$caKey, CertificatePoliciesExtension::create(
            false,
            PolicyInformation::create('1.2.2400'),
            ...self::policyInformations('1.3.', 200),
            ...[PolicyInformation::create('1.2.7')]
        ));
        static::assertSame(['1.2.7', '1.2.2400'], self::policyOids(self::validate($a, $b, $c, $leaf)));
    }

    #[Test]
    public function aWebPKIChainKeepsItsPoliciesAndQualifiers(): void
    {
        $cps = CPSQualifier::create('https://cps.example.org/');
        $a = self::sign(
            'cn=Issuing CA',
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            ...self::ca(),
            ...[
                CertificatePoliciesExtension::create(
                    false,
                    PolicyInformation::create('2.23.140.1.2.1'),
                    PolicyInformation::create('2.23.140.1.2.2'),
                    PolicyInformation::create('1.3.6.1.4.1.44947.1.1.1', $cps)
                ),
            ]
        );
        $leaf = self::sign(
            'cn=www.example.org',
            self::$leafKey,
            'cn=Issuing CA',
            self::$caKey,
            CertificatePoliciesExtension::create(
                false,
                PolicyInformation::create('2.23.140.1.2.1'),
                PolicyInformation::create('1.3.6.1.4.1.44947.1.1.1', $cps)
            )
        );
        $policies = self::validate($a, $leaf)->policies();
        static::assertSame(['2.23.140.1.2.1', '1.3.6.1.4.1.44947.1.1.1'], array_map(
            static fn (PolicyInformation $policy): string => $policy->oid(),
            $policies
        ));
        static::assertCount(0, $policies[0]->qualifiers());
        static::assertCount(1, $policies[1]->qualifiers());
        static::assertSame(['2.23.140.1.2.1'], self::policyOids(
            self::validate($a, $leaf, self::explicitConfig('2.23.140.1.2.1'))
        ));
    }

    #[Test]
    public function aMappedPolicyIsMatchedInTheDomainOfTheTrustAnchor(): void
    {
        // the CA asserts 1.9.1 and maps it to 1.9.2 and 1.9.3, which the leaf asserts
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[
            CertificatePoliciesExtension::create(false, PolicyInformation::create('1.9.1')),
            PolicyMappingsExtension::create(
                true,
                PolicyMapping::create('1.9.1', '1.9.2'),
                PolicyMapping::create('1.9.1', '1.9.3')
            ),
        ]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, self::policies('1.9.', 3));
        static::assertInstanceOf(
            PathValidationResult::class,
            self::validate($a, $leaf, self::explicitConfig('1.9.1'))
        );
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validate($a, $leaf, self::explicitConfig('1.9.2', '1.9.3'));
    }

    #[Test]
    public function aMappingThroughAnyPolicyCreatesTheMappedNode(): void
    {
        // no node of depth i has 1.9.1 as valid policy, but one has anyPolicy: 1.9.1 is grafted under anyPolicy
        // with the expected policies 1.9.2 and 1.9.4, then the leaf asserts 1.9.4
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[self::anyPolicy()]);
        $b = self::sign('cn=B', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[
            self::anyPolicy(),
            PolicyMappingsExtension::create(
                true,
                PolicyMapping::create('1.9.1', '1.9.2'),
                PolicyMapping::create('1.9.3', '1.9.5'),
                PolicyMapping::create('1.9.1', '1.9.4')
            ),
        ]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=B', self::$caKey, CertificatePoliciesExtension::create(
            false,
            PolicyInformation::create('1.9.4')
        ));
        static::assertInstanceOf(
            PathValidationResult::class,
            self::validate($a, $b, $leaf, self::explicitConfig('1.9.1'))
        );
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validate($a, $b, $leaf, self::explicitConfig('1.9.3', '1.9.4'));
    }

    #[Test]
    public function anInhibitedMappingDeletesTheMappedPolicies(): void
    {
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[
            self::policies('1.9.', 3),
            PolicyMappingsExtension::create(
                true,
                PolicyMapping::create('1.9.1', '1.9.4'),
                PolicyMapping::create('1.9.2', '1.9.5')
            ),
        ]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, self::policies('1.9.', 5));
        $config = self::config()->withPolicyMappingInhibit(true);
        static::assertSame(['1.9.3'], self::policyOids(self::validate($a, $leaf, $config)));
    }

    #[Test]
    public function theUserInitialPolicySetReplacesAnAnyPolicyLeaf(): void
    {
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[self::anyPolicy()]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, self::anyPolicy());
        static::assertSame(
            ['1.9.1', '1.9.2'],
            self::policyOids(self::validate($a, $leaf, self::explicitConfig('1.9.1', '1.9.2')))
        );
    }

    #[Test]
    public function aPolicyOutsideTheUserInitialPolicySetIsRemoved(): void
    {
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[self::anyPolicy()]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, self::policies('1.9.', 3));
        static::assertSame(['1.9.2'], self::policyOids(self::validate($a, $leaf, self::explicitConfig('1.9.2'))));
    }

    #[Test]
    public function requireExplicitPolicyRefusesAPathWithoutACommonPolicy(): void
    {
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[
            CertificatePoliciesExtension::create(false, PolicyInformation::create('1.9.1')),
            PolicyConstraintsExtension::create(true, 0),
        ]);
        $leaf = self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, CertificatePoliciesExtension::create(
            false,
            PolicyInformation::create('1.9.2')
        ));
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validate($a, $leaf);
    }

    #[Test]
    public function anInhibitedAnyPolicyStillCountsInASelfIssuedCertificate(): void
    {
        // A inhibits anyPolicy for the certificates below it, but RFC 5280 6.1.3 (d)(2) still honours it in a
        // self-issued certificate that is not the last of the path
        $a = self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[
            self::anyPolicy(),
            InhibitAnyPolicyExtension::create(true, 0),
        ]);
        $selfIssued = self::sign('cn=A', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[self::anyPolicy()]);
        $other = self::sign('cn=B', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[self::anyPolicy()]);
        $policy = CertificatePoliciesExtension::create(false, PolicyInformation::create('1.9.1'));
        $config = self::config()->withExplicitPolicy(true);
        static::assertSame(['1.9.1'], self::policyOids(self::validate(
            $a,
            $selfIssued,
            self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, $policy),
            $config
        )));
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validate($a, $other, self::sign('cn=Leaf', self::$leafKey, 'cn=B', self::$caKey, $policy), $config);
    }

    /**
     * root -> A (anyPolicy) -> B (1.2.1 to 1.2.W, each mapped to 1.6.0) -> C (1.6.0, mapped to 1.7.1 to 1.7.M) ->
     * leaf (1.3.1 to 1.3.K, which match nothing, or no policy at all when K is 0).
     *
     * @return Certificate[]
     */
    private static function mappedFanOut(int $width, int $mappings, int $leafPolicies): array
    {
        $toOne = [];
        for ($j = 1; $j <= $width; ++$j) {
            $toOne[] = PolicyMapping::create('1.2.' . $j, '1.6.0');
        }
        $fanOut = [];
        for ($j = 1; $j <= $mappings; ++$j) {
            $fanOut[] = PolicyMapping::create('1.6.0', '1.7.' . $j);
        }
        return [
            self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(), ...[self::anyPolicy()]),
            self::sign('cn=B', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[
                self::policies('1.2.', $width),
                PolicyMappingsExtension::create(true, ...$toOne),
            ]),
            self::sign('cn=C', self::$caKey, 'cn=B', self::$caKey, ...self::ca(), ...[
                CertificatePoliciesExtension::create(false, PolicyInformation::create('1.6.0')),
                PolicyMappingsExtension::create(true, ...$fanOut),
            ]),
            $leafPolicies === 0
                ? self::sign('cn=Leaf', self::$leafKey, 'cn=C', self::$caKey)
                : self::sign('cn=Leaf', self::$leafKey, 'cn=C', self::$caKey, self::policies('1.3.', $leafPolicies)),
        ];
    }

    /**
     * root -> A (anyPolicy, pathLenConstraint 0) -> N + 1 certificates self-issued by A -> leaf, all of them
     * asserting 1.2.1 to 1.2.W: W branches as deep as the path.
     *
     * @return Certificate[]
     */
    private static function branches(int $width, int $selfIssued): array
    {
        $policies = self::policies('1.2.', $width);
        $chain = [
            self::sign('cn=A', self::$caKey, 'cn=Root', self::$rootKey, ...self::ca(0), ...[self::anyPolicy()]),
            self::sign('cn=A', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[$policies]),
        ];
        for ($j = 0; $j < $selfIssued; ++$j) {
            $chain[] = self::sign('cn=A', self::$caKey, 'cn=A', self::$caKey, ...self::ca(), ...[$policies]);
        }
        $chain[] = self::sign('cn=Leaf', self::$leafKey, 'cn=A', self::$caKey, $policies);
        return $chain;
    }

    private static function validate(Certificate|PathValidationConfig ...$items): PathValidationResult
    {
        $config = self::config();
        $chain = [];
        foreach ($items as $item) {
            if ($item instanceof PathValidationConfig) {
                $config = $item;
            } else {
                $chain[] = $item;
            }
        }
        return CertificationPath::create(...$chain)->validate($config);
    }

    private static function config(): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 10)->withTrustAnchor(self::$root);
    }

    private static function explicitConfig(string ...$policies): PathValidationConfig
    {
        return self::config()->withExplicitPolicy(true)->withPolicySet(...$policies);
    }

    /**
     * @return string[]
     */
    private static function policyOids(PathValidationResult $result): array
    {
        return array_map(static fn (PolicyInformation $policy): string => $policy->oid(), $result->policies());
    }

    /**
     * @return Extension[]
     */
    private static function ca(?int $pathLen = null): array
    {
        return [
            BasicConstraintsExtension::create(true, true, $pathLen),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
        ];
    }

    private static function anyPolicy(): CertificatePoliciesExtension
    {
        return CertificatePoliciesExtension::create(false, PolicyInformation::create(PolicyInformation::OID_ANY_POLICY));
    }

    private static function policies(string $prefix, int $count): CertificatePoliciesExtension
    {
        return CertificatePoliciesExtension::create(false, ...self::policyInformations($prefix, $count));
    }

    /**
     * @return PolicyInformation[]
     */
    private static function policyInformations(string $prefix, int $count): array
    {
        return array_map(static fn (string $oid): PolicyInformation => PolicyInformation::create($oid), self::oids($prefix, $count));
    }

    /**
     * @return string[]
     */
    private static function oids(string $prefix, int $count): array
    {
        $oids = [];
        for ($j = 1; $j <= $count; ++$j) {
            $oids[] = $prefix . $j;
        }
        return $oids;
    }

    private static function sign(
        string $subject,
        PrivateKeyInfo $subjectKey,
        string $issuer,
        PrivateKeyInfo $issuerKey,
        Extension ...$extensions
    ): Certificate {
        $certificate = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions(Extensions::create(...$extensions))
            ->withSerialNumber(++self::$serial)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
        // validate what a peer would send
        return Certificate::fromDER($certificate->toDER());
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
