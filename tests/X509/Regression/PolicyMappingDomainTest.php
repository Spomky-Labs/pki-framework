<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use function count;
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
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappings\PolicyMapping;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappingsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;

/**
 * PathValidationResult::policies() reports the valid policies at the depth of the end entity, in its policy domain.
 *
 * After a policy mapping, these are not the policies the path is valid for in the trust anchor's domain: a root
 * granting LOW to a sub-CA whose intermediate maps LOW to HIGH gives a leaf asserting HIGH, and policies() says HIGH,
 * an OID that means high assurance to the relying party. userConstrainedPolicies() reports the policies in the trust
 * anchor's domain, those the validator matches the configured policy set against.
 *
 * @internal
 */
final class PolicyMappingDomainTest extends TestCase
{
    private const LOW = '1.3.6.1.3.137.1';

    private const HIGH = '1.3.6.1.3.137.2';

    private const MEDIUM = '1.3.6.1.3.137.3';

    private static ?PrivateKeyInfo $key = null;

    private static int $serial = 0;

    public static function setUpBeforeClass(): void
    {
        self::$key = PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ca-rsa.pem'))
            ->privateKeyInfo();
    }

    public static function tearDownAfterClass(): void
    {
        self::$key = null;
    }

    #[Test]
    public function aMappedPolicyIsReportedInTheTrustAnchorDomain(): void
    {
        $result = self::validate(self::mappedPath(), PathValidationConfig::defaultConfig());

        static::assertSame([self::HIGH], self::oids($result->policies()));
        static::assertSame([self::LOW], self::oids($result->userConstrainedPolicies()));
    }

    #[Test]
    public function theValidatorMatchesTheConfiguredPolicySetInTheTrustAnchorDomain(): void
    {
        $result = self::validate(
            self::mappedPath(),
            PathValidationConfig::defaultConfig()->withExplicitPolicy(true)->withPolicySet(self::LOW, self::MEDIUM)
        );

        static::assertSame([self::HIGH], self::oids($result->policies()));
        static::assertSame([self::LOW], self::oids($result->userConstrainedPolicies()));
    }

    #[Test]
    public function requiringTheMappedPolicyStillFails(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validate(
            self::mappedPath(),
            PathValidationConfig::defaultConfig()->withExplicitPolicy(true)->withPolicySet(self::HIGH)
        );
    }

    #[Test]
    public function aPolicyMappedByACertificateAssertingAnyPolicyIsReportedInTheTrustAnchorDomain(): void
    {
        $root = self::root();
        $sub = self::ca(
            'cn=Sub',
            $root,
            self::policies(PolicyInformation::OID_ANY_POLICY),
            PolicyMappingsExtension::create(true, PolicyMapping::create(self::LOW, self::HIGH))
        );
        $leaf = self::leaf($sub, self::policies(self::HIGH));

        $result = self::validate([$root, $sub, $leaf], PathValidationConfig::defaultConfig());

        static::assertSame([self::HIGH], self::oids($result->policies()));
        static::assertSame([self::LOW], self::oids($result->userConstrainedPolicies()));
    }

    #[Test]
    public function withoutAMappingBothSetsAreTheSame(): void
    {
        $root = self::root();
        $sub = self::ca('cn=Sub', $root, self::policies(self::LOW));
        $leaf = self::leaf($sub, self::policies(self::LOW));

        $result = self::validate([$root, $sub, $leaf], PathValidationConfig::defaultConfig());

        static::assertSame([self::LOW], self::oids($result->policies()));
        static::assertSame([self::LOW], self::oids($result->userConstrainedPolicies()));
    }

    #[Test]
    public function anyPolicyIsReportedWhenThePathIsValidForAnyPolicy(): void
    {
        $root = self::root();
        $sub = self::ca('cn=Sub', $root, self::policies(PolicyInformation::OID_ANY_POLICY));
        $leaf = self::leaf($sub, self::policies(PolicyInformation::OID_ANY_POLICY, self::MEDIUM));

        $result = self::validate([$root, $sub, $leaf], PathValidationConfig::defaultConfig());

        static::assertEqualsCanonicalizing(
            [PolicyInformation::OID_ANY_POLICY, self::MEDIUM],
            self::oids($result->userConstrainedPolicies())
        );
    }

    #[Test]
    public function anyPolicyIsNarrowedToTheConfiguredPolicySet(): void
    {
        $root = self::root();
        $sub = self::ca('cn=Sub', $root, self::policies(PolicyInformation::OID_ANY_POLICY));
        $leaf = self::leaf($sub, self::policies(PolicyInformation::OID_ANY_POLICY));

        $result = self::validate(
            [$root, $sub, $leaf],
            PathValidationConfig::defaultConfig()->withExplicitPolicy(true)->withPolicySet(self::LOW, self::MEDIUM)
        );

        static::assertEqualsCanonicalizing([self::LOW, self::MEDIUM], self::oids($result->userConstrainedPolicies()));
    }

    #[Test]
    public function aPathWithoutPoliciesReportsNone(): void
    {
        $root = self::root();
        $sub = self::ca('cn=Sub', $root, self::policies(self::LOW));
        $leaf = self::leaf($sub);

        $result = self::validate([$root, $sub, $leaf], PathValidationConfig::defaultConfig());

        static::assertSame([], $result->policies());
        static::assertSame([], $result->userConstrainedPolicies());
    }

    /**
     * The root grants its sub-CA LOW, an intermediate of the sub-CA maps LOW to HIGH, and the leaf asserts HIGH.
     *
     * @return list<Certificate>
     */
    private static function mappedPath(): array
    {
        $root = self::root();
        $sub = self::ca('cn=Sub', $root, self::policies(self::LOW));
        $intermediate = self::ca(
            'cn=Intermediate',
            $sub,
            self::policies(self::LOW),
            PolicyMappingsExtension::create(true, PolicyMapping::create(self::LOW, self::HIGH))
        );
        $leaf = self::leaf($intermediate, self::policies(self::HIGH));

        return [$root, $sub, $intermediate, $leaf];
    }

    /**
     * @param list<Certificate> $certificates
     */
    private static function validate(array $certificates, PathValidationConfig $config): PathValidationResult
    {
        return CertificationPath::create(...$certificates)
            ->validate($config->withTrustAnchor($certificates[0]));
    }

    /**
     * @param PolicyInformation[] $policies
     *
     * @return list<string>
     */
    private static function oids(array $policies): array
    {
        return array_values(array_map(static fn (PolicyInformation $policy): string => $policy->oid(), $policies));
    }

    private static function policies(string ...$oids): CertificatePoliciesExtension
    {
        return CertificatePoliciesExtension::create(
            false,
            ...array_map(static fn (string $oid): PolicyInformation => PolicyInformation::create($oid), $oids)
        );
    }

    private static function root(): Certificate
    {
        $name = Name::fromString('cn=Root');
        return self::sign(
            TBSCertificate::create($name, self::$key->publicKeyInfo(), $name, self::validity())
                ->withAdditionalExtensions(
                    BasicConstraintsExtension::create(true, true),
                    self::policies(PolicyInformation::OID_ANY_POLICY)
                )
        );
    }

    private static function ca(string $subject, Certificate $issuer, Extension ...$extensions): Certificate
    {
        return self::sign(
            TBSCertificate::create(
                Name::fromString($subject),
                self::$key->publicKeyInfo(),
                $issuer->tbsCertificate()
                    ->subject(),
                self::validity()
            )
                ->withIssuerCertificate($issuer)
                ->withAdditionalExtensions(BasicConstraintsExtension::create(true, true), ...$extensions)
        );
    }

    private static function leaf(Certificate $issuer, Extension ...$extensions): Certificate
    {
        $tbs = TBSCertificate::create(
            Name::fromString('cn=Leaf'),
            self::$key->publicKeyInfo(),
            $issuer->tbsCertificate()
                ->subject(),
            self::validity()
        )->withIssuerCertificate($issuer);
        if (count($extensions) !== 0) {
            $tbs = $tbs->withAdditionalExtensions(...$extensions);
        }
        return self::sign($tbs);
    }

    private static function sign(TBSCertificate $tbs): Certificate
    {
        return $tbs->withSerialNumber((string) ++self::$serial)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$key);
    }

    private static function validity(): Validity
    {
        return Validity::fromStrings('now - 1 hour', 'now + 1 hour');
    }
}
