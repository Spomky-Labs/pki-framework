<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use function count;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Component\Length;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTCTime;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoEncoding\PEMBundle;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\CPSQualifier;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\IPv4Address;
use SpomkyLabs\Pki\X509\GeneralName\IPv6Address;
use UnexpectedValueException;

/**
 * The decoders of the extensions that restrict a subordinate looked their fields up by tag number anywhere in the
 * SEQUENCE, whatever the class and keeping the last copy, or read them by position and skipped what they did not
 * expect. A restriction that the issuer encoded loosely was then read as a weaker one, or as none at all, while
 * OpenSSL refuses the certificate: a second excluded subtree replaced the first, a NULL before pathLenConstraint hid
 * it, a critical flag placed after extnValue was never read, and an iPAddress constraint without its mask matched a
 * single address instead of failing. The templates are now decoded as RFC 5280 defines them.
 *
 * @internal
 */
final class ExtensionTemplateTest extends TestCase
{
    private const UNKNOWN_OID = '1.3.6.1.4.1.99999.7';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $subKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    private static int $serial = 1;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$subKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$subKey = null;
        self::$leafKey = null;
    }

    #[Test]
    public function aSecondExcludedSubtreesFieldIsRefused(): void
    {
        $der = self::subCA(self::nameConstraints(
            ImplicitlyTaggedType::create(1, self::dnsSubtrees('evil.example')),
            ImplicitlyTaggedType::create(1, self::dnsSubtrees('other.example'))
        ));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('NameConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aSecondPermittedSubtreesFieldIsRefused(): void
    {
        $der = self::subCA(self::nameConstraints(
            ImplicitlyTaggedType::create(0, self::dnsSubtrees('good.example')),
            ImplicitlyTaggedType::create(0, self::dnsSubtrees('evil.example'))
        ));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('NameConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function anApplicationClassSubtreesFieldIsRefused(): void
    {
        $der = self::subCA(self::nameConstraints(
            ImplicitlyTaggedType::create(1, self::dnsSubtrees('evil.example')),
            ImplicitlyTaggedType::create(1, self::dnsSubtrees('other.example'), Identifier::CLASS_APPLICATION)
        ));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('NameConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function subtreesOutOfOrderAreRefused(): void
    {
        $der = self::subCA(self::nameConstraints(
            ImplicitlyTaggedType::create(1, self::dnsSubtrees('evil.example')),
            ImplicitlyTaggedType::create(0, self::dnsSubtrees('good.example'))
        ));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('NameConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aRepeatedMinimumInASubtreeIsRefused(): void
    {
        $subtree = Sequence::create(
            DNSName::create('good.example')->toASN1(),
            ImplicitlyTaggedType::create(0, Integer::create(1)),
            ImplicitlyTaggedType::create(0, Integer::create(0))
        );
        $der = self::subCA(self::nameConstraints(ImplicitlyTaggedType::create(0, Sequence::create($subtree))));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('GeneralSubtree has an unexpected element at index 2.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function permittedAndExcludedSubtreesStillApply(): void
    {
        $constraints = self::nameConstraints(
            ImplicitlyTaggedType::create(0, self::dnsSubtrees('example')),
            ImplicitlyTaggedType::create(1, self::dnsSubtrees('evil.example'))
        );
        static::assertInstanceOf(PathValidationResult::class, self::validate($constraints, 'good.example'));

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'evil.example' is within an excluded subtree.");
        self::validate($constraints, 'evil.example');
    }

    #[Test]
    public function aSingleExcludedSubtreeStillRejects(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'evil.example' is within an excluded subtree.");
        self::validate(
            self::nameConstraints(ImplicitlyTaggedType::create(1, self::dnsSubtrees('evil.example'))),
            'evil.example'
        );
    }

    #[Test]
    public function aSecondRequireExplicitPolicyIsRefused(): void
    {
        $der = self::subCA(self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
            ImplicitlyTaggedType::create(0, Integer::create(0)),
            ImplicitlyTaggedType::create(0, Integer::create(10))
        )));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('PolicyConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aPrivateClassPolicyConstraintIsRefused(): void
    {
        $der = self::subCA(self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
            ImplicitlyTaggedType::create(0, Integer::create(0)),
            ImplicitlyTaggedType::create(1, Integer::create(10), Identifier::CLASS_PRIVATE)
        )));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('PolicyConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function bothPolicyConstraintsStillDecode(): void
    {
        $certificate = Certificate::fromDER(
            self::subCA(self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
                ImplicitlyTaggedType::create(0, Integer::create(0)),
                ImplicitlyTaggedType::create(1, Integer::create(3))
            )))
        );
        $ext = $certificate->tbsCertificate()
            ->extensions()
            ->policyConstraints();
        static::assertSame(0, $ext->requireExplicitPolicy());
        static::assertSame(3, $ext->inhibitPolicyMapping());
    }

    #[Test]
    public function requireExplicitPolicyStillRejectsAChainWithoutPolicies(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No valid policies.');
        self::validate(
            self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
                ImplicitlyTaggedType::create(0, Integer::create(0))
            )),
            'good.example'
        );
    }

    #[Test]
    public function anElementBetweenCAAndPathLenIsRefused(): void
    {
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(
                Boolean::create(true),
                NullType::create(),
                Integer::create(0)
            )),
        ]);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('BasicConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function pathLenBeforeCAIsRefused(): void
    {
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(
                Integer::create(0),
                Boolean::create(true)
            )),
        ]);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('BasicConstraints has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aNegativePathLenIsRefused(): void
    {
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(
                Boolean::create(true),
                Integer::create(-1)
            )),
        ]);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('pathLenConstraint must not be negative.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aNegativeRequireExplicitPolicyIsRefused(): void
    {
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
                ImplicitlyTaggedType::create(0, Integer::create(-1))
            )),
        ]);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('requireExplicitPolicy must not be negative.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aNegativeInhibitPolicyMappingIsRefused(): void
    {
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
                ImplicitlyTaggedType::create(1, Integer::create(-1))
            )),
        ]);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('inhibitPolicyMapping must not be negative.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aNegativeInhibitAnyPolicyIsRefused(): void
    {
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_INHIBIT_ANY_POLICY, true, Integer::create(-1)),
        ]);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('InhibitAnyPolicy SkipCerts must not be negative.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function skipCertsOfZeroStillDecode(): void
    {
        $extensions = Certificate::fromDER(self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_POLICY_CONSTRAINTS, true, Sequence::create(
                ImplicitlyTaggedType::create(0, Integer::create(0)),
                ImplicitlyTaggedType::create(1, Integer::create(0))
            )),
            self::extension(Extension::OID_INHIBIT_ANY_POLICY, true, Integer::create(0)),
        ]))->tbsCertificate()
            ->extensions();

        static::assertSame(0, $extensions->policyConstraints()->requireExplicitPolicy());
        static::assertSame(0, $extensions->policyConstraints()->inhibitPolicyMapping());
        static::assertSame(0, $extensions->inhibitAnyPolicy()->skipCerts());
    }

    #[Test]
    public function everyConformingBasicConstraintsStillDecodes(): void
    {
        $cases = [
            'empty' => [Sequence::create(), false, null],
            'cA' => [Sequence::create(Boolean::create(true)), true, null],
            'cA and pathLen 0' => [Sequence::create(Boolean::create(true), Integer::create(0)), true, 0],
            'cA and pathLen 7' => [Sequence::create(Boolean::create(true), Integer::create(7)), true, 7],
            // DER omits a DEFAULT value, but an explicit cA FALSE is common in issued certificates
            'explicit cA FALSE' => [Sequence::create(Boolean::create(false)), false, null],
            'pathLen alone' => [Sequence::create(Integer::create(2)), false, 2],
        ];
        foreach ($cases as $label => [$value, $ca, $pathLen]) {
            $ext = Certificate::fromDER(self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
                self::extension(Extension::OID_BASIC_CONSTRAINTS, true, $value),
            ]))->tbsCertificate()
                ->extensions()
                ->basicConstraints();
            static::assertSame($ca, $ext->isCA(), $label);
            static::assertSame($pathLen, $ext->hasPathLen() ? $ext->pathLen() : null, $label);
        }
    }

    #[Test]
    public function pathLenZeroStillStopsASecondSubordinate(): void
    {
        $root = self::root();
        $sub = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(
                Boolean::create(true),
                Integer::create(0)
            )),
        ]);
        $subsub = self::certificate('cn=SubSub', self::$leafKey, 'cn=Sub', self::$subKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(Boolean::create(true))),
        ]);
        $leaf = self::certificate('cn=Leaf', self::$subKey, 'cn=SubSub', self::$leafKey, []);

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('Certification path length exceeded.');
        self::validatePath($root, $sub, $subsub, $leaf);
    }

    #[Test]
    public function aCriticalFlagAfterExtnValueIsRefused(): void
    {
        $der = self::leaf([
            Sequence::create(
                ObjectIdentifier::create(self::UNKNOWN_OID),
                OctetString::create(NullType::create()->toDER()),
                Boolean::create(true)
            ),
        ]);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Extension has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aCriticalUnknownExtensionStillStopsTheValidation(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('unhandled critical extension');
        self::validatePath(
            self::root(),
            self::subCA(),
            self::leaf([self::extension(self::UNKNOWN_OID, true, NullType::create())])
        );
    }

    #[Test]
    public function anExplicitCriticalFalseStillDecodes(): void
    {
        // DER omits a DEFAULT value, but an explicit critical FALSE is common in issued certificates
        $extensions = Certificate::fromDER(self::leaf([
            Sequence::create(
                ObjectIdentifier::create(self::UNKNOWN_OID),
                Boolean::create(false),
                OctetString::create(NullType::create()->toDER())
            ),
            self::extension(Extension::OID_SUBJECT_ALT_NAME, false, GeneralNames::create(
                DNSName::create('good.example')
            )->toASN1()),
        ]))->tbsCertificate()
            ->extensions();
        static::assertFalse($extensions->get(self::UNKNOWN_OID)->isCritical());
        static::assertTrue($extensions->hasSubjectAlternativeName());
    }

    #[Test]
    public function anIPAddressConstraintWithoutMaskIsRefused(): void
    {
        $der = self::subCA(self::nameConstraints(ImplicitlyTaggedType::create(1, GeneralSubtrees::create(
            GeneralSubtree::create(IPv4Address::create('10.0.0.0'))
        )->toASN1())));

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('An iPAddress name constraint must carry an address and its mask');
        Certificate::fromDER($der);
    }

    #[Test]
    public function anIPv6AddressConstraintWithoutMaskIsRefused(): void
    {
        $der = self::subCA(self::nameConstraints(ImplicitlyTaggedType::create(0, GeneralSubtrees::create(
            GeneralSubtree::create(IPv6Address::create('2001:db8::'))
        )->toASN1())));

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('An iPAddress name constraint must carry an address and its mask');
        Certificate::fromDER($der);
    }

    #[Test]
    public function anIPAddressConstraintWithItsMaskStillApplies(): void
    {
        $constraints = self::nameConstraints(ImplicitlyTaggedType::create(1, GeneralSubtrees::create(
            GeneralSubtree::create(IPv4Address::create('10.0.0.0', '255.0.0.0')),
            GeneralSubtree::create(IPv6Address::create('2001:db8::', 'ffff:ffff::'))
        )->toASN1()));
        $root = self::root();
        $sub = self::subCA($constraints);
        $outside = self::leaf([self::san(IPv4Address::create('11.1.2.3'), IPv6Address::create('2001:db9::1'))]);
        static::assertInstanceOf(PathValidationResult::class, self::validatePath($root, $sub, $outside));

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name '10.1.2.3' is within an excluded subtree.");
        self::validatePath($root, $sub, self::leaf([self::san(IPv4Address::create('10.1.2.3'))]));
    }

    #[Test]
    public function aSecondElementInsideTheExtensionsTagIsRefused(): void
    {
        $first = Sequence::create(self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(
            Boolean::create(true)
        )));
        $second = Sequence::create(self::nameConstraints(ImplicitlyTaggedType::create(1, self::dnsSubtrees(
            'evil.example'
        ))));
        $content = $first->toDER() . $second->toDER();
        $tagged = Element::fromDER(
            Identifier::create(Identifier::CLASS_CONTEXT_SPECIFIC, Identifier::CONSTRUCTED, 3)->toDER()
            . Length::create(mb_strlen($content, '8bit'))->toDER() . $content
        );
        $der = self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [], static function (
            array $elements
        ) use ($tagged): array {
            $elements[] = $tagged;
            return $elements;
        });

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Explicitly tagged element must hold exactly one element.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aThirdElementInValidityIsRefused(): void
    {
        $der = self::certificate('cn=Leaf', self::$leafKey, 'cn=Root', self::$rootKey, [], static function (
            array $elements
        ): array {
            $validity = [];
            foreach ($elements[4]->elements() as $element) {
                $validity[] = $element->asElement();
            }
            $validity[] = UTCTime::fromString('2049-01-01 00:00:00 UTC');
            $elements[4] = Sequence::create(...$validity);
            return $elements;
        });

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Validity must have 2 elements, got 3.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aPrivateClassVersionIsRefused(): void
    {
        $der = self::certificate('cn=Leaf', self::$leafKey, 'cn=Root', self::$rootKey, [], static function (
            array $elements
        ): array {
            $elements[0] = ExplicitlyTaggedType::create(0, Integer::create(2), Identifier::CLASS_PRIVATE);
            return $elements;
        });

        $this->expectException(UnexpectedValueException::class);
        Certificate::fromDER($der);
    }

    #[Test]
    public function aPrivateClassExtensionsFieldIsRefused(): void
    {
        $der = self::certificate('cn=Leaf', self::$leafKey, 'cn=Root', self::$rootKey, [], static function (
            array $elements
        ): array {
            $elements[] = ExplicitlyTaggedType::create(3, Sequence::create(
                self::extension(self::UNKNOWN_OID, true, NullType::create())
            ), Identifier::CLASS_PRIVATE);
            return $elements;
        });

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('TBSCertificate has an unexpected element at index 7.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aPrivateClassGeneralNameIsRefused(): void
    {
        $der = self::leaf([
            self::extension(Extension::OID_SUBJECT_ALT_NAME, false, Sequence::create(
                ImplicitlyTaggedType::create(2, IA5String::create('evil.example'), Identifier::CLASS_PRIVATE)
            )),
        ]);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Context specific element expected, got PRIVATE');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aRepeatedPolicyIsRefused(): void
    {
        $der = self::leaf([
            self::extension(Extension::OID_CERTIFICATE_POLICIES, false, Sequence::create(
                PolicyInformation::create('1.3.6.1.4.1.99999.10', CPSQualifier::create('https://a.example/cps'))
                    ->toASN1(),
                PolicyInformation::create('1.3.6.1.4.1.99999.10', CPSQualifier::create('https://b.example/cps'))
                    ->toASN1()
            )),
        ]);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Policy 1.3.6.1.4.1.99999.10 occurs more than once in certificatePolicies.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aThirdElementInPolicyInformationIsRefused(): void
    {
        $der = self::leaf([
            self::extension(Extension::OID_CERTIFICATE_POLICIES, false, Sequence::create(Sequence::create(
                ObjectIdentifier::create('1.3.6.1.4.1.99999.10'),
                Sequence::create(CPSQualifier::create('https://a.example/cps')->toASN1()),
                Sequence::create(CPSQualifier::create('https://b.example/cps')->toASN1())
            ))),
        ]);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('PolicyInformation must have 1 or 2 elements, got 3.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function distinctPoliciesStillDecode(): void
    {
        $policies = Certificate::fromDER(self::leaf([
            self::extension(Extension::OID_CERTIFICATE_POLICIES, false, Sequence::create(
                PolicyInformation::create('1.3.6.1.4.1.99999.10', CPSQualifier::create('https://a.example/cps'))
                    ->toASN1(),
                PolicyInformation::create('1.3.6.1.4.1.99999.11')->toASN1()
            )),
        ]))->tbsCertificate()
            ->extensions()
            ->certificatePolicies();
        static::assertCount(2, $policies);
        static::assertCount(1, $policies->get('1.3.6.1.4.1.99999.10')->qualifiers());
    }

    #[Test]
    public function aRepeatedKeyIdentifierIsRefused(): void
    {
        $der = self::leaf([
            self::extension(Extension::OID_AUTHORITY_KEY_IDENTIFIER, false, Sequence::create(
                ImplicitlyTaggedType::create(0, OctetString::create('a')),
                ImplicitlyTaggedType::create(0, OctetString::create('b'))
            )),
        ]);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('AuthorityKeyIdentifier has an unexpected element at index 1.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function theCertificatesOfTheTestAssetsStillDecode(): void
    {
        $files = [
            'acme-ca.pem',
            'acme-interm-rsa.pem',
            'acme-rsa.pem',
            'acme-interm-ecdsa.pem',
            'acme-ecdsa.pem',
            'feitian-ca.pem',
        ];
        foreach ($files as $file) {
            $certificate = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/' . $file));
            static::assertGreaterThan(0, count($certificate->tbsCertificate()->extensions()), $file);
        }
        foreach (PEMBundle::fromFile(TEST_ASSETS_DIR . '/certs/intermediate-bundle.pem')->all() as $pem) {
            static::assertGreaterThan(0, count(Certificate::fromPEM($pem)->tbsCertificate()->extensions()));
        }
        foreach (['acme-rsa.csr', 'acme-ecdsa.csr', 'acme-interm-rsa.csr', 'acme-interm-ecdsa.csr'] as $file) {
            $request = CertificationRequest::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/' . $file));
            static::assertTrue($request->verify(), $file);
        }
    }

    #[Test]
    public function aPrivateClassAttributesFieldOfARequestIsRefused(): void
    {
        $info = CertificationRequestInfo::create(Name::fromString('cn=Req'), self::$leafKey->publicKeyInfo())
            ->toASN1();
        $elements = [];
        foreach ($info->elements() as $element) {
            $elements[] = $element->asElement();
        }
        $elements[] = ImplicitlyTaggedType::create(0, Sequence::create(), Identifier::CLASS_PRIVATE);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('CertificationRequestInfo has an unexpected element at index 3.');
        CertificationRequestInfo::fromASN1(Sequence::create(...$elements));
    }

    #[Test]
    public function anElementAfterTheAttributesOfARequestIsRefused(): void
    {
        $info = CertificationRequestInfo::create(Name::fromString('cn=Req'), self::$leafKey->publicKeyInfo())
            ->withExtensionRequest(Extensions::create())
            ->toASN1();

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('CertificationRequestInfo has an unexpected element at index 4.');
        CertificationRequestInfo::fromASN1($info->withAppended(Integer::create(1)));
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }

    private static function validate(Element $subConstraint, string $leafName): PathValidationResult
    {
        return self::validatePath(
            self::root(),
            self::subCA($subConstraint),
            self::leaf([self::san(DNSName::create($leafName))])
        );
    }

    private static function validatePath(string ...$ders): PathValidationResult
    {
        $certificates = array_map(Certificate::fromDER(...), $ders);
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-06-01'), 5)
            ->withTrustAnchor($certificates[0]);

        return CertificationPath::create(...$certificates)->validate($config);
    }

    private static function root(): string
    {
        return self::certificate('cn=Root', self::$rootKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(Boolean::create(true))),
        ]);
    }

    private static function subCA(Element ...$extensions): string
    {
        return self::certificate('cn=Sub', self::$subKey, 'cn=Root', self::$rootKey, [
            self::extension(Extension::OID_BASIC_CONSTRAINTS, true, Sequence::create(Boolean::create(true))),
            ...$extensions,
        ]);
    }

    /**
     * @param Element[] $extensions
     */
    private static function leaf(array $extensions): string
    {
        return self::certificate('cn=Leaf', self::$leafKey, 'cn=Sub', self::$subKey, $extensions);
    }

    private static function san(IPv4Address|IPv6Address|DNSName ...$names): Sequence
    {
        return self::extension(Extension::OID_SUBJECT_ALT_NAME, false, GeneralNames::create(...$names)->toASN1());
    }

    private static function nameConstraints(Element ...$fields): Sequence
    {
        return self::extension(Extension::OID_NAME_CONSTRAINTS, true, Sequence::create(...$fields));
    }

    private static function dnsSubtrees(string $name): Sequence
    {
        return GeneralSubtrees::create(GeneralSubtree::create(DNSName::create($name)))->toASN1();
    }

    /**
     * An Extension SEQUENCE carrying the given value as it is, so that a malformed value reaches the decoder.
     */
    private static function extension(string $oid, bool $critical, Element $value): Sequence
    {
        $elements = [ObjectIdentifier::create($oid)];
        if ($critical) {
            $elements[] = Boolean::create(true);
        }
        $elements[] = OctetString::create($value->toDER());

        return Sequence::create(...$elements);
    }

    /**
     * Build a certificate whose extensions are the given raw elements, signed over exactly the bytes produced, so
     * that the signature is genuine and only the encoding is at fault.
     *
     * @param Element[] $extensions
     * @param null|callable(Element[]): Element[] $tweak Changes the elements of the tbsCertificate before signing
     */
    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        string $issuer,
        PrivateKeyInfo $issuerKey,
        array $extensions,
        ?callable $tweak = null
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
        if ($tweak !== null) {
            $elements = $tweak($elements);
        }
        $signed = Sequence::create(...$elements);
        $signature = Crypto::getDefault()->sign($signed->toDER(), $issuerKey, $algorithm);

        return Sequence::create($signed, $algorithm->toASN1(), $signature->bitString())->toDER();
    }
}
