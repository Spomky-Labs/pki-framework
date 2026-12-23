<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\T61String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;

/**
 * A subordinate CA fenced off by an excluded directoryName could issue a certificate whose subject every reader
 * displays as the excluded name, by spelling it in a way the name comparison did not recognise: a TeletexString, a
 * domainComponent in another case or string type, a compatibility capital letter, or an invisible variation
 * selector. RFC 5280 section 7.1 compares the values after the RFC 4518 preparation, so these are the excluded name.
 *
 * @internal
 */
final class DirectoryNameSpellingTest extends TestCase
{
    private const ORGANIZATION = AttributeType::OID_ORGANIZATION_NAME;

    private const COUNTRY = AttributeType::OID_COUNTRY_NAME;

    private const COMMON_NAME = AttributeType::OID_COMMON_NAME;

    private const ORGANIZATIONAL_UNIT = AttributeType::OID_ORGANIZATIONAL_UNIT_NAME;

    private const DOMAIN_COMPONENT = '0.9.2342.19200300.100.1.25';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $subKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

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

    /**
     * @return iterable<string, array{Name, Name}>
     */
    public static function excludedNamesSpelledDifferently(): iterable
    {
        $victimBank = self::dn([self::COUNTRY, PrintableString::create('US')], [
            self::ORGANIZATION,
            PrintableString::create('Victim Bank'),
        ]);
        $victimDomain = self::dn([self::DOMAIN_COMPONENT, IA5String::create('com')], [
            self::DOMAIN_COMPONENT,
            IA5String::create('victim'),
        ]);

        yield 'organisation as a TeletexString' => [
            $victimBank,
            self::dn(
                [self::COUNTRY, PrintableString::create('US')],
                [self::ORGANIZATION, T61String::create('Victim Bank')],
                [self::COMMON_NAME, UTF8String::create('leaf')]
            ),
        ];
        yield 'domain component in capitals' => [
            $victimDomain,
            self::dn(
                [self::DOMAIN_COMPONENT, IA5String::create('com')],
                [self::DOMAIN_COMPONENT, IA5String::create('VICTIM')],
                [self::COMMON_NAME, UTF8String::create('leaf')]
            ),
        ];
        yield 'domain component with a capital' => [
            $victimDomain,
            self::dn(
                [self::DOMAIN_COMPONENT, IA5String::create('com')],
                [self::DOMAIN_COMPONENT, IA5String::create('Victim')],
                [self::COMMON_NAME, UTF8String::create('leaf')]
            ),
        ];
        yield 'domain component as a BMPString' => [
            $victimDomain,
            self::dn(
                [self::DOMAIN_COMPONENT, IA5String::create('com')],
                [self::DOMAIN_COMPONENT, BMPString::create(mb_convert_encoding('victim', 'UCS-2BE', 'UTF-8'))],
                [self::COMMON_NAME, UTF8String::create('leaf')]
            ),
        ];
        yield 'organisation with a mathematical capital' => [
            $victimBank,
            self::dn(
                [self::COUNTRY, PrintableString::create('US')],
                [self::ORGANIZATION, UTF8String::create("\u{1D5B5}ictim Bank")],
                [self::COMMON_NAME, UTF8String::create('leaf')]
            ),
        ];
        yield 'organisation with a supplementary variation selector' => [
            $victimBank,
            self::dn(
                [self::COUNTRY, PrintableString::create('US')],
                [self::ORGANIZATION, UTF8String::create("Victim\u{E0100} Bank")],
                [self::COMMON_NAME, UTF8String::create('leaf')]
            ),
        ];
    }

    #[Test]
    #[DataProvider('excludedNamesSpelledDifferently')]
    public function anExcludedNameSpelledDifferentlyIsStillExcluded(Name $excluded, Name $subject): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('is within an excluded subtree');

        $this->validate(self::excluding($excluded), $subject);
    }

    #[Test]
    public function aCodePointWithNoCharacterFailsTheValidation(): void
    {
        $excluded = self::dn([self::COUNTRY, PrintableString::create('US')], [
            self::ORGANIZATION,
            PrintableString::create('Victim Bank'),
        ]);
        $subject = self::dn(
            [self::COUNTRY, PrintableString::create('US')],
            [self::ORGANIZATION, UTF8String::create("Victim\u{2065} Bank")],
            [self::COMMON_NAME, UTF8String::create('leaf')]
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('cannot be prepared for comparison');

        $this->validate(self::excluding($excluded), $subject);
    }

    #[Test]
    public function aNameOutsideTheExclusionIsStillAccepted(): void
    {
        $excluded = self::dn([self::DOMAIN_COMPONENT, IA5String::create('com')], [
            self::DOMAIN_COMPONENT,
            IA5String::create('victim'),
        ]);
        $subject = self::dn(
            [self::DOMAIN_COMPONENT, IA5String::create('com')],
            [self::DOMAIN_COMPONENT, IA5String::create('victims')],
            [self::COMMON_NAME, UTF8String::create('leaf')]
        );

        static::assertInstanceOf(
            PathValidationResult::class,
            $this->validate(self::excluding($excluded), $subject)
        );
    }

    #[Test]
    public function aPermittedSubtreeAcceptsItsOwnNameInAnotherSpelling(): void
    {
        $permitted = self::dn([self::DOMAIN_COMPONENT, IA5String::create('com')], [
            self::DOMAIN_COMPONENT,
            IA5String::create('example'),
        ]);
        $subject = self::dn(
            [self::DOMAIN_COMPONENT, UTF8String::create('COM')],
            [self::DOMAIN_COMPONENT, IA5String::create('Example')],
            [self::COMMON_NAME, T61String::create('leaf')]
        );

        static::assertInstanceOf(
            PathValidationResult::class,
            $this->validate(
                NameConstraintsExtension::create(
                    true,
                    GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::create($permitted)))
                ),
                $subject
            )
        );
    }

    #[Test]
    public function aPermittedSubtreeStillRefusesAnotherName(): void
    {
        $permitted = self::dn([self::DOMAIN_COMPONENT, IA5String::create('com')], [
            self::DOMAIN_COMPONENT,
            IA5String::create('example'),
        ]);
        $subject = self::dn(
            [self::DOMAIN_COMPONENT, IA5String::create('com')],
            [self::DOMAIN_COMPONENT, IA5String::create('example2')],
            [self::COMMON_NAME, UTF8String::create('leaf')]
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('is not within the permitted subtrees');

        $this->validate(
            NameConstraintsExtension::create(
                true,
                GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::create($permitted)))
            ),
            $subject
        );
    }

    #[Test]
    public function aMultiValuedRDNInAnotherOrderIsStillExcluded(): void
    {
        $excluded = Name::create(
            self::rdn([self::COUNTRY, PrintableString::create('US')]),
            self::rdn([self::ORGANIZATION, UTF8String::create('Victim Bank')], [
                self::ORGANIZATIONAL_UNIT,
                UTF8String::create('Payments'),
            ])
        );
        $subject = Name::create(
            self::rdn([self::COUNTRY, PrintableString::create('US')]),
            self::rdn([self::ORGANIZATIONAL_UNIT, UTF8String::create('Payments')], [
                self::ORGANIZATION,
                UTF8String::create('Victim Bank'),
            ]),
            self::rdn([self::COMMON_NAME, UTF8String::create('leaf')])
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('is within an excluded subtree');

        $this->validate(self::excluding($excluded), $subject);
    }

    #[Test]
    public function aMultiValuedRDNWithAnotherValueIsNotExcluded(): void
    {
        $excluded = Name::create(
            self::rdn([self::COUNTRY, PrintableString::create('US')]),
            self::rdn([self::ORGANIZATION, UTF8String::create('Victim Bank')], [
                self::ORGANIZATIONAL_UNIT,
                UTF8String::create('Payments'),
            ])
        );
        $subject = Name::create(
            self::rdn([self::COUNTRY, PrintableString::create('US')]),
            self::rdn([self::ORGANIZATION, UTF8String::create('Other Bank')], [
                self::ORGANIZATIONAL_UNIT,
                UTF8String::create('Payments'),
            ]),
            self::rdn([self::COMMON_NAME, UTF8String::create('leaf')])
        );

        static::assertInstanceOf(
            PathValidationResult::class,
            $this->validate(self::excluding($excluded), $subject)
        );
    }

    #[Test]
    public function anIssuerSpelledDifferentlyStillChains(): void
    {
        // the issuer field of the leaf repeats the CA's subject as a TeletexString and in other cases
        $caName = self::dn(
            [self::DOMAIN_COMPONENT, IA5String::create('com')],
            [self::DOMAIN_COMPONENT, IA5String::create('example')],
            [self::COMMON_NAME, PrintableString::create('Issuing CA')]
        );
        $issuerField = self::dn(
            [self::DOMAIN_COMPONENT, IA5String::create('COM')],
            [self::DOMAIN_COMPONENT, IA5String::create('Example')],
            [self::COMMON_NAME, T61String::create('ISSUING CA')]
        );
        $validity = Validity::fromStrings('now - 1 hour', 'now + 1 hour');
        $ca = TBSCertificate::create($caName, self::$rootKey->publicKeyInfo(), $caName, $validity)
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);
        $leaf = TBSCertificate::create(
            self::dn([self::COMMON_NAME, UTF8String::create('leaf')]),
            self::$leafKey->publicKeyInfo(),
            $issuerField,
            $validity
        )
            ->withSerialNumber(2)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);

        $path = CertificationPath::toTarget($leaf, CertificateBundle::create($ca));

        static::assertCount(2, $path);
        static::assertInstanceOf(
            PathValidationResult::class,
            $path->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($ca))
        );
    }

    private function validate(NameConstraintsExtension $constraints, Name $subject): PathValidationResult
    {
        $validity = Validity::fromStrings('now - 1 hour', 'now + 1 hour');
        $rootName = self::dn([self::COMMON_NAME, UTF8String::create('Root')]);
        $subName = self::dn([self::COMMON_NAME, UTF8String::create('Constrained Sub-CA')]);
        $root = TBSCertificate::create($rootName, self::$rootKey->publicKeyInfo(), $rootName, $validity)
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);
        $sub = TBSCertificate::create($subName, self::$subKey->publicKeyInfo(), $rootName, $validity)
            ->withSerialNumber(2)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
                $constraints
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);
        $leaf = TBSCertificate::create($subject, self::$leafKey->publicKeyInfo(), $subName, $validity)
            ->withSerialNumber(3)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$subKey);

        return CertificationPath::create($root, $sub, $leaf)
            ->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($root));
    }

    private static function excluding(Name $excluded): NameConstraintsExtension
    {
        return NameConstraintsExtension::create(
            true,
            null,
            GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::create($excluded)))
        );
    }

    /**
     * @param array{string, Element} ...$attributes One attribute per RDN, in encoding order
     */
    private static function dn(array ...$attributes): Name
    {
        return Name::create(...array_map(
            static fn (array $attribute): RDN => RDN::create(AttributeTypeAndValue::create(
                AttributeType::create($attribute[0]),
                AttributeValue::fromASN1ByOID($attribute[0], $attribute[1]->asUnspecified())
            )),
            $attributes
        ));
    }

    /**
     * @param array{string, Element} ...$attributes The attributes of one RDN, in the order given
     */
    private static function rdn(array ...$attributes): RDN
    {
        return RDN::create(...array_map(
            static fn (array $attribute): AttributeTypeAndValue => AttributeTypeAndValue::create(
                AttributeType::create($attribute[0]),
                AttributeValue::fromASN1ByOID($attribute[0], $attribute[1]->asUnspecified())
            ),
            $attributes
        ));
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
