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
use SpomkyLabs\Pki\Test\X501\Regression\CountingCaseIgnoreMatch;
use SpomkyLabs\Pki\Test\X501\Regression\RuleBoundAttributeValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\OrganizationNameValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\Certificate\Extension\AuthorityKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathBuildingException;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;

/**
 * The path builder compares names before any signature is checked: the issuer name of each certificate with the
 * subject of every candidate, at every step, and each candidate's subject with its own issuer. Every comparison
 * prepared every attribute value of both names again, so ten unsigned certificates with names of twenty attributes,
 * eight kilobytes in all, cost seconds of string preparation before the bound on the number of certificates
 * examined stopped the building. A single attribute value made of a long run of combining marks cost a quarter of a
 * second for every trust anchor it was compared with.
 *
 * @internal
 */
final class PathBuildingNameCostTest extends TestCase
{
    private const OID = '1.3.6.1.4.1.99999.2';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $keyA = null;

    private static ?PrivateKeyInfo $keyB = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$keyA = self::key('acme-interm-rsa');
        self::$keyB = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$keyA = null;
        self::$keyB = null;
    }

    protected function setUp(): void
    {
        CountingCaseIgnoreMatch::$prepared = 0;
    }

    #[Test]
    public function eachNameOfTheBundleIsPreparedOnce(): void
    {
        // two names of twenty attributes, used alternately as subject and issuer by ten certificates sharing one
        // key identifier, none of which chains to the anchor
        $a = self::countedName('A0', 20);
        $b = self::countedName('A1', 20);
        $bundle = [];
        for ($i = 0; $i < 10; ++$i) {
            $bundle[] = $i % 2 === 0
                ? self::certificate($a, self::$keyA, $b, self::$keyB, $i + 1)
                : self::certificate($b, self::$keyB, $a, self::$keyA, $i + 1);
        }
        $anchorName = Name::fromString('cn=Unrelated Root');
        $anchor = self::certificate($anchorName, self::$rootKey, $anchorName, self::$rootKey, 100);

        try {
            CertificationPath::toTarget($bundle[0], CertificateBundle::create($anchor), CertificateBundle::create(
                ...$bundle
            ));
            static::fail('The building was expected to stop at its bound.');
        } catch (PathBuildingException $e) {
            static::assertSame(
                'Too many certificates examined while resolving a certification path.',
                $e->getMessage()
            );
        }

        // the building compared the two names thousands of times
        static::assertSame(40, CountingCaseIgnoreMatch::$prepared);
    }

    #[Test]
    public function aRunOfCombiningMarksStopsThePathBuilding(): void
    {
        $issuer = Name::create(RDN::fromAttributeValues(
            CommonNameValue::create('a' . str_repeat("\u{0301}\u{0316}", 10000))
        ));
        $anchors = [];
        for ($i = 0; $i < 10; ++$i) {
            $name = Name::fromString('cn=Root ' . $i);
            $anchors[] = self::certificate($name, self::$rootKey, $name, self::$rootKey, $i + 1);
        }
        $target = self::certificate(Name::fromString('cn=leaf'), self::$keyA, $issuer, self::$keyB, 100);

        $this->expectException(PathBuildingException::class);
        $this->expectExceptionMessage(
            'A certificate name cannot be prepared for comparison: String carries a run of more than 30 combining marks.'
        );

        CertificationPath::toTarget($target, CertificateBundle::create(...$anchors));
    }

    #[Test]
    public function aRunOfCombiningMarksFailsTheValidation(): void
    {
        $issuer = Name::create(RDN::fromAttributeValues(
            CommonNameValue::create('Root' . str_repeat("\u{0316}", 31))
        ));
        $rootName = Name::fromString('cn=Root');
        $root = self::certificate($rootName, self::$rootKey, $rootName, self::$rootKey, 1);
        $leaf = self::certificate(Name::fromString('cn=leaf'), self::$keyA, $issuer, self::$rootKey, 2);

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('A name of the certification path cannot be prepared for comparison');

        CertificationPath::create($root, $leaf)
            ->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($root));
    }

    #[Test]
    public function aPathWithLongNamesIsStillBuiltAndValidated(): void
    {
        $rootName = self::longName('Root', 20);
        $intermediateName = self::longName('Intermediate', 20);
        $root = self::certificate($rootName, self::$rootKey, $rootName, self::$rootKey, 1);
        $intermediate = self::certificate($intermediateName, self::$keyA, $rootName, self::$rootKey, 2);
        // the leaf repeats the intermediate's name in other cases and with other spacing
        $leaf = self::certificate(
            Name::fromString('cn=leaf'),
            self::$keyB,
            self::longName('INTERMEDIATE', 20, true),
            self::$keyA,
            3,
            false
        );

        $path = CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create(
            $intermediate
        ));

        static::assertCount(3, $path);
        static::assertInstanceOf(
            PathValidationResult::class,
            $path->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($root))
        );
    }

    #[Test]
    public function aRealChainIsStillBuiltAndValidated(): void
    {
        $root = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ca.pem'));
        $intermediate = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-interm-rsa.pem'));
        $leaf = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));

        $path = CertificationPath::toTarget($leaf, CertificateBundle::create($root), CertificateBundle::create(
            $intermediate
        ));

        static::assertCount(3, $path);
        static::assertTrue($path->startsWith($root, $intermediate, $leaf));
        static::assertInstanceOf(
            PathValidationResult::class,
            $path->validate(PathValidationConfig::create(new DateTimeImmutable('2020-01-01'), 3)->withTrustAnchor(
                $root
            ))
        );
    }

    private static function countedName(string $first, int $rdns): Name
    {
        $list = [RDN::create(self::counted($first))];
        for ($i = 1; $i < $rdns; ++$i) {
            $list[] = RDN::create(self::counted('x'));
        }

        return Name::create(...$list);
    }

    private static function counted(string $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::create(self::OID),
            RuleBoundAttributeValue::create(self::OID, $value, CountingCaseIgnoreMatch::create())
        );
    }

    private static function longName(string $cn, int $rdns, bool $respelled = false): Name
    {
        $list = [RDN::fromAttributeValues(CommonNameValue::create($cn))];
        for ($i = 1; $i < $rdns; ++$i) {
            $list[] = RDN::fromAttributeValues(
                OrganizationNameValue::create($respelled ? "  X{$i}  " : "x{$i}")
            );
        }

        return Name::create(...$list);
    }

    private static function certificate(
        Name $subject,
        PrivateKeyInfo $subjectKey,
        Name $issuer,
        PrivateKeyInfo $issuerKey,
        int $serial,
        bool $ca = true
    ): Certificate {
        $keyId = str_repeat("\x22", 20);
        $extensions = Extensions::create(
            BasicConstraintsExtension::create(true, $ca),
            SubjectKeyIdentifierExtension::create(false, $keyId),
            AuthorityKeyIdentifierExtension::create(false, $keyId)
        );
        if ($ca) {
            $extensions = $extensions->withExtensions(
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            );
        }

        return TBSCertificate::create(
            $subject,
            $subjectKey->publicKeyInfo(),
            $issuer,
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withExtensions($extensions)
            ->withSerialNumber($serial)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
