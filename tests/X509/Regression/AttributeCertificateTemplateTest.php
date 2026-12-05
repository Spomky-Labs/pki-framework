<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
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
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\TargetName;
use SpomkyLabs\Pki\X509\Certificate\Extension\TargetInformationExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\UniqueIdentifier;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;
use UnexpectedValueException;

/**
 * AttributeCertificateInfo read its optional trailing fields with has(), which only looks at the expected index, so
 * an element the template does not define placed before extensions hid them: the targeting check and the critical
 * extension check then had nothing to look at. Holder, V2Form, IssuerSerial and the issuer CHOICE had the same
 * laxity as the certificate extensions: a field given twice, of another class, or followed by leftovers.
 *
 * @internal
 */
final class AttributeCertificateTemplateTest extends TestCase
{
    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $aaKey = null;

    private static ?PrivateKeyInfo $holderKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$caKey = self::key('acme-ca-rsa');
        self::$aaKey = self::key('acme-interm-rsa');
        self::$holderKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$caKey = null;
        self::$aaKey = null;
        self::$holderKey = null;
    }

    #[Test]
    public function anElementBeforeTheExtensionsIsRefused(): void
    {
        $der = self::signed(self::acinfo(), static function (array $elements): array {
            array_splice($elements, 7, 0, [Integer::create(0)]);
            return $elements;
        });

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('AttributeCertificateInfo has an unexpected element at index 7.');
        AttributeCertificate::fromDER($der);
    }

    #[Test]
    public function anElementAfterTheExtensionsIsRefused(): void
    {
        $der = self::signed(self::acinfo(), static function (array $elements): array {
            $elements[] = Integer::create(0);
            return $elements;
        });

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('AttributeCertificateInfo has an unexpected element at index 8.');
        AttributeCertificate::fromDER($der);
    }

    #[Test]
    public function targetingStillRejectsAVerifierThatIsNotTargeted(): void
    {
        $ac = AttributeCertificate::fromDER(self::signed(self::acinfo()));

        $this->expectException(ACValidationException::class);
        $this->expectExceptionMessage("Attribute certificate doesn't have a matching target.");
        self::validate($ac, 'b.example.com');
    }

    #[Test]
    public function targetingStillAcceptsTheTargetedVerifier(): void
    {
        $ac = AttributeCertificate::fromDER(self::signed(self::acinfo()));

        static::assertInstanceOf(AttributeCertificate::class, self::validate($ac, 'a.example.com'));
    }

    #[Test]
    public function issuerUniqueIDAndExtensionsStillDecode(): void
    {
        $acinfo = self::acinfo()->withIssuerUniqueID(UniqueIdentifier::fromString('uid'));
        $decoded = AttributeCertificate::fromDER(self::signed($acinfo))->acinfo();

        static::assertTrue($decoded->hasIssuerUniqueID());
        static::assertCount(1, $decoded->extensions());

        $withoutExtensions = AttributeCertificateInfo::create(
            $acinfo->holder(),
            $acinfo->issuer(),
            $acinfo->validityPeriod(),
            $acinfo->attributes()
        )->withSerialNumber(1);
        static::assertCount(0, AttributeCertificate::fromDER(self::signed($withoutExtensions))->acinfo()->extensions());
    }

    #[Test]
    public function theAttributeCertificateOfTheTestAssetsStillDecodes(): void
    {
        $ac = AttributeCertificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem'));
        static::assertTrue($ac->acinfo()->holder()->hasBaseCertificateID());
    }

    #[Test]
    public function aRepeatedHolderFieldIsRefused(): void
    {
        [, , $holder] = self::chain();
        $baseCertificateID = IssuerSerial::fromPKC($holder)->toASN1();
        $holderSeq = Sequence::create(
            ImplicitlyTaggedType::create(0, $baseCertificateID),
            ImplicitlyTaggedType::create(0, $baseCertificateID)
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Holder has an unexpected element at index 1.');
        Holder::fromASN1($holderSeq);
    }

    #[Test]
    public function aPrivateClassHolderFieldIsRefused(): void
    {
        $holderSeq = Sequence::create(ImplicitlyTaggedType::create(
            1,
            GeneralNames::create(DNSName::create('holder.example'))->toASN1(),
            Identifier::CLASS_PRIVATE
        ));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Holder has an unexpected element at index 0.');
        Holder::fromASN1($holderSeq);
    }

    #[Test]
    public function holderFieldsInOrderStillDecode(): void
    {
        [, , $holder] = self::chain();
        $decoded = Holder::fromASN1(Sequence::create(
            ImplicitlyTaggedType::create(0, IssuerSerial::fromPKC($holder)->toASN1()),
            ImplicitlyTaggedType::create(1, GeneralNames::create(DNSName::create('holder.example'))->toASN1())
        ));

        static::assertTrue($decoded->hasBaseCertificateID());
        static::assertTrue($decoded->hasEntityName());
    }

    #[Test]
    public function aRepeatedV2FormFieldIsRefused(): void
    {
        [, $aa] = self::chain();
        $issuerSerial = IssuerSerial::fromPKC($aa)->toASN1();
        $v2Form = ImplicitlyTaggedType::create(0, Sequence::create(
            GeneralNames::create(DNSName::create('aa.example'))->toASN1(),
            ImplicitlyTaggedType::create(0, $issuerSerial),
            ImplicitlyTaggedType::create(0, $issuerSerial)
        ));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('V2Form has an unexpected element at index 2.');
        AttCertIssuer::fromASN1($v2Form->asUnspecified());
    }

    #[Test]
    public function aPrivateClassIssuerIsRefused(): void
    {
        $v2Form = ImplicitlyTaggedType::create(
            0,
            Sequence::create(GeneralNames::create(DNSName::create('aa.example'))->toASN1()),
            Identifier::CLASS_PRIVATE
        );

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Context specific element expected, got PRIVATE');
        AttCertIssuer::fromASN1($v2Form->asUnspecified());
    }

    #[Test]
    public function anElementAfterTheIssuerSerialIsRefused(): void
    {
        [, $aa] = self::chain();
        $issuerSerial = IssuerSerial::fromPKC($aa)->toASN1()->withAppended(Integer::create(1));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('IssuerSerial has an unexpected element at index 2.');
        IssuerSerial::fromASN1($issuerSerial);
    }

    #[Test]
    public function anIssuerSerialWithItsUniqueIDStillDecodes(): void
    {
        [, $aa] = self::chain();
        $issuerSerial = IssuerSerial::fromPKC($aa)->toASN1()->withAppended(
            UniqueIdentifier::fromString('uid')->toASN1()
        );

        static::assertTrue(IssuerSerial::fromASN1($issuerSerial)->hasIssuerUID());
    }

    #[Test]
    public function aRepeatedRoleNameIsRefused(): void
    {
        $twice = Sequence::create(
            ExplicitlyTaggedType::create(1, UniformResourceIdentifier::create('urn:user')->toASN1()),
            ExplicitlyTaggedType::create(1, UniformResourceIdentifier::create('urn:admin')->toASN1())
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('RoleSyntax has an unexpected element at index 1.');
        RoleAttributeValue::fromASN1($twice->asUnspecified());
    }

    #[Test]
    public function aRoleWithoutRoleNameIsRefused(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('RoleSyntax has no roleName.');
        RoleAttributeValue::fromASN1(Sequence::create()->asUnspecified());
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }

    private static function validate(AttributeCertificate $ac, string $verifier): AttributeCertificate
    {
        [$root, $aa, $holder] = self::chain();
        $config = ACValidationConfig::create(
            CertificationPath::create($root, $holder),
            CertificationPath::create($root, $aa)
        )
            ->withPathValidationConfig(
                PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3)->withTrustAnchor($root)
            )
            ->withEvaluationTime(new DateTimeImmutable('2026-01-01'))
            ->withTargets(TargetName::create(DNSName::create($verifier)));

        return ACValidator::create($ac, $config)->validate();
    }

    private static function acinfo(): AttributeCertificateInfo
    {
        [, $aa, $holder] = self::chain();

        return AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($holder)),
            AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                TargetInformationExtension::fromTargets(TargetName::create(DNSName::create('a.example.com')))
            );
    }

    /**
     * Sign the acinfo over exactly the bytes produced, after the given change of its elements.
     *
     * @param null|callable(Element[]): Element[] $tweak
     */
    private static function signed(AttributeCertificateInfo $acinfo, ?callable $tweak = null): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $elements = [];
        foreach ($acinfo->withSignature($algorithm)->toASN1()->elements() as $element) {
            $elements[] = $element->asElement();
        }
        if ($tweak !== null) {
            $elements = $tweak($elements);
        }
        $signed = Sequence::create(...$elements);
        $signature = Crypto::getDefault()->sign($signed->toDER(), self::$aaKey, $algorithm);

        return Sequence::create($signed, $algorithm->toASN1(), $signature->bitString())->toDER();
    }

    /**
     * @return array{Certificate, Certificate, Certificate}
     */
    private static function chain(): array
    {
        $root = self::certificate('cn=Root', self::$caKey, null, self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
        $aa = self::certificate('cn=AA', self::$aaKey, 'cn=Root', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
        ));
        $holder = self::certificate('cn=Holder', self::$holderKey, 'cn=Root', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false)
        ));

        return [$root, $aa, $holder];
    }

    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        ?string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer ?? $subject),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->withExtensions($extensions);

        return $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
    }
}
