<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\UnknownAttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\StringPrep\Exception\StringPreparationException;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\AttributeCertificate\V2Form;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\Exception\ACValidationException;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidator;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use Throwable;
use UnexpectedValueException;

/**
 * A refused path is reported as a PathValidationException, and a refused attribute certificate as an
 * ACValidationException.
 *
 * An empty path escaped PathValidator as a LogicException. The attribute certificate validator escaped with the
 * UnexpectedValueException of GeneralNames::firstOf() when a holder or issuer name held no directoryName, and with the
 * StringPreparationException of a name that cannot be compared. A subject emailAddress that is no rfc822Name escaped
 * as an UnexpectedValueException as soon as a name constraint was in force. Each failed closed, but a caller catching
 * the documented type caught nothing. The original exception is now the previous one.
 *
 * @internal
 */
final class ValidatorExceptionContractTest extends TestCase
{
    private const EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$caKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$caKey = null;
        self::$leafKey = null;
    }

    #[Test]
    public function aValidatorWithoutCertificatesIsRefusedAsAPathValidationException(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No certificates.');

        PathValidator::create(Crypto::getDefault(), self::pathConfig());
    }

    #[Test]
    public function anEmptyPathIsRefusedAsAPathValidationException(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('No certificates.');

        CertificationPath::create()->validate(self::pathConfig());
    }

    #[Test]
    public function anEmptyHolderPathIsRefusedAsAnACValidationException(): void
    {
        [, $aa, $holder] = self::acChain();
        $config = ACValidationConfig::create(CertificationPath::create(), CertificationPath::create($aa))
            ->withPathValidationConfig(self::pathConfig())
            ->withEvaluationTime(new DateTimeImmutable('2026-01-01'));

        $e = self::failure(static fn (): AttributeCertificate => ACValidator::create(
            self::attributeCertificate(Holder::create(IssuerSerial::fromPKC($holder))),
            $config
        )->validate());

        static::assertInstanceOf(ACValidationException::class, $e);
        static::assertInstanceOf(PathValidationException::class, $e->getPrevious());
    }

    /**
     * @return iterable<string, array{callable(Certificate, Certificate): array{Holder, AttCertIssuer}, class-string<Throwable>}>
     */
    public static function namesThatCannotBeMatched(): iterable
    {
        yield 'holder entityName holding an rfc822Name only' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(null, GeneralNames::create(RFC822Name::create('holder@example.com'))),
                AttCertIssuer::fromPKC($aa),
            ],
            UnexpectedValueException::class,
        ];
        yield 'holder baseCertificateID whose issuer is a dNSName only' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(IssuerSerial::create(GeneralNames::create(DNSName::create('root.example')), '3')),
                AttCertIssuer::fromPKC($aa),
            ],
            UnexpectedValueException::class,
        ];
        yield 'issuer v2Form issuerName holding a dNSName only' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(IssuerSerial::fromPKC($holder)),
                V2Form::create(GeneralNames::create(DNSName::create('aa.example'))),
            ],
            UnexpectedValueException::class,
        ];
        yield 'holder entityName DN with a prohibited character' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(null, GeneralNames::create(DirectoryName::fromDNString("cn=Holder\u{E000}"))),
                AttCertIssuer::fromPKC($aa),
            ],
            StringPreparationException::class,
        ];
        yield 'holder baseCertificateID issuer DN with a prohibited character' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(
                    IssuerSerial::create(GeneralNames::create(DirectoryName::fromDNString("cn=Root\u{E000}")), '3')
                ),
                AttCertIssuer::fromPKC($aa),
            ],
            StringPreparationException::class,
        ];
        yield 'issuer v2Form issuerName DN with a prohibited character' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(IssuerSerial::fromPKC($holder)),
                AttCertIssuer::fromName(Name::fromString("cn=AA\u{E000}")),
            ],
            StringPreparationException::class,
        ];
    }

    /**
     * @param callable(Certificate, Certificate): array{Holder, AttCertIssuer} $names
     * @param class-string<Throwable> $previous
     */
    #[Test]
    #[DataProvider('namesThatCannotBeMatched')]
    public function aNameThatCannotBeMatchedIsRefusedAsAnACValidationException(
        callable $names,
        string $previous
    ): void {
        [, $aa, $holder] = self::acChain();
        [$holderName, $issuerName] = $names($aa, $holder);

        $e = self::failure(
            static fn (): AttributeCertificate => self::validateAC(self::attributeCertificate($holderName, $issuerName))
        );

        static::assertInstanceOf(ACValidationException::class, $e);
        static::assertInstanceOf($previous, $e->getPrevious());
    }

    /**
     * @return iterable<string, array{callable(Certificate, Certificate): array{Holder, AttCertIssuer}}>
     */
    public static function namesThatMatch(): iterable
    {
        yield 'holder baseCertificateID' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(IssuerSerial::fromPKC($holder)),
                AttCertIssuer::fromPKC($aa),
            ],
        ];
        yield 'holder entityName DN' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(null, GeneralNames::create(DirectoryName::fromDNString('cn=Holder'))),
                AttCertIssuer::fromPKC($aa),
            ],
        ];
        yield 'holder entityName with an rfc822Name before the DN' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(null, GeneralNames::create(
                    RFC822Name::create('holder@example.com'),
                    DirectoryName::fromDNString('cn=Holder')
                )),
                AttCertIssuer::fromPKC($aa),
            ],
        ];
        yield 'issuer v2Form with a dNSName before the DN' => [
            static fn (Certificate $aa, Certificate $holder): array => [
                Holder::create(IssuerSerial::fromPKC($holder)),
                V2Form::create(GeneralNames::create(
                    DNSName::create('aa.example'),
                    DirectoryName::fromDNString('cn=AA')
                )),
            ],
        ];
    }

    /**
     * @param callable(Certificate, Certificate): array{Holder, AttCertIssuer} $names
     */
    #[Test]
    #[DataProvider('namesThatMatch')]
    public function aNameThatMatchesStillValidates(callable $names): void
    {
        [, $aa, $holder] = self::acChain();
        [$holderName, $issuerName] = $names($aa, $holder);

        static::assertInstanceOf(
            AttributeCertificate::class,
            self::validateAC(self::attributeCertificate($holderName, $issuerName))
        );
    }

    /**
     * @return iterable<string, array{GeneralName, Element}>
     */
    public static function emailAddressesThatAreNoRFC822Name(): iterable
    {
        $lineFeed = IA5String::create("alice\n@good.example");
        $bmp = BMPString::create(mb_convert_encoding('alice@good.example', 'UTF-16BE', 'UTF-8'));
        yield 'a line feed, under an rfc822Name constraint' => [RFC822Name::create('good.example'), $lineFeed];
        yield 'a BMPString, under an rfc822Name constraint' => [RFC822Name::create('good.example'), $bmp];
        yield 'a line feed, under a dNSName constraint only' => [DNSName::create('good.example'), $lineFeed];
        yield 'a BMPString, under a dNSName constraint only' => [DNSName::create('good.example'), $bmp];
    }

    #[Test]
    #[DataProvider('emailAddressesThatAreNoRFC822Name')]
    public function aSubjectEmailAddressThatIsNoRFC822NameIsRefusedAsAPathValidationException(
        GeneralName $permitted,
        Element $address
    ): void {
        $e = self::failure(static fn (): PathValidationResult => self::validateEmailAddress($permitted, $address));

        static::assertInstanceOf(PathValidationException::class, $e);
        static::assertStringContainsString('emailAddress', $e->getMessage());
        static::assertInstanceOf(UnexpectedValueException::class, $e->getPrevious());
    }

    /**
     * @return iterable<string, array{null|GeneralName, Element}>
     */
    public static function emailAddressesThatStillValidate(): iterable
    {
        yield 'an IA5String within the constraint' => [
            RFC822Name::create('good.example'),
            IA5String::create('alice@good.example'),
        ];
        yield 'a UTF8String within the constraint' => [
            RFC822Name::create('good.example'),
            UTF8String::create('alice@good.example'),
        ];
        yield 'any address under a dNSName constraint only' => [
            DNSName::create('good.example'),
            IA5String::create('alice@evil.example'),
        ];
        yield 'a line feed, without name constraints' => [null, IA5String::create("alice\n@good.example")];
        yield 'a BMPString, without name constraints' => [
            null,
            BMPString::create(mb_convert_encoding('alice@good.example', 'UTF-16BE', 'UTF-8')),
        ];
    }

    #[Test]
    #[DataProvider('emailAddressesThatStillValidate')]
    public function aSubjectEmailAddressStillValidates(?GeneralName $permitted, Element $address): void
    {
        static::assertInstanceOf(PathValidationResult::class, self::validateEmailAddress($permitted, $address));
    }

    #[Test]
    public function aSubjectEmailAddressOutsideTheConstraintIsStillRefused(): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'alice@evil.example' is not within the permitted subtrees.");

        self::validateEmailAddress(RFC822Name::create('good.example'), IA5String::create('alice@evil.example'));
    }

    private static function failure(callable $validate): Throwable
    {
        try {
            $validate();
        } catch (Throwable $e) {
            return $e;
        }
        static::fail('The validation was expected to fail.');
    }

    private static function validateEmailAddress(?GeneralName $permitted, Element $address): PathValidationResult
    {
        $root = self::root();
        $extensions = [
            BasicConstraintsExtension::create(true, true, 0),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
        ];
        if ($permitted !== null) {
            $extensions[] = NameConstraintsExtension::create(
                true,
                GeneralSubtrees::create(GeneralSubtree::create($permitted))
            );
        }
        $ca = self::certificate(
            Name::fromString('cn=Sub CA'),
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            Extensions::create(...$extensions)
        );
        $subject = Name::create(
            ...Name::fromString('cn=Leaf')->all(),
            ...[RDN::create(AttributeTypeAndValue::create(
                AttributeType::create(self::EMAIL_ADDRESS),
                UnknownAttributeValue::create(self::EMAIL_ADDRESS, $address)
            ))]
        );
        $leaf = self::certificate($subject, self::$leafKey, 'cn=Sub CA', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false)
        ));

        return CertificationPath::create($ca, $leaf)->validate(self::pathConfig($root));
    }

    private static function validateAC(AttributeCertificate $ac): AttributeCertificate
    {
        [$root, $aa, $holder] = self::acChain();
        $config = ACValidationConfig::create(CertificationPath::create($holder), CertificationPath::create($aa))
            ->withPathValidationConfig(self::pathConfig($root))
            ->withEvaluationTime(new DateTimeImmutable('2026-01-01'));

        return ACValidator::create($ac, $config)->validate();
    }

    private static function attributeCertificate(Holder $holder, ?AttCertIssuer $issuer = null): AttributeCertificate
    {
        [, $aa] = self::acChain();

        return AttributeCertificateInfo::create(
            $holder,
            $issuer ?? AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$caKey);
    }

    /**
     * @return array{Certificate, Certificate, Certificate}
     */
    private static function acChain(): array
    {
        $aa = self::certificate(Name::fromString('cn=AA'), self::$caKey, 'cn=Root', self::$rootKey, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
        ), 2);
        $holder = self::certificate(
            Name::fromString('cn=Holder'),
            self::$leafKey,
            'cn=Root',
            self::$rootKey,
            Extensions::create(BasicConstraintsExtension::create(true, false)),
            3
        );

        return [self::root(), $aa, $holder];
    }

    private static function root(): Certificate
    {
        return self::certificate(Name::fromString('cn=Root'), self::$rootKey, 'cn=Root', self::$rootKey, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
    }

    private static function pathConfig(?Certificate $root = null): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3)
            ->withTrustAnchor($root ?? self::root());
    }

    private static function certificate(
        Name $subject,
        PrivateKeyInfo $subjectKey,
        string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions,
        int $serial = 1
    ): Certificate {
        $certificate = TBSCertificate::create(
            $subject,
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber($serial)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);

        return Certificate::fromDER($certificate->toDER());
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
