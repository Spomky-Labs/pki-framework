<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\OneAsymmetricKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Attribute;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\UnknownAttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\CRLDistributionPointsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectDirectoryAttributesExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationRequest\Attributes as RequestAttributes;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;
use function sprintf;
use UnexpectedValueException;

/**
 * DER puts the elements of a SET OF in ascending order of their encodings, but an RDN, the attributes of a
 * certification request and the values of an attribute were accepted in any order. They are still read as they come,
 * with a deprecation notice naming the structure, and will be refused in 2.0.0. The library sorts them when it
 * encodes, so its own output stays silent. A private key may be BER encoded and is not checked.
 *
 * @internal
 */
final class SetOfOrderTest extends TestCase
{
    private const RDN = 'attributes in a relative distinguished name';

    #[Test]
    public function aSetOfIsNotCheckedByTheASN1Decoder(): void
    {
        [$set, $notices] = self::decode(static fn (): Set => Set::fromDER(hex2bin('3106020102020101')));

        static::assertSame(2, $set->at(0)->asInteger()->intNumber());
        static::assertSame([], $notices);
    }

    #[Test]
    public function anUnsortedRdnIsDeprecated(): void
    {
        $der = self::singleRdn(self::cn('b'), self::cn('a'));

        [$name, $notices] = self::decode(static fn (): Name => Name::fromASN1($der));

        static::assertSame('cn=b+cn=a', $name->toString());
        static::assertSame([self::notice(self::RDN)], $notices);
        static::assertSame(
            Sequence::create(Set::create(self::cn('a'), self::cn('b')))->toDER(),
            $name->toASN1()
                ->toDER()
        );
    }

    #[Test]
    public function eachUnsortedRdnRaisesItsOwnNotice(): void
    {
        $der = Sequence::create(
            Set::create(self::cn('b'), self::cn('a')),
            Set::create(self::cn('c')),
            Set::create(self::ou('x'), self::cn('d'))
        );

        [, $notices] = self::decode(static fn (): Name => Name::fromASN1($der));

        static::assertSame([self::notice(self::RDN), self::notice(self::RDN)], $notices);
    }

    #[Test]
    public function anRdnInReverseOrderRaisesASingleNotice(): void
    {
        $der = self::singleRdn(self::cn('c'), self::cn('b'), self::cn('a'));

        [, $notices] = self::decode(static fn (): Name => Name::fromASN1($der));

        static::assertSame([self::notice(self::RDN)], $notices);
    }

    #[Test]
    public function aSortedRdnIsSilent(): void
    {
        $der = self::singleRdn(self::cn('a'), self::cn('b'));

        [$name, $notices] = self::decode(static fn (): Name => Name::fromASN1($der));

        static::assertSame('cn=a+cn=b', $name->toString());
        static::assertSame([], $notices);
    }

    #[Test]
    public function equalAttributesInAnRdnAreSilent(): void
    {
        $der = self::singleRdn(self::cn('a'), self::cn('a'));

        [, $notices] = self::decode(static fn (): Name => Name::fromASN1($der));

        static::assertSame([], $notices);
    }

    #[Test]
    public function anRdnEncodedByTheLibraryIsSilent(): void
    {
        $der = Name::fromString('ou=x+cn=b+cn=a,o=y')->toASN1()->toDER();

        [, $notices] = self::decode(static fn (): Name => Name::fromASN1(Sequence::fromDER($der)));

        static::assertSame([], $notices);
    }

    #[Test]
    public function aMalformedUnsortedRdnIsStillRefusedWithoutNotice(): void
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            Name::fromASN1(self::singleRdn(self::cn('b'), Integer::create(1)));
            static::fail('The RDN was accepted.');
        } catch (UnexpectedValueException) {
            static::assertSame([], $notices);
        } finally {
            restore_error_handler();
        }
    }

    #[Test]
    public function aSignedCertificateWithAnUnsortedRdnIsDeprecated(): void
    {
        $subject = self::singleRdn(self::cn('b'), self::cn('a'));

        [$cert, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER(self::certificate($subject)));

        static::assertSame('cn=b+cn=a', $cert->tbsCertificate()->subject()->toString());
        static::assertSame([self::notice(self::RDN)], $notices);
    }

    #[Test]
    public function anUnsortedRdnInADistributionPointNameIsDeprecated(): void
    {
        $value = Sequence::create(
            Sequence::create(ExplicitlyTaggedType::create(0, ImplicitlyTaggedType::create(
                1,
                Set::create(self::cn('b'), self::cn('a'))
            )))
        );

        [$ext, $notices] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.31', $value)));

        static::assertInstanceOf(CRLDistributionPointsExtension::class, $ext);
        static::assertSame('cn=b+cn=a', $ext->distributionPoints()[0]->relativeName()->rdn()->toString());
        static::assertSame([self::notice(self::RDN)], $notices);
    }

    #[Test]
    public function unsortedValuesInTheSubjectDirectoryAttributesAreDeprecated(): void
    {
        $value = Sequence::create(
            self::encodedAttribute('2.5.4.20', PrintableString::create('2'), PrintableString::create('1'))
        );

        [$ext, $notices] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.9', $value)));

        static::assertInstanceOf(SubjectDirectoryAttributesExtension::class, $ext);
        static::assertCount(2, $ext->firstOf('2.5.4.20'));
        static::assertSame(
            [self::notice('values of attribute 2.5.4.20 in the subjectDirectoryAttributes extension')],
            $notices
        );
    }

    #[Test]
    public function sortedValuesInTheSubjectDirectoryAttributesAreSilent(): void
    {
        $value = Sequence::create(
            self::encodedAttribute('2.5.4.20', PrintableString::create('1'), PrintableString::create('2'))
        );

        [, $notices] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.9', $value)));

        static::assertSame([], $notices);
    }

    #[Test]
    public function unsortedAttributesInASignedCertificationRequestAreDeprecated(): void
    {
        $attributes = Set::create(
            self::encodedAttribute('1.2.840.113549.1.9.7', UTF8String::create('secret')),
            self::encodedAttribute('1.2.840.113549.1.9.2', IA5String::create('name'))
        );

        [$csr, $notices] = self::decode(
            static fn (): CertificationRequest => CertificationRequest::fromDER(self::certificationRequest($attributes))
        );

        static::assertCount(2, $csr->certificationRequestInfo()->attributes());
        static::assertSame([self::notice('attributes in a certification request')], $notices);
    }

    #[Test]
    public function unsortedValuesInASignedCertificationRequestAreDeprecated(): void
    {
        $attributes = Set::create(
            self::encodedAttribute('1.2.840.113549.1.9.2', IA5String::create('b'), IA5String::create('a'))
        );

        [$csr, $notices] = self::decode(
            static fn (): CertificationRequest => CertificationRequest::fromDER(self::certificationRequest($attributes))
        );

        static::assertCount(
            2,
            $csr->certificationRequestInfo()
                ->attributes()
                ->firstOf('1.2.840.113549.1.9.2')
        );
        static::assertSame(
            [self::notice('values of attribute 1.2.840.113549.1.9.2 in a certification request')],
            $notices
        );
    }

    #[Test]
    public function aCertificationRequestEncodedByTheLibraryIsSilent(): void
    {
        $info = CertificationRequestInfo::create(Name::fromString('cn=b+cn=a'), self::key()->publicKeyInfo())
            ->withAttributes(RequestAttributes::create(
                self::unknownAttribute('1.2.840.113549.1.9.7', UTF8String::create('secret')),
                self::unknownAttribute('1.2.840.113549.1.9.2', IA5String::create('b'), IA5String::create('a'))
            ));
        $der = self::signed($info->toASN1(), self::key());

        [, $notices] = self::decode(static fn (): CertificationRequest => CertificationRequest::fromDER($der));

        static::assertSame([], $notices);
    }

    #[Test]
    public function unsortedValuesInASignedAttributeCertificateAreDeprecated(): void
    {
        $info = self::attributeCertificateInfo()->toASN1();
        $info = $info->withReplaced(
            6,
            Sequence::create(self::encodedAttribute('1.2.3.4', IA5String::create('b'), IA5String::create('a')))
        );

        [$ac, $notices] = self::decode(
            static fn (): AttributeCertificate => AttributeCertificate::fromDER(self::signed($info, self::key()))
        );

        static::assertCount(2, $ac->acinfo()->attributes()->firstOf('1.2.3.4'));
        static::assertSame([self::notice('values of attribute 1.2.3.4 in an attribute certificate')], $notices);
    }

    #[Test]
    public function anAttributeCertificateEncodedByTheLibraryIsSilent(): void
    {
        $info = self::attributeCertificateInfo()->withAttributes(Attributes::create(
            self::unknownAttribute('1.2.3.4', IA5String::create('b'), IA5String::create('a'))
        ));
        $der = self::signed($info->toASN1(), self::key());

        [, $notices] = self::decode(static fn (): AttributeCertificate => AttributeCertificate::fromDER($der));

        static::assertSame([], $notices);
    }

    #[Test]
    public function aPrivateKeyMayHoldUnsortedAttributes(): void
    {
        $key = self::key()->toASN1();
        $der = Sequence::create(
            $key->at(0)->asElement(),
            $key->at(1)->asElement(),
            $key->at(2)->asElement(),
            ImplicitlyTaggedType::create(0, Set::create(
                self::encodedAttribute('1.2.840.113549.1.9.20', IA5String::create('b'), IA5String::create('a')),
                self::encodedAttribute('1.2.840.113549.1.9.2', IA5String::create('name'))
            ))
        )->toDER();

        [$key, $notices] = self::decode(static fn (): OneAsymmetricKey => OneAsymmetricKey::fromDER($der));

        static::assertCount(2, $key->attributes());
        static::assertSame([], $notices);
    }

    /**
     * Run the decoding, collecting the deprecation notices it raises.
     *
     * @template T
     *
     * @param callable(): T $decode
     *
     * @return array{T, list<string>}
     */
    private static function decode(callable $decode): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $decode();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function notice(string $elements): string
    {
        return sprintf(
            'Unsorted %s are deprecated and will be refused in 2.0.0. They must be in ascending order of their '
            . 'encodings.',
            $elements
        );
    }

    private static function cn(string $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create('2.5.4.3'), UTF8String::create($value));
    }

    private static function ou(string $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create('2.5.4.11'), UTF8String::create($value));
    }

    /**
     * A name of a single RDN holding the given attributes in the given order.
     */
    private static function singleRdn(Element ...$attributes): Sequence
    {
        return Sequence::create(Set::create(...$attributes));
    }

    /**
     * An Attribute holding the given values in the given order.
     */
    private static function encodedAttribute(string $oid, Element ...$values): Sequence
    {
        return Sequence::create(ObjectIdentifier::create($oid), Set::create(...$values));
    }

    private static function unknownAttribute(string $oid, Element ...$values): Attribute
    {
        return Attribute::create(
            AttributeType::create($oid),
            ...array_map(static fn (Element $value): UnknownAttributeValue => UnknownAttributeValue::create($oid, $value), $values)
        );
    }

    private static function extension(string $oid, Element $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create($oid), OctetString::create($value->toDER()));
    }

    private static function key(): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem'))->privateKeyInfo();
    }

    /**
     * A certificate whose subject is the given name as it is, signed over exactly the bytes produced.
     */
    private static function certificate(Sequence $name): string
    {
        $key = self::key();
        $tbs = TBSCertificate::create(
            Name::fromString('cn=a'),
            $key->publicKeyInfo(),
            Name::fromString('cn=a'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->withSignature(SHA256WithRSAEncryptionAlgorithmIdentifier::create())
            ->withVersion(TBSCertificate::VERSION_3)
            ->toASN1();

        return self::signed($tbs->withReplaced(5, $name), $key);
    }

    /**
     * A certification request carrying the given attributes as they are, signed by the requester's own key.
     */
    private static function certificationRequest(Set $attributes): string
    {
        $key = self::key();
        $info = Sequence::create(
            Integer::create(0),
            Name::fromString('cn=a')->toASN1(),
            $key->publicKeyInfo()
                ->toASN1(),
            ImplicitlyTaggedType::create(0, $attributes)
        );

        return self::signed($info, $key);
    }

    private static function attributeCertificateInfo(): AttributeCertificateInfo
    {
        return AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::create(GeneralNames::create(DirectoryName::fromDNString('cn=ca')), '42')),
            AttCertIssuer::fromName(Name::fromString('cn=aa')),
            AttCertValidityPeriod::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::create(UniformResourceIdentifier::create('urn:admin')))
        )
            ->withSignature(SHA256WithRSAEncryptionAlgorithmIdentifier::create())
            ->withSerialNumber(1);
    }

    private static function signed(Element $content, PrivateKeyInfo $key): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $signature = Crypto::getDefault()->sign($content->toDER(), $key, $algorithm);

        return Sequence::create($content, $algorithm->toASN1(), $signature->bitString())->toDER();
    }
}
