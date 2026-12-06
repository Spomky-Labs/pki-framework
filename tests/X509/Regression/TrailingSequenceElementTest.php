<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPublicKey;
use SpomkyLabs\Pki\X501\ASN1\Attribute;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationRequest\Attribute\ExtensionRequestValue;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use function sprintf;

/**
 * SubjectPublicKeyInfo, RSAPublicKey, AttributeTypeAndValue and Attribute are SEQUENCEs of exactly two fields,
 * without an extension marker. Their decoders read the first two elements and ignored the rest, so a key or a name
 * component carried an element nobody could see. They now refuse any other number of elements.
 *
 * @internal
 */
final class TrailingSequenceElementTest extends TestCase
{
    private static ?PrivateKeyInfo $key = null;

    /**
     * @return Iterator<string, array{string, string, Sequence}>
     */
    public static function trailingProvider(): Iterator
    {
        $spki = self::spki();
        $atv = self::commonName('a.example');
        $attribute = self::extensionRequest('a.example');
        yield 'SubjectPublicKeyInfo + NULL' => [
            PublicKeyInfo::class,
            'SubjectPublicKeyInfo',
            Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create()),
        ];
        yield 'SubjectPublicKeyInfo + BIT STRING' => [
            PublicKeyInfo::class,
            'SubjectPublicKeyInfo',
            Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), $spki->at(1)->asElement()),
        ];
        yield 'RSAPublicKey + INTEGER' => [RSAPublicKey::class, 'RSAPublicKey', self::rsaPublicKey(Integer::create(1))];
        yield 'AttributeTypeAndValue + value' => [
            AttributeTypeAndValue::class,
            'AttributeTypeAndValue',
            Sequence::create($atv->at(0)->asElement(), $atv->at(1)->asElement(), UTF8String::create('b.example')),
        ];
        yield 'Attribute + SET' => [
            Attribute::class,
            'Attribute',
            Sequence::create(
                $attribute->at(0)->asElement(),
                $attribute->at(1)->asElement(),
                Set::create(self::extensions('b.example'))
            ),
        ];
    }

    /**
     * @return Iterator<string, array{string, string, Sequence}>
     */
    public static function missingProvider(): Iterator
    {
        yield 'SubjectPublicKeyInfo' => [
            PublicKeyInfo::class,
            'SubjectPublicKeyInfo',
            Sequence::create(self::spki()->at(0)->asElement()),
        ];
        yield 'RSAPublicKey' => [RSAPublicKey::class, 'RSAPublicKey', Sequence::create(Integer::create(65537))];
        yield 'AttributeTypeAndValue' => [
            AttributeTypeAndValue::class,
            'AttributeTypeAndValue',
            Sequence::create(ObjectIdentifier::create('2.5.4.3')),
        ];
        yield 'Attribute' => [
            Attribute::class,
            'Attribute',
            Sequence::create(ObjectIdentifier::create(ExtensionRequestValue::OID)),
        ];
    }

    /**
     * @return Iterator<string, array{string, Sequence}>
     */
    public static function controlProvider(): Iterator
    {
        yield 'SubjectPublicKeyInfo' => [PublicKeyInfo::class, self::spki()];
        yield 'RSAPublicKey' => [RSAPublicKey::class, self::rsaPublicKey()];
        yield 'AttributeTypeAndValue' => [AttributeTypeAndValue::class, self::commonName('a.example')];
        yield 'Attribute' => [Attribute::class, self::extensionRequest('a.example')];
    }

    /**
     * @param class-string<PublicKeyInfo|RSAPublicKey|AttributeTypeAndValue|Attribute> $class
     */
    #[Test]
    #[DataProvider('trailingProvider')]
    public function aTrailingElementIsRefused(string $class, string $structure, Sequence $seq): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(self::refusal($structure, 3));
        $class::fromASN1($seq);
    }

    /**
     * @param class-string<PublicKeyInfo|RSAPublicKey|AttributeTypeAndValue|Attribute> $class
     */
    #[Test]
    #[DataProvider('missingProvider')]
    public function aMissingElementIsRefused(string $class, string $structure, Sequence $seq): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(self::refusal($structure, 1));
        $class::fromASN1($seq);
    }

    /**
     * @param class-string<PublicKeyInfo|RSAPublicKey|AttributeTypeAndValue|Attribute> $class
     */
    #[Test]
    #[DataProvider('controlProvider')]
    public function twoElementsAreRead(string $class, Sequence $seq): void
    {
        static::assertSame($seq->toDER(), $class::fromASN1($seq)->toASN1()->toDER());
    }

    #[Test]
    public function aPublicKeyBlockWithATrailingElementIsRefused(): void
    {
        $spki = self::spki();
        $pem = PEM::create(
            PEM::TYPE_PUBLIC_KEY,
            Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create())->toDER()
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(self::refusal('SubjectPublicKeyInfo', 3));
        RSAPublicKey::fromPEM($pem);
    }

    #[Test]
    public function anRsaPublicKeyBlockWithAThirdIntegerIsRefused(): void
    {
        $pem = PEM::create(PEM::TYPE_RSA_PUBLIC_KEY, self::rsaPublicKey(Integer::create(1))->toDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(self::refusal('RSAPublicKey', 3));
        PublicKeyInfo::fromPEM($pem);
    }

    #[Test]
    public function theKeyOfASubjectPublicKeyInfoWithAThirdIntegerIsRefused(): void
    {
        $info = PublicKeyInfo::fromDER(self::spki(self::rsaPublicKey(Integer::create(1)))->toDER());

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(self::refusal('RSAPublicKey', 3));
        $info->publicKey();
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function certificationRequestProvider(): Iterator
    {
        $spki = self::spki();
        yield 'AttributeTypeAndValue + value' => [
            self::certificationRequest(subject: self::rdnSequence(self::commonName('a.example', 'b.example'))),
            self::refusal('AttributeTypeAndValue', 3),
        ];
        yield 'Attribute + SET' => [
            self::certificationRequest(attribute: self::extensionRequest('a.example', 'b.example')),
            self::refusal('Attribute', 3),
        ];
        yield 'SubjectPublicKeyInfo + NULL' => [
            self::certificationRequest(
                spki: Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create())
            ),
            self::refusal('SubjectPublicKeyInfo', 3),
        ];
    }

    #[Test]
    #[DataProvider('certificationRequestProvider')]
    public function aCertificationRequestSignedByItsRequesterIsRefused(string $der, string $message): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage($message);
        CertificationRequest::fromDER($der);
    }

    #[Test]
    public function theKeyOfACertificationRequestWithAThirdIntegerIsRefused(): void
    {
        $csr = CertificationRequest::fromDER(
            self::certificationRequest(spki: self::spki(self::rsaPublicKey(Integer::create(1))))
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(self::refusal('RSAPublicKey', 3));
        $csr->certificationRequestInfo()
            ->subjectPKInfo()
            ->publicKey();
    }

    #[Test]
    public function aCertificationRequestWithTwoElementsEverywhereIsRead(): void
    {
        $csr = CertificationRequest::fromDER(self::certificationRequest());
        $info = $csr->certificationRequestInfo();

        static::assertTrue($csr->verify());
        static::assertSame('cn=a.example', $info->subject()->toString());
        static::assertSame(
            'a.example',
            $info->attributes()
                ->extensionRequest()
                ->extensions()
                ->subjectAlternativeName()
                ->names()
                ->firstDNS()
        );
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function certificateProvider(): Iterator
    {
        $spki = self::spki();
        yield 'subject AttributeTypeAndValue + value' => [
            self::certificate(subject: self::rdnSequence(self::commonName('a.example', 'b.example'))),
            self::refusal('AttributeTypeAndValue', 3),
        ];
        yield 'SubjectPublicKeyInfo + NULL' => [
            self::certificate(
                spki: Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create())
            ),
            self::refusal('SubjectPublicKeyInfo', 3),
        ];
    }

    #[Test]
    #[DataProvider('certificateProvider')]
    public function aSignedCertificateIsRefused(string $der, string $message): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage($message);
        Certificate::fromDER($der);
    }

    #[Test]
    public function aCertificateWithTwoElementsEverywhereIsRead(): void
    {
        $cert = Certificate::fromDER(self::certificate());

        static::assertTrue($cert->verify(self::key()->publicKeyInfo()));
        static::assertSame('cn=a.example', $cert->tbsCertificate()->subject()->toString());
    }

    private static function refusal(string $structure, int $count): string
    {
        return sprintf('%s must have 2 elements, got %d.', $structure, $count);
    }

    private static function key(): PrivateKeyInfo
    {
        return self::$key ??= PrivateKey::fromPEM(
            PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem')
        )->privateKeyInfo();
    }

    private static function rsaPublicKey(Element ...$extra): Sequence
    {
        $key = RSAPublicKey::fromDER(self::key()->publicKeyInfo()->publicKeyData()->string());

        return Sequence::create(
            Integer::create($key->modulus()),
            Integer::create($key->publicExponent()),
            ...$extra
        );
    }

    private static function spki(?Sequence $rsaPublicKey = null): Sequence
    {
        $info = self::key()->publicKeyInfo();
        if ($rsaPublicKey === null) {
            return $info->toASN1();
        }

        return Sequence::create($info->algorithmIdentifier()->toASN1(), BitString::create($rsaPublicKey->toDER()));
    }

    private static function commonName(string ...$values): Sequence
    {
        return Sequence::create(
            ObjectIdentifier::create('2.5.4.3'),
            ...array_map(UTF8String::create(...), $values)
        );
    }

    private static function rdnSequence(Sequence $atv): Sequence
    {
        return Sequence::create(Set::create($atv));
    }

    private static function extensions(string $dnsName): Sequence
    {
        return Extensions::create(
            SubjectAlternativeNameExtension::create(false, GeneralNames::create(DNSName::create($dnsName)))
        )->toASN1();
    }

    private static function extensionRequest(string ...$dnsNames): Sequence
    {
        return Sequence::create(
            ObjectIdentifier::create(ExtensionRequestValue::OID),
            ...array_map(static fn (string $name) => Set::create(self::extensions($name)), $dnsNames)
        );
    }

    /**
     * A certification request signed by the requester's own key, as any requester can do.
     */
    private static function certificationRequest(
        ?Sequence $subject = null,
        ?Sequence $spki = null,
        ?Sequence $attribute = null
    ): string {
        return self::signed(Sequence::create(
            Integer::create(0),
            $subject ?? self::rdnSequence(self::commonName('a.example')),
            $spki ?? self::spki(),
            ImplicitlyTaggedType::create(0, Set::create($attribute ?? self::extensionRequest('a.example')))
        ));
    }

    /**
     * A certificate signed over exactly the bytes produced, so that only the encoding of the field is at fault.
     */
    private static function certificate(?Sequence $subject = null, ?Sequence $spki = null): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();

        return self::signed(Sequence::create(
            ExplicitlyTaggedType::create(0, Integer::create(2)),
            Integer::create(1),
            $algorithm->toASN1(),
            Name::fromString('cn=issuer.example')->toASN1(),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')->toASN1(),
            $subject ?? self::rdnSequence(self::commonName('a.example')),
            $spki ?? self::spki()
        ));
    }

    private static function signed(Sequence $content): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $signature = Crypto::getDefault()->sign($content->toDER(), self::key(), $algorithm);

        return Sequence::create($content, $algorithm->toASN1(), $signature->bitString())->toDER();
    }
}
