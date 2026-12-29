<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use const E_USER_DEPRECATED;
use Iterator;
use OutOfBoundsException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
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
 * without an extension marker, but their decoders read the first two elements and ignore the rest, so a key, a name
 * component or a certification request attribute can carry an element nobody sees. Such a SEQUENCE is still read
 * that way, with a deprecation notice naming the structure, and will be refused in 2.0.0.
 *
 * @internal
 */
final class TrailingSequenceElementTest extends TestCase
{
    private static ?PrivateKeyInfo $key = null;

    /**
     * @return Iterator<string, array{class-string, string, Sequence, Sequence}>
     */
    public static function trailingProvider(): Iterator
    {
        $spki = self::spki();
        $rsa = self::rsaPublicKey();
        $atv = self::commonName('a.example');
        $attribute = self::extensionRequest('a.example');
        yield 'SubjectPublicKeyInfo + NULL' => [
            PublicKeyInfo::class,
            self::notice('A SubjectPublicKeyInfo', 3),
            Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create()),
            $spki,
        ];
        yield 'SubjectPublicKeyInfo + BIT STRING' => [
            PublicKeyInfo::class,
            self::notice('A SubjectPublicKeyInfo', 3),
            Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), $spki->at(1)->asElement()),
            $spki,
        ];
        yield 'RSAPublicKey + INTEGER' => [
            RSAPublicKey::class,
            self::notice('An RSAPublicKey', 3),
            self::rsaPublicKey(Integer::create(1)),
            $rsa,
        ];
        yield 'RSAPublicKey + 2 INTEGERs' => [
            RSAPublicKey::class,
            self::notice('An RSAPublicKey', 4),
            self::rsaPublicKey(Integer::create(1), Integer::create(2)),
            $rsa,
        ];
        yield 'AttributeTypeAndValue + value' => [
            AttributeTypeAndValue::class,
            self::notice('An AttributeTypeAndValue', 3),
            self::commonName('a.example', 'b.example'),
            $atv,
        ];
        yield 'Attribute + SET' => [
            Attribute::class,
            self::notice('An Attribute', 3),
            self::extensionRequest('a.example', 'b.example'),
            $attribute,
        ];
    }

    /**
     * @param class-string<PublicKeyInfo|RSAPublicKey|AttributeTypeAndValue|Attribute> $class
     */
    #[Test]
    #[DataProvider('trailingProvider')]
    public function aTrailingElementIsDeprecated(string $class, string $notice, Sequence $seq, Sequence $read): void
    {
        [$decoded, $notices] = self::decode(static fn () => $class::fromASN1($seq));

        static::assertSame([$notice], $notices);
        static::assertSame($read->toDER(), $decoded->toASN1()->toDER());
    }

    /**
     * @return Iterator<string, array{class-string, Sequence}>
     */
    public static function controlProvider(): Iterator
    {
        yield 'SubjectPublicKeyInfo' => [PublicKeyInfo::class, self::spki()];
        yield 'RSAPublicKey' => [RSAPublicKey::class, self::rsaPublicKey()];
        yield 'AttributeTypeAndValue' => [AttributeTypeAndValue::class, self::commonName('a.example')];
        yield 'Attribute' => [Attribute::class, self::extensionRequest('a.example')];
        yield 'Attribute with two values' => [
            Attribute::class,
            Sequence::create(
                ObjectIdentifier::create('2.5.4.3'),
                Set::create(UTF8String::create('a.example'), UTF8String::create('b.example'))
            ),
        ];
    }

    /**
     * @param class-string<PublicKeyInfo|RSAPublicKey|AttributeTypeAndValue|Attribute> $class
     */
    #[Test]
    #[DataProvider('controlProvider')]
    public function twoElementsAreReadSilently(string $class, Sequence $seq): void
    {
        [$decoded, $notices] = self::decode(static fn () => $class::fromASN1($seq));

        static::assertSame([], $notices);
        static::assertSame($seq->toDER(), $decoded->toASN1()->toDER());
    }

    /**
     * @return Iterator<string, array{class-string, Sequence}>
     */
    public static function missingProvider(): Iterator
    {
        yield 'SubjectPublicKeyInfo' => [PublicKeyInfo::class, Sequence::create(self::spki()->at(0)->asElement())];
        yield 'RSAPublicKey' => [RSAPublicKey::class, Sequence::create(Integer::create(65537))];
        yield 'AttributeTypeAndValue' => [
            AttributeTypeAndValue::class,
            Sequence::create(ObjectIdentifier::create('2.5.4.3')),
        ];
        yield 'Attribute' => [Attribute::class, Sequence::create(ObjectIdentifier::create(ExtensionRequestValue::OID))];
    }

    /**
     * @param class-string<PublicKeyInfo|RSAPublicKey|AttributeTypeAndValue|Attribute> $class
     */
    #[Test]
    #[DataProvider('missingProvider')]
    public function aMissingElementIsStillRefused(string $class, Sequence $seq): void
    {
        $this->expectException(OutOfBoundsException::class);
        $class::fromASN1($seq);
    }

    #[Test]
    public function aPublicKeyBlockWithATrailingElementIsDeprecated(): void
    {
        $spki = self::spki();
        $pem = PEM::create(
            PEM::TYPE_PUBLIC_KEY,
            Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create())->toDER()
        );

        [$key, $notices] = self::decode(static fn (): RSAPublicKey => RSAPublicKey::fromPEM($pem));

        static::assertSame([self::notice('A SubjectPublicKeyInfo', 3)], $notices);
        static::assertSame(self::rsaPublicKey()->toDER(), $key->toDER());
    }

    #[Test]
    public function anRsaPublicKeyBlockWithAThirdIntegerIsDeprecated(): void
    {
        $pem = PEM::create(PEM::TYPE_RSA_PUBLIC_KEY, self::rsaPublicKey(Integer::create(1))->toDER());

        [$info, $notices] = self::decode(static fn (): PublicKeyInfo => PublicKeyInfo::fromPEM($pem));

        static::assertSame([self::notice('An RSAPublicKey', 3)], $notices);
        static::assertSame(self::spki()->toDER(), $info->toDER());
    }

    #[Test]
    public function theKeyOfASubjectPublicKeyInfoWithAThirdIntegerIsDeprecated(): void
    {
        $der = self::spki(self::rsaPublicKey(Integer::create(1)))->toDER();

        [$info, $notices] = self::decode(static fn (): PublicKeyInfo => PublicKeyInfo::fromDER($der));
        static::assertSame([], $notices);
        static::assertSame($der, $info->toDER());

        [$key, $notices] = self::decode(static fn () => $info->publicKey());
        static::assertSame([self::notice('An RSAPublicKey', 3)], $notices);
        static::assertSame(self::rsaPublicKey()->toDER(), $key->toDER());
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function certificationRequestProvider(): Iterator
    {
        $spki = self::spki();
        yield 'AttributeTypeAndValue + value' => [
            self::certificationRequest(subject: self::rdnSequence(self::commonName('a.example', 'b.example'))),
            self::notice('An AttributeTypeAndValue', 3),
        ];
        yield 'Attribute + SET' => [
            self::certificationRequest(attribute: self::extensionRequest('a.example', 'b.example')),
            self::notice('An Attribute', 3),
        ];
        yield 'SubjectPublicKeyInfo + NULL' => [
            self::certificationRequest(
                spki: Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create())
            ),
            self::notice('A SubjectPublicKeyInfo', 3),
        ];
    }

    #[Test]
    #[DataProvider('certificationRequestProvider')]
    public function aCertificationRequestSignedByItsRequesterIsDeprecated(string $der, string $notice): void
    {
        [$csr, $notices] = self::decode(static fn (): CertificationRequest => CertificationRequest::fromDER($der));

        static::assertSame([$notice], $notices);
        static::assertTrue($csr->verify());
        self::assertRequestReadAsTheControl($csr);
    }

    #[Test]
    public function theKeyOfACertificationRequestWithAThirdIntegerIsDeprecated(): void
    {
        [$csr, $notices] = self::decode(
            static fn (): CertificationRequest => CertificationRequest::fromDER(
                self::certificationRequest(spki: self::spki(self::rsaPublicKey(Integer::create(1))))
            )
        );
        static::assertSame([], $notices);
        self::assertRequestReadAsTheControl($csr);

        [$key, $notices] = self::decode(
            static fn () => $csr->certificationRequestInfo()
                ->subjectPKInfo()
                ->publicKey()
        );
        static::assertSame([self::notice('An RSAPublicKey', 3)], $notices);
        static::assertSame(self::rsaPublicKey()->toDER(), $key->toDER());
    }

    #[Test]
    public function aCertificationRequestWithTwoElementsEverywhereIsSilent(): void
    {
        [$csr, $notices] = self::decode(static fn (): CertificationRequest => CertificationRequest::fromDER(self::certificationRequest()));

        static::assertSame([], $notices);
        static::assertTrue($csr->verify());
        self::assertRequestReadAsTheControl($csr);
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function certificateProvider(): Iterator
    {
        $spki = self::spki();
        yield 'subject AttributeTypeAndValue + value' => [
            self::certificate(subject: self::rdnSequence(self::commonName('a.example', 'b.example'))),
            self::notice('An AttributeTypeAndValue', 3),
        ];
        yield 'SubjectPublicKeyInfo + NULL' => [
            self::certificate(
                spki: Sequence::create($spki->at(0)->asElement(), $spki->at(1)->asElement(), NullType::create())
            ),
            self::notice('A SubjectPublicKeyInfo', 3),
        ];
    }

    #[Test]
    #[DataProvider('certificateProvider')]
    public function aSignedCertificateIsDeprecated(string $der, string $notice): void
    {
        [$cert, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER($der));

        static::assertSame([$notice], $notices);
        static::assertTrue($cert->verify(self::key()->publicKeyInfo()));
        static::assertSame('cn=a.example', $cert->tbsCertificate()->subject()->toString());
        static::assertSame($der, $cert->toDER());
    }

    #[Test]
    public function aCertificateWithTwoElementsEverywhereIsSilent(): void
    {
        [$cert, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER(self::certificate()));

        static::assertSame([], $notices);
        static::assertTrue($cert->verify(self::key()->publicKeyInfo()));
        static::assertSame('cn=a.example', $cert->tbsCertificate()->subject()->toString());
    }

    private static function assertRequestReadAsTheControl(CertificationRequest $csr): void
    {
        $info = $csr->certificationRequestInfo();
        static::assertSame('cn=a.example', $info->subject()->toString());
        $names = $info->attributes()
            ->extensionRequest()
            ->extensions()
            ->subjectAlternativeName()
            ->names();
        static::assertCount(1, $names);
        static::assertSame('a.example', $names->firstDNS());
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

    private static function notice(string $structure, int $count): string
    {
        return sprintf(
            '%s with %d elements is deprecated and will be refused in 2.0.0. Only the first 2 elements are read.',
            $structure,
            $count
        );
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
            ...array_map(static fn (string $name): Set => Set::create(self::extensions($name)), $dnsNames)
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
