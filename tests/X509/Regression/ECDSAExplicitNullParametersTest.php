<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use function implode;
use Iterator;
use function mb_strlen;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Length;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Structure;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA224AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA512AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECSignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidator;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use function substr_count;
use UnexpectedValueException;

/**
 * RFC 5758 section 3.2 requires ecdsa-with-SHA224, -SHA256, -SHA384 and -SHA512 to come without parameters, yet some
 * issuers write an explicit NULL there, in the signed part and in the copy that follows it: the FIDO2 attestation
 * certificates of Samsung Pass are signed that way. They were refused when parsed, so their signature could not even
 * be checked. The NULL is now read as absent parameters for these four identifiers only.
 *
 * @internal
 */
final class ECDSAExplicitNullParametersTest extends TestCase
{
    /**
     * The certificate of issue #142, as sent by the authenticator. Its issuer is not public, so only parsing is
     * checked; the chains below are signed at test time.
     */
    private const SAMSUNG_ATTESTATION = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIICYzCCAgigAwIBAgIJAM7X663QuzfvMAwGCCqGSM49BAMCBQAwgaYxHzAdBgNV
BAMTFlNhbXN1bmcgRWxlY3Ryb25pY3MgQ0ExHDAaBgNVBAoTE1NhbXN1bmcgRWxl
Y3Ryb25pY3MxFzAVBgNVBAsTDlNhbXN1bmcgTW9iaWxlMRMwEQYDVQQHEwpTdXdv
biBjaXR5MQswCQYDVQQGEwJLUjEqMCgGCgmSJomT8ixkAQEMGlNhbXN1bmdEZXZp
Y2VSb290Q0FLZXlfRUNDMB4XDTIzMTAxMzAxMTMzN1oXDTQzMTAwODAxMTMzN1ow
fzELMAkGA1UEBhMCS1IxHDAaBgNVBAoME1NhbXN1bmcgRWxlY3Ryb25pY3MxIjAg
BgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xLjAsBgNVBAMMJVNhbXN1
bmcgRWxlY3Ryb25pY3MgRklETzIgQXR0ZXN0YXRpb24wWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATReIol+WU0Ea1Vm8IPfcTH/B3gP9ID4KDebqTpme+XP3iLDJI0
TvwMcWIX3X80mTUW7DqgcV+EoEibGVA3459ho0MwQTAMBgNVHRMBAf8EAjAAMA4G
A1UdDwEB/wQEAwIGwDAhBgsrBgEEAYLlHAEBBAQSBBBTQU1TVU5HAAAAAAAAAAAA
MAwGCCqGSM49BAMCBQADRwAwRAIgWGl1Qhr6k4PR8c8D6LsNHMwOv+PNs8WYNY0D
O8gvRyYCIAykbyqZu06B/e88uYHu7hg/dNo0uTiWCrH06FNr2jed
-----END CERTIFICATE-----
PEM;

    /**
     * Index of the signature field in a version 3 tbsCertificate.
     */
    private const TBS_SIGNATURE_FIELD = 2;

    /**
     * Index of the signature field in an acinfo.
     */
    private const ACINFO_SIGNATURE_FIELD = 3;

    /**
     * @return Iterator<string, array{ECSignatureAlgorithmIdentifier}>
     */
    public static function sha2Provider(): Iterator
    {
        yield 'ecdsa-with-SHA224' => [ECDSAWithSHA224AlgorithmIdentifier::create()];
        yield 'ecdsa-with-SHA256' => [ECDSAWithSHA256AlgorithmIdentifier::create()];
        yield 'ecdsa-with-SHA384' => [ECDSAWithSHA384AlgorithmIdentifier::create()];
        yield 'ecdsa-with-SHA512' => [ECDSAWithSHA512AlgorithmIdentifier::create()];
    }

    #[Test]
    #[DataProvider('sha2Provider')]
    public function anExplicitNullIsReadAsAbsentParameters(ECSignatureAlgorithmIdentifier $expected): void
    {
        $oid = ObjectIdentifier::create($expected->oid());
        $algo = AlgorithmIdentifier::fromASN1(Sequence::fromDER(Sequence::create($oid, NullType::create())->toDER()));

        static::assertInstanceOf($expected::class, $algo);
        static::assertSame(Sequence::create($oid)->toDER(), $algo->toASN1()->toDER());
    }

    /**
     * @return Iterator<string, array{string, Element}>
     */
    public static function otherParametersProvider(): Iterator
    {
        foreach (self::sha2Provider() as $name => [$algo]) {
            $oid = $algo->oid();
            yield $name . ', INTEGER 0' => [$oid, Integer::create(0)];
            yield $name . ', named curve' => [$oid, ObjectIdentifier::create('1.2.840.10045.3.1.7')];
            yield $name . ', empty SEQUENCE' => [$oid, Sequence::create()];
            yield $name . ', empty OCTET STRING' => [$oid, OctetString::create('')];
            yield $name . ', [5] IMPLICIT NULL' => [$oid, ImplicitlyTaggedType::create(5, NullType::create())];
        }
    }

    #[Test]
    #[DataProvider('otherParametersProvider')]
    public function parametersOtherThanNullAreStillRefused(string $oid, Element $parameters): void
    {
        $seq = Sequence::fromDER(Sequence::create(ObjectIdentifier::create($oid), $parameters)->toDER());

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Parameters must be omitted.');
        AlgorithmIdentifier::fromASN1($seq);
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function malformedNullProvider(): Iterator
    {
        yield 'long form length' => ["\x05\x81\x00"];
        yield 'indefinite length' => ["\x05\x80\x00\x00"];
        yield 'one content octet' => ["\x05\x01\x00"];
        yield 'constructed' => ["\x25\x00"];
    }

    #[Test]
    #[DataProvider('malformedNullProvider')]
    public function onlyTheTwoOctetsOfANullAreANull(string $parameters): void
    {
        $this->expectException(DecodeException::class);
        Sequence::fromDER(self::algorithm(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, $parameters));
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function otherIdentifiersProvider(): Iterator
    {
        yield 'ecdsa-with-SHA1' => [AlgorithmIdentifier::OID_ECDSA_WITH_SHA1, 'Parameters must be omitted.'];
        yield 'id-ecPublicKey' => [
            AlgorithmIdentifier::OID_EC_PUBLIC_KEY,
            'OBJECT IDENTIFIER expected, got primitive NULL.',
        ];
        yield 'id-Ed25519' => [AlgorithmIdentifier::OID_ED25519, 'Parameters must be absent.'];
        yield 'id-Ed448' => [AlgorithmIdentifier::OID_ED448, 'Parameters must be absent.'];
        yield 'id-X25519' => [AlgorithmIdentifier::OID_X25519, 'Parameters must be absent.'];
    }

    #[Test]
    #[DataProvider('otherIdentifiersProvider')]
    public function aNullStaysRefusedWhereNoRuleIsRelaxed(string $oid, string $message): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage($message);
        AlgorithmIdentifier::fromASN1(Sequence::create(ObjectIdentifier::create($oid), NullType::create()));
    }

    #[Test]
    public function rsaPkcs1Sha1StillRequiresItsNull(): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('No parameters.');
        AlgorithmIdentifier::fromASN1(
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_SHA1_WITH_RSA_ENCRYPTION))
        );
    }

    #[Test]
    public function theSamsungAttestationCertificateIsParsed(): void
    {
        $pem = PEM::fromString(self::SAMSUNG_ATTESTATION);
        $withNull = self::algorithm(AlgorithmIdentifier::OID_ECDSA_WITH_SHA256, NullType::create()->toDER());
        static::assertSame(2, substr_count($pem->data(), $withNull));

        $cert = Certificate::fromPEM($pem);

        static::assertInstanceOf(ECDSAWithSHA256AlgorithmIdentifier::class, $cert->signatureAlgorithm());
        static::assertInstanceOf(ECDSAWithSHA256AlgorithmIdentifier::class, $cert->tbsCertificate()->signature());
        static::assertSame($pem->data(), $cert->toDER());
        static::assertSame($pem->data(), $cert->toASN1()->toDER());
    }

    #[Test]
    #[DataProvider('sha2Provider')]
    public function aChainSignedWithAnExplicitNullVerifiesAndValidates(ECSignatureAlgorithmIdentifier $algo): void
    {
        $null = NullType::create()->toDER();
        $rootDER = self::resign(self::rootDER($algo), self::TBS_SIGNATURE_FIELD, $algo, $null, $null);
        $leafDER = self::resign(self::leafDER($algo), self::TBS_SIGNATURE_FIELD, $algo, $null, $null);
        $withNull = self::algorithm($algo->oid(), $null);
        static::assertSame(2, substr_count($leafDER, $withNull));

        $root = Certificate::fromDER($rootDER);
        $leaf = Certificate::fromDER($leafDER);

        static::assertInstanceOf($algo::class, $leaf->signatureAlgorithm());
        static::assertTrue($root->verify($root->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertTrue($leaf->verify($root->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertSame($leafDER, $leaf->toDER());
        static::assertSame($leafDER, $leaf->toASN1()->toDER());
        static::assertTrue(Certificate::fromPEM($leaf->toPEM())->equals($leaf));
        static::assertSame(self::algorithm($algo->oid(), ''), $leaf->signatureAlgorithm()->toASN1()->toDER());

        $config = PathValidationConfig::create(new DateTimeImmutable('2030-01-01 00:00:00 UTC'), 3)
            ->withTrustAnchor($root)
            ->withAllowedSignatureAlgorithms(...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS);
        $result = PathValidator::create(Crypto::getDefault(), $config, $root, $leaf)->validate();

        static::assertTrue($result->certificate()->equals($leaf));
    }

    /**
     * The NULL is part of what the issuer signed, so the identifier read as without parameters must not be what the
     * signature is checked over.
     */
    #[Test]
    public function aSignatureOverTheNullDoesNotVerifyWithoutIt(): void
    {
        $algo = ECDSAWithSHA256AlgorithmIdentifier::create();
        $null = NullType::create()->toDER();
        $signed = self::resign(self::leafDER($algo), self::TBS_SIGNATURE_FIELD, $algo, $null, $null);
        $parts = Structure::explodeDER($signed);
        $fields = Structure::explodeDER($parts[0]);
        $fields[self::TBS_SIGNATURE_FIELD] = self::algorithm($algo->oid(), '');
        $der = self::sequence(self::sequence(...$fields), self::algorithm($algo->oid(), ''), $parts[2]);

        $cert = Certificate::fromDER($der);

        static::assertFalse($cert->verify(self::rootKey()->publicKeyInfo()));
    }

    /**
     * @return Iterator<string, array{null|string, null|string}>
     */
    public static function oneSidedNullProvider(): Iterator
    {
        $null = NullType::create()->toDER();
        yield 'signed only' => [$null, null];
        yield 'repeated only' => [null, $null];
    }

    /**
     * OpenSSL refuses these too: it compares both copies of the algorithm, parameters included, before it checks the
     * signature.
     */
    #[Test]
    #[DataProvider('oneSidedNullProvider')]
    public function theCertificateNullMustBeSignedAndRepeated(?string $signed, ?string $repeated): void
    {
        $algo = ECDSAWithSHA256AlgorithmIdentifier::create();
        $der = self::resign(self::leafDER($algo), self::TBS_SIGNATURE_FIELD, $algo, $signed, $repeated);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage(
            'Signature algorithm 1.2.840.10045.4.3.2 is not encoded as in the tbsCertificate.'
        );
        Certificate::fromDER($der);
    }

    #[Test]
    public function anAttributeCertificateSignedWithAnExplicitNullVerifies(): void
    {
        $algo = ECDSAWithSHA256AlgorithmIdentifier::create();
        $null = NullType::create()->toDER();
        $der = self::resign(self::acDER($algo), self::ACINFO_SIGNATURE_FIELD, $algo, $null, $null);

        $ac = AttributeCertificate::fromDER($der);

        static::assertInstanceOf(ECDSAWithSHA256AlgorithmIdentifier::class, $ac->signatureAlgorithm());
        static::assertTrue($ac->verify(self::rootKey()->publicKeyInfo()));
        static::assertSame($der, $ac->toDER());
    }

    #[Test]
    #[DataProvider('oneSidedNullProvider')]
    public function theAttributeCertificateNullMustBeSignedAndRepeated(?string $signed, ?string $repeated): void
    {
        $algo = ECDSAWithSHA256AlgorithmIdentifier::create();
        $der = self::resign(self::acDER($algo), self::ACINFO_SIGNATURE_FIELD, $algo, $signed, $repeated);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Signature algorithm 1.2.840.10045.4.3.2 is not encoded as in the acinfo.');
        AttributeCertificate::fromDER($der);
    }

    #[Test]
    public function aRequestSignedWithAnExplicitNullVerifies(): void
    {
        $algo = ECDSAWithSHA256AlgorithmIdentifier::create();
        $info = CertificationRequestInfo::create(Name::fromString('cn=Leaf'), self::leafKey()->publicKeyInfo())
            ->toASN1()
            ->toDER();
        $der = self::sequence(
            $info,
            self::algorithm($algo->oid(), NullType::create()->toDER()),
            Crypto::getDefault()->sign($info, self::leafKey(), $algo)->bitString()->toDER()
        );

        $csr = CertificationRequest::fromDER($der);

        static::assertInstanceOf(ECDSAWithSHA256AlgorithmIdentifier::class, $csr->signatureAlgorithm());
        static::assertTrue($csr->verify());
        static::assertSame($der, $csr->toDER());
    }

    private static function rootDER(ECSignatureAlgorithmIdentifier $algo): string
    {
        $name = Name::fromString('cn=Root');
        return TBSCertificate::create($name, self::rootKey()->publicKeyInfo(), $name, self::validity())
            ->withSerialNumber(1)
            ->withExtensions(Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            ))
            ->sign($algo, self::rootKey())
            ->toDER();
    }

    private static function leafDER(ECSignatureAlgorithmIdentifier $algo): string
    {
        return TBSCertificate::create(
            Name::fromString('cn=Leaf'),
            self::leafKey()->publicKeyInfo(),
            Name::fromString('cn=Root'),
            self::validity()
        )
            ->withSerialNumber(2)
            ->withExtensions(Extensions::create(
                KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
            ))
            ->sign($algo, self::rootKey())
            ->toDER();
    }

    private static function acDER(ECSignatureAlgorithmIdentifier $algo): string
    {
        $root = Certificate::fromDER(self::rootDER($algo));
        return AttributeCertificateInfo::create(
            Holder::fromPKC(Certificate::fromDER(self::leafDER($algo))),
            AttCertIssuer::fromPKC($root),
            AttCertValidityPeriod::fromStrings('2030-01-01', '2030-01-01 + 1 hour'),
            Attributes::create()
        )
            ->withSerialNumber(3)
            ->sign($algo, self::rootKey())
            ->toDER();
    }

    private static function validity(): Validity
    {
        return Validity::fromStrings('2024-01-01 00:00:00 UTC', '2044-01-01 00:00:00 UTC');
    }

    private static function rootKey(): PrivateKeyInfo
    {
        return PrivateKeyInfo::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-interm-ec.pem'));
    }

    private static function leafKey(): PrivateKeyInfo
    {
        return PrivateKeyInfo::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ec.pem'));
    }

    /**
     * Sign the signed part of a structure again with the root key, after giving its signature field and the algorithm
     * that follows it the parameters given, null to leave them out.
     */
    private static function resign(
        string $der,
        int $field,
        ECSignatureAlgorithmIdentifier $algo,
        ?string $signedParameters,
        ?string $repeatedParameters
    ): string {
        $fields = Structure::explodeDER(Structure::explodeDER($der)[0]);
        $fields[$field] = self::algorithm($algo->oid(), $signedParameters ?? '');
        $signed = self::sequence(...$fields);
        return self::sequence(
            $signed,
            self::algorithm($algo->oid(), $repeatedParameters ?? ''),
            Crypto::getDefault()->sign($signed, self::rootKey(), $algo)->bitString()->toDER()
        );
    }

    private static function algorithm(string $oid, string $parameters): string
    {
        return self::sequence(ObjectIdentifier::create($oid)->toDER(), $parameters);
    }

    private static function sequence(string ...$parts): string
    {
        $content = implode('', $parts);
        return "\x30" . Length::create(mb_strlen($content, '8bit'))->toDER() . $content;
    }
}
