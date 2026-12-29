<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use const E_USER_DEPRECATED;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA44AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA65AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA87AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\GenericAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use function sprintf;

/**
 * The parameters of an ML-DSA algorithm identifier must be absent. Before ML-DSA was supported, an identifier with
 * parameters was read as one of an unknown algorithm, so that a certificate a classical CA issued for such a key was
 * read and validated. It still is, with a deprecation notice, and the identifier is written back as it was read. It
 * will be refused in 2.0.0.
 *
 * @internal
 */
final class MLDSAAlgorithmIdentifierParametersTest extends TestCase
{
    /**
     * @return Iterator<string, array{string, string, Element}>
     */
    public static function provideParameters(): Iterator
    {
        yield 'NULL in ML-DSA-44' => [AlgorithmIdentifier::OID_ML_DSA_44, MLDSA44AlgorithmIdentifier::class, NullType::create()];
        yield 'NULL in ML-DSA-65' => [AlgorithmIdentifier::OID_ML_DSA_65, MLDSA65AlgorithmIdentifier::class, NullType::create()];
        yield 'OCTET STRING in ML-DSA-87' => [
            AlgorithmIdentifier::OID_ML_DSA_87,
            MLDSA87AlgorithmIdentifier::class,
            OctetString::create('context'),
        ];
    }

    #[Test]
    #[DataProvider('provideParameters')]
    public function parametersAreDeprecatedAndKept(string $oid, string $class, Element $params): void
    {
        $seq = Sequence::create(ObjectIdentifier::create($oid), $params);

        [$algo, $notices] = self::decode(static fn (): AlgorithmIdentifier => AlgorithmIdentifier::fromASN1($seq));

        static::assertInstanceOf($class, $algo);
        static::assertSame($seq->toDER(), $algo->toASN1()->toDER());
        static::assertSame([self::notice($algo->name())], $notices);
    }

    #[Test]
    public function absentParametersRaiseNoNotice(): void
    {
        [$algo, $notices] = self::decode(
            static fn (): AlgorithmIdentifier => AlgorithmIdentifier::fromASN1(Sequence::create(ObjectIdentifier::create(
                AlgorithmIdentifier::OID_ML_DSA_44
            )))
        );

        static::assertInstanceOf(MLDSA44AlgorithmIdentifier::class, $algo);
        static::assertSame([], $notices);
    }

    #[Test]
    public function aCertificateIssuedForSuchAKeyStillValidates(): void
    {
        $rootKey = PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ca-rsa.pem'))
            ->privateKeyInfo();
        $validity = Validity::fromStrings('now - 1 hour', 'now + 1 hour');
        $rootName = Name::fromString('cn=Classical Root');
        $root = TBSCertificate::create($rootName, $rootKey->publicKeyInfo(), $rootName, $validity)
            ->withSerialNumber('1')
            ->withAdditionalExtensions(BasicConstraintsExtension::create(true, true))
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $rootKey);
        $publicKey = PublicKeyInfo::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/rfc9881/ml-dsa-44-public.pem'));
        $withNull = PublicKeyInfo::create(
            GenericAlgorithmIdentifier::create(
                AlgorithmIdentifier::OID_ML_DSA_44,
                UnspecifiedType::create(NullType::create())
            ),
            $publicKey->publicKeyData()
        );
        $der = TBSCertificate::create(Name::fromString('cn=ML-DSA Leaf'), $withNull, $rootName, $validity)
            ->withSerialNumber('2')
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $rootKey)
            ->toDER();

        [$leaf, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER($der));
        $result = CertificationPath::create($root, $leaf)->validate(
            PathValidationConfig::create(new DateTimeImmutable(), 5)->withTrustAnchor($root)
        );

        static::assertSame([self::notice('id-ml-dsa-44')], $notices);
        static::assertSame($der, $leaf->toDER());
        static::assertSame($withNull->toDER(), $result->getPublicKeyInfo()->toDER());
        static::assertInstanceOf(BitString::class, $result->getPublicKeyInfo()->publicKeyData());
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

    private static function notice(string $name): string
    {
        return sprintf(
            'Parameters in the %s algorithm identifier are deprecated and will be refused in 2.0.0. They must be '
            . 'absent.',
            $name
        );
    }
}
