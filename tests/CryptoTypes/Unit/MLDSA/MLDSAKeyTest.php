<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\MLDSA;

use Iterator;
use const OPENSSL_VERSION_NUMBER;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA44AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA65AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA87AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\GenericAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\Attribute\OneAsymmetricKeyAttributes;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\MLDSA\MLDSAPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\MLDSA\MLDSAPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\OneAsymmetricKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use function strlen;
use UnexpectedValueException;

/**
 * The keys are the examples of RFC 9881 appendix C, checked against OpenSSL 3.5 before they were adopted: the three
 * forms of each private key give the same key, which is the one of the public key file and of the certificate.
 *
 * @internal
 */
final class MLDSAKeyTest extends TestCase
{
    /**
     * @return Iterator<string, array{string}>
     */
    public static function provideParameterSets(): Iterator
    {
        yield 'ML-DSA-44' => ['ml-dsa-44'];
        yield 'ML-DSA-65' => ['ml-dsa-65'];
        yield 'ML-DSA-87' => ['ml-dsa-87'];
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function provideExpandedKeyLengths(): Iterator
    {
        yield 'ML-DSA-44' => ['ml-dsa-44', 2560];
        yield 'ML-DSA-65' => ['ml-dsa-65', 4032];
        yield 'ML-DSA-87' => ['ml-dsa-87', 4896];
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function providePublicKeyLengths(): Iterator
    {
        yield 'ML-DSA-44' => ['ml-dsa-44', 1312];
        yield 'ML-DSA-65' => ['ml-dsa-65', 1952];
        yield 'ML-DSA-87' => ['ml-dsa-87', 2592];
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function providePrivateKeys(): Iterator
    {
        foreach (self::provideParameterSets() as [$name]) {
            foreach (['seed', 'expanded', 'both'] as $form) {
                yield $name . ' ' . $form => [$name, $form];
            }
        }
    }

    #[Test]
    #[DataProvider('providePrivateKeys')]
    public function aPrivateKeyIsReadInTheFormItHas(string $name, string $form): void
    {
        $pem = self::pem($name . '-' . $form);
        $key = PrivateKey::fromPEM($pem);

        static::assertInstanceOf(MLDSAPrivateKey::class, $key);
        static::assertSame($name, mb_substr($key->algorithmIdentifier()->name(), 3));
        static::assertSame($form !== 'expanded', $key->seed() !== null);
        static::assertSame($form !== 'seed', $key->expandedKey() !== null);
        static::assertSame($pem->string(), $key->toPEM()->string());
        static::assertSame(
            PrivateKeyInfo::fromPEM($pem)->privateKeyData(),
            $key->privateKeyInfo()
                ->privateKeyData()
        );
    }

    #[Test]
    #[DataProvider('provideExpandedKeyLengths')]
    public function theThreeFormsHoldTheSameKey(string $name, int $expandedLength): void
    {
        $seed = self::privateKey($name . '-seed');
        $expanded = self::privateKey($name . '-expanded');
        $both = self::privateKey($name . '-both');

        static::assertSame(hex2bin('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'), $seed->seed());
        static::assertSame($seed->seed(), $both->seed());
        static::assertSame($expanded->expandedKey(), $both->expandedKey());
        static::assertSame($expandedLength, strlen((string) $both->expandedKey()));
    }

    #[Test]
    #[DataProvider('providePrivateKeys')]
    public function thePublicKeyIsDerivedWhereOpenSSLKnowsMLDSA(string $name, string $form): void
    {
        $key = self::privateKey($name . '-' . $form);
        if (OPENSSL_VERSION_NUMBER < 0x30500000) {
            $this->expectException(RuntimeException::class);
            $this->expectExceptionMessage('could not be derived from the private key');
        }

        static::assertSame(
            PublicKeyInfo::fromPEM(self::pem($name . '-public'))->publicKeyData()->string(),
            $key->publicKey()
                ->subjectPublicKey()
                ->string()
        );
    }

    #[Test]
    #[DataProvider('provideParameterSets')]
    public function anEmbeddedPublicKeyIsUsedAsItIs(string $name): void
    {
        $publicKey = PublicKeyInfo::fromPEM(self::pem($name . '-public'))->publicKeyData();
        $info = PrivateKeyInfo::fromPEM(self::pem($name . '-seed'));
        $pem = OneAsymmetricKey::create($info->algorithmIdentifier(), $info->privateKeyData(), null, $publicKey)
            ->toPEM();

        $key = PrivateKey::fromPEM($pem);

        static::assertInstanceOf(MLDSAPrivateKey::class, $key);
        static::assertSame($publicKey->string(), $key->publicKey()->subjectPublicKey()->string());
        static::assertSame($pem->string(), $key->toPEM()->string());
        static::assertSame(
            $publicKey->string(),
            OneAsymmetricKey::fromPEM($pem)->publicKeyInfo()
                ->publicKeyData()
                ->string()
        );
    }

    #[Test]
    #[DataProvider('providePublicKeyLengths')]
    public function aPublicKeyIsTheRawEncoding(string $name, int $length): void
    {
        $pem = self::pem($name . '-public');
        $info = PublicKeyInfo::fromPEM($pem);
        $key = $info->publicKey();

        static::assertInstanceOf(MLDSAPublicKey::class, $key);
        static::assertSame($length, strlen($key->subjectPublicKey()->string()));
        static::assertSame($info->publicKeyData()->string(), $key->subjectPublicKey()->string());
        static::assertSame(OctetString::create($info->publicKeyData()->string())->toDER(), $key->toDER());
        static::assertSame($pem->string(), $key->publicKeyInfo()->toPEM()->string());
        static::assertInstanceOf(MLDSAPublicKey::class, PublicKey::fromPEM($pem));
    }

    #[Test]
    public function aPublicKeyOfAnotherSizeIsRefused(): void
    {
        $info = PublicKeyInfo::create(MLDSA44AlgorithmIdentifier::create(), BitString::create(str_repeat("\0", 1952)));

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('id-ml-dsa-44 public key must be 1312 bytes long, got 1952.');
        $info->publicKey();
    }

    #[Test]
    public function aGenericIdentifierIsNoMLDSAKey(): void
    {
        $info = PublicKeyInfo::create(
            GenericAlgorithmIdentifier::create(AlgorithmIdentifier::OID_ML_DSA_44),
            BitString::create(str_repeat("\0", 1312))
        );

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Not an ML-DSA algorithm.');
        $info->publicKey();
    }

    #[Test]
    public function eachFormIsEncodedAsTheChoiceSays(): void
    {
        $algo = MLDSA65AlgorithmIdentifier::create();
        $seed = str_repeat("\1", 32);
        $expanded = str_repeat("\2", 4032);

        static::assertSame(
            ImplicitlyTaggedType::create(0, OctetString::create($seed))->toDER(),
            MLDSAPrivateKey::create($algo, $seed)->toDER()
        );
        static::assertSame("\x80\x20" . $seed, MLDSAPrivateKey::create($algo, $seed)->toDER());
        static::assertSame(
            OctetString::create($expanded)->toDER(),
            MLDSAPrivateKey::create($algo, null, $expanded)->toDER()
        );
        static::assertSame(
            Sequence::create(OctetString::create($seed), OctetString::create($expanded))->toDER(),
            MLDSAPrivateKey::create($algo, $seed, $expanded)->toDER()
        );
    }

    #[Test]
    public function aKeyBuiltWithItsPublicKeyIsWrittenAsVersion2(): void
    {
        $algo = MLDSA87AlgorithmIdentifier::create();
        $publicKey = str_repeat("\3", 2592);

        $info = OneAsymmetricKey::fromPEM(MLDSAPrivateKey::create($algo, str_repeat("\1", 32), null, $publicKey)->toPEM());

        static::assertSame(OneAsymmetricKey::VERSION_2, $info->version());
        static::assertSame($publicKey, $info->publicKeyData()->string());
        static::assertSame(
            OneAsymmetricKey::VERSION_1,
            OneAsymmetricKey::fromPEM(MLDSAPrivateKey::create($algo, str_repeat("\1", 32))->toPEM())->version()
        );
    }

    #[Test]
    public function theEmbeddedPublicKeyIsReturnedWithoutDerivingIt(): void
    {
        $publicKey = str_repeat("\3", 1312);
        $key = self::privateKey('ml-dsa-44-seed');

        $withPublicKey = MLDSAPrivateKey::create(MLDSA44AlgorithmIdentifier::create(), $key->seed(), null, $publicKey);

        static::assertSame($publicKey, $withPublicKey->publicKey()->subjectPublicKey()->string());
    }

    #[Test]
    public function withVersionAndWithAttributesLeaveTheKeyUnchanged(): void
    {
        $key = MLDSAPrivateKey::create(MLDSA44AlgorithmIdentifier::create(), str_repeat("\1", 32));
        $pem = $key->toPEM()
            ->string();
        $attributes = OneAsymmetricKeyAttributes::fromAttributeValues(CommonNameValue::create('ML-DSA'));

        $withVersion = $key->withVersion(OneAsymmetricKey::VERSION_2);
        $withAttributes = $key->withAttributes($attributes);

        static::assertSame($pem, $key->toPEM()->string());
        static::assertSame(OneAsymmetricKey::VERSION_2, OneAsymmetricKey::fromPEM($withVersion->toPEM())->version());
        static::assertSame(
            $attributes->toASN1()
                ->toDER(),
            OneAsymmetricKey::fromPEM($withAttributes->toPEM())->attributes()
                ->toASN1()
                ->toDER()
        );
    }

    /**
     * @return Iterator<string, array{string, class-string<RuntimeException>, string}>
     */
    public static function provideMalformedPrivateKeys(): Iterator
    {
        $seed = str_repeat("\1", 32);
        $expanded = str_repeat("\2", 2560);
        yield 'short seed' => [
            ImplicitlyTaggedType::create(0, OctetString::create(str_repeat("\1", 31)))->toDER(),
            UnexpectedValueException::class,
            'ML-DSA seed must be 32 bytes long, got 31.',
        ];
        yield 'long expanded key' => [
            OctetString::create($expanded . "\0")->toDER(),
            UnexpectedValueException::class,
            'id-ml-dsa-44 expanded private key must be 2560 bytes long, got 2561.',
        ];
        yield 'expanded key of ML-DSA-65' => [
            OctetString::create(str_repeat("\2", 4032))->toDER(),
            UnexpectedValueException::class,
            'id-ml-dsa-44 expanded private key must be 2560 bytes long, got 4032.',
        ];
        yield 'both without the expanded key' => [
            Sequence::create(OctetString::create($seed))->toDER(),
            UnexpectedValueException::class,
            'ML-DSA private key with both forms must have exactly 2 elements.',
        ];
        yield 'both with a third element' => [
            Sequence::create(OctetString::create($seed), OctetString::create($expanded), OctetString::create(''))
                ->toDER(),
            UnexpectedValueException::class,
            'ML-DSA private key with both forms must have exactly 2 elements.',
        ];
        yield 'both with a tagged seed' => [
            Sequence::create(ImplicitlyTaggedType::create(0, OctetString::create($seed)), OctetString::create(
                $expanded
            ))->toDER(),
            UnexpectedValueException::class,
            'OCTET STRING expected',
        ];
        yield 'seed under tag 1' => [
            ImplicitlyTaggedType::create(1, OctetString::create($seed))->toDER(),
            UnexpectedValueException::class,
            'Tag 0 expected, got 1.',
        ];
        yield 'integer' => [Integer::create(1)->toDER(), UnexpectedValueException::class, 'OCTET STRING expected'];
        yield 'data after the key' => [
            ImplicitlyTaggedType::create(0, OctetString::create($seed))->toDER() . "\0\0",
            UnexpectedValueException::class,
            'ML-DSA private key has data after its value.',
        ];
        yield 'truncated' => ["\x80\x20" . str_repeat("\1", 31), DecodeException::class, 'overflows'];
    }

    /**
     * @param class-string<RuntimeException> $exception
     */
    #[Test]
    #[DataProvider('provideMalformedPrivateKeys')]
    public function aMalformedPrivateKeyIsRefused(string $der, string $exception, string $message): void
    {
        $info = PrivateKeyInfo::create(MLDSA44AlgorithmIdentifier::create(), $der);

        $this->expectException($exception);
        $this->expectExceptionMessage($message);
        $info->privateKey();
    }

    #[Test]
    public function aPrivateKeyNeedsItsSeedOrItsExpandedKey(): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('ML-DSA private key needs its seed, its expanded key or both.');
        MLDSAPrivateKey::create(MLDSA44AlgorithmIdentifier::create(), null);
    }

    #[Test]
    public function anEmbeddedPublicKeyOfAnotherSizeIsRefused(): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('id-ml-dsa-44 public key must be 1312 bytes long, got 1311.');
        MLDSAPrivateKey::create(MLDSA44AlgorithmIdentifier::create(), str_repeat("\1", 32), null, str_repeat("\0", 1311));
    }

    #[Test]
    public function aPublicKeyThatCannotBeDerivedLeavesNoOpenSSLErrorBehind(): void
    {
        $key = self::privateKey('ml-dsa-44-inconsistent-seed');

        try {
            $key->publicKey();
            static::fail('The public key of an inconsistent private key was derived.');
        } catch (RuntimeException $e) {
            static::assertSame(
                'The id-ml-dsa-44 public key is not embedded and could not be derived from the private key: that '
                . 'needs an OpenSSL extension built against OpenSSL 3.5 or later, and a private key OpenSSL accepts.',
                $e->getMessage()
            );
        }

        static::assertFalse(openssl_error_string());
    }

    #[Test]
    public function inconsistentKeysAreReadAsTheyAre(): void
    {
        foreach (['seed', 'tr', 't0'] as $case) {
            $key = self::privateKey('ml-dsa-44-inconsistent-' . $case);

            static::assertSame(2560, strlen((string) $key->expandedKey()));
            static::assertSame(self::pem('ml-dsa-44-inconsistent-' . $case)->string(), $key->toPEM()->string());
        }
    }

    private static function pem(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rfc9881/' . $name . '.pem');
    }

    private static function privateKey(string $name): MLDSAPrivateKey
    {
        $key = PrivateKey::fromPEM(self::pem($name));
        static::assertInstanceOf(MLDSAPrivateKey::class, $key);

        return $key;
    }
}
