<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit;

use Iterator;
use function openssl_pkey_get_details;
use function openssl_pkey_get_private;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\Attribute\OneAsymmetricKeyAttributes;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\OneAsymmetricKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;

/**
 * RFC 5958 section 2: "If publicKey is present, then version is set to v2 else version is set to v1." None of the errata
 * on RFC 5958 (2653, 5962, 8490) changes this. OneAsymmetricKey::create() and fromPrivateKey() wrote an RSA or an EC key
 * without its public key as v2, which pyca/cryptography refuses to load, and PrivateKeyInfo::create() wrote a key with
 * its public key as v1, a version whose syntax (RFC 5208 section 5) has no publicKey field. The version of a created key
 * now follows the presence of its public key, and a key read from its encoding keeps the version it was written with.
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/232
 * @see https://www.rfc-editor.org/rfc/rfc5958#section-2
 *
 * @internal
 */
final class OneAsymmetricKeyVersionTest extends TestCase
{
    /**
     * @return Iterator<string, array{string}>
     */
    public static function traditionalKeys(): Iterator
    {
        yield 'RSA' => ['/rsa/rsa_private_key.pem'];
        yield 'EC' => ['/ec/ec_private_key.pem'];
    }

    #[Test]
    #[DataProvider('traditionalKeys')]
    public function aKeyCreatedWithoutItsPublicKeyIsWrittenAsVersion1(string $file): void
    {
        // Given
        $key = self::privateKey($file);

        // When
        $info = OneAsymmetricKey::create($key->algorithmIdentifier(), $key->privateKeyData());

        // Then
        static::assertSame(OneAsymmetricKey::VERSION_1, $info->version());
        static::assertSame(0, self::encodedVersion($info));
    }

    #[Test]
    #[DataProvider('traditionalKeys')]
    public function aKeyConvertedFromAPrivateKeyIsWrittenAsAPrivateKeyInfo(string $file): void
    {
        // Given
        $key = self::privateKey($file);

        // When
        $info = OneAsymmetricKey::fromPrivateKey($key);

        // Then
        static::assertSame(OneAsymmetricKey::VERSION_1, $info->version());
        static::assertSame(bin2hex(PrivateKeyInfo::fromPrivateKey($key)->toDER()), bin2hex($info->toDER()));
    }

    #[Test]
    #[DataProvider('traditionalKeys')]
    public function aTraditionalPemIsReadAsVersion1(string $file): void
    {
        // When
        $info = OneAsymmetricKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . $file));

        // Then
        static::assertSame(OneAsymmetricKey::VERSION_1, $info->version());
        static::assertSame(0, self::encodedVersion($info));
    }

    #[Test]
    #[DataProvider('traditionalKeys')]
    public function aKeyCreatedWithItsPublicKeyIsWrittenAsVersion2(string $file): void
    {
        // Given
        $key = self::privateKey($file);
        $publicKey = $key->publicKey()
            ->subjectPublicKey();

        // When
        $info = OneAsymmetricKey::create($key->algorithmIdentifier(), $key->privateKeyData(), null, $publicKey);
        $privateKeyInfo = PrivateKeyInfo::create($key->algorithmIdentifier(), $key->privateKeyData(), null, $publicKey);

        // Then
        static::assertSame(OneAsymmetricKey::VERSION_2, $info->version());
        static::assertSame(1, self::encodedVersion($info));
        static::assertSame(OneAsymmetricKey::VERSION_2, $privateKeyInfo->version());
        static::assertSame(bin2hex($info->toDER()), bin2hex($privateKeyInfo->toDER()));
    }

    #[Test]
    public function attributesDoNotChangeTheVersion(): void
    {
        // Given
        $key = self::privateKey('/rsa/rsa_private_key.pem');
        $attributes = OneAsymmetricKeyAttributes::fromAttributeValues(CommonNameValue::create('John Doe'));

        // When
        $info = OneAsymmetricKey::create($key->algorithmIdentifier(), $key->privateKeyData(), $attributes);
        $privateKeyInfo = PrivateKeyInfo::create($key->algorithmIdentifier(), $key->privateKeyData(), $attributes);

        // Then
        static::assertSame(OneAsymmetricKey::VERSION_1, $info->version());
        static::assertSame(OneAsymmetricKey::VERSION_1, $privateKeyInfo->version());
    }

    #[Test]
    public function aPrivateKeyInfoWithoutAPublicKeyIsStillVersion1(): void
    {
        // Given
        $key = self::privateKey('/ec/ec_private_key.pem');

        // When
        $info = PrivateKeyInfo::create($key->algorithmIdentifier(), $key->privateKeyData());

        // Then
        static::assertSame(PrivateKeyInfo::VERSION_1, $info->version());
        static::assertSame(0, self::encodedVersion($info));
    }

    /**
     * A version given explicitly is kept, the one read from an encoding included, so that a key re-encodes to the
     * octets it was read from.
     *
     * @return Iterator<string, array{int}>
     */
    public static function versions(): Iterator
    {
        yield 'v1' => [OneAsymmetricKey::VERSION_1];
        yield 'v2' => [OneAsymmetricKey::VERSION_2];
    }

    #[Test]
    #[DataProvider('versions')]
    public function aKeyReadFromItsEncodingKeepsItsVersion(int $version): void
    {
        // Given
        $key = self::privateKey('/rsa/rsa_private_key.pem');
        $der = OneAsymmetricKey::create($key->algorithmIdentifier(), $key->privateKeyData())
            ->withVersion($version)
            ->toDER();

        // When
        $info = OneAsymmetricKey::fromDER($der);
        $privateKeyInfo = PrivateKeyInfo::fromDER($der);

        // Then
        static::assertSame($version, $info->version());
        static::assertSame(bin2hex($der), bin2hex($info->toDER()));
        static::assertSame($version, $privateKeyInfo->version());
        static::assertSame(bin2hex($der), bin2hex($privateKeyInfo->toDER()));
    }

    #[Test]
    #[DataProvider('traditionalKeys')]
    public function openSslLoadsTheWrittenKeyAsTheSameKey(string $file): void
    {
        // Given
        $pem = PEM::fromFile(TEST_ASSETS_DIR . $file);
        $expected = openssl_pkey_get_private($pem->string());
        static::assertNotFalse($expected);

        // When
        $loaded = openssl_pkey_get_private(OneAsymmetricKey::fromPEM($pem)->toPEM()->string());

        // Then
        static::assertNotFalse($loaded);
        $expectedDetails = openssl_pkey_get_details($expected);
        $loadedDetails = openssl_pkey_get_details($loaded);
        static::assertIsArray($expectedDetails);
        static::assertIsArray($loadedDetails);
        static::assertSame($expectedDetails['key'], $loadedDetails['key']);
    }

    private static function privateKey(string $file): PrivateKey
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . $file));
    }

    private static function encodedVersion(OneAsymmetricKey $info): int
    {
        return Sequence::fromDER($info->toDER())->at(0)->asInteger()->intNumber();
    }
}
