<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\RFC8410;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\OneAsymmetricKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RFC8410\Curve25519\Ed25519PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RFC8410\Curve25519\X25519PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RFC8410\Curve448\Ed448PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RFC8410\Curve448\X448PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RFC8410\RFC8410PrivateKey;
use function sprintf;

/**
 * RFC 8410 puts the private key in the privateKey field of a PrivateKeyInfo as a CurvePrivateKey, an OCTET STRING of
 * its own. The PrivateKeyInfo of a key must carry it, as `toPEM()` does, so that OpenSSL and this library read it.
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/140
 * @see https://tools.ietf.org/html/rfc8410#section-7
 *
 * @internal
 */
final class RFC8410PrivateKeyInfoTest extends TestCase
{
    /**
     * @return Iterator<string, array{string, class-string<RFC8410PrivateKey>}>
     */
    public static function keyProvider(): Iterator
    {
        yield 'Ed25519' => ['ed25519_private_key', Ed25519PrivateKey::class];
        yield 'Ed25519 with attributes and public key' => ['ed25519_private_public_key', Ed25519PrivateKey::class];
        yield 'X25519' => ['x25519_private_key', X25519PrivateKey::class];
        yield 'Ed448' => ['ed448_private_key', Ed448PrivateKey::class];
        yield 'X448' => ['x448_private_key', X448PrivateKey::class];
    }

    /**
     * @return Iterator<string, array{RFC8410PrivateKey}>
     */
    public static function createdKeyProvider(): Iterator
    {
        yield 'Ed25519' => [Ed25519PrivateKey::create(str_repeat("\x01", 32))];
        yield 'X25519' => [X25519PrivateKey::create(str_repeat("\x02", 32))];
        yield 'Ed448' => [Ed448PrivateKey::create(str_repeat("\x03", 57))];
        yield 'X448' => [X448PrivateKey::create(str_repeat("\x04", 56))];
    }

    /**
     * @param class-string<RFC8410PrivateKey> $class
     */
    #[Test]
    #[DataProvider('keyProvider')]
    public function thePrivateKeyInfoIsTheStructureTheKeyWasReadFrom(string $name, string $class): void
    {
        // Given
        $pem = self::pem($name);

        // When
        $pk = PrivateKey::fromPEM($pem);

        // Then
        static::assertInstanceOf($class, $pk);
        static::assertSame(bin2hex($pem->data()), bin2hex($pk->privateKeyInfo()->toDER()));
        static::assertSame(bin2hex($pem->data()), bin2hex(PrivateKeyInfo::fromPrivateKey($pk)->toDER()));
        static::assertSame(bin2hex($pem->data()), bin2hex(OneAsymmetricKey::fromPrivateKey($pk)->toDER()));
        static::assertSame(bin2hex($pem->data()), bin2hex($pk->toPEM()->data()));
    }

    /**
     * @param class-string<RFC8410PrivateKey> $class
     */
    #[Test]
    #[DataProvider('keyProvider')]
    public function thePrivateKeyInfoIsReadBackAsTheSameKey(string $name, string $class): void
    {
        // Given
        $pk = PrivateKey::fromPEM(self::pem($name));

        // When
        $info = $pk->privateKeyInfo();
        $back = $info->privateKey();

        // Then
        static::assertInstanceOf(PrivateKeyInfo::class, $info);
        static::assertInstanceOf($class, $back);
        static::assertSame(bin2hex($pk->privateKeyData()), bin2hex($back->privateKeyData()));
        static::assertSame(bin2hex($pk->toPEM()->data()), bin2hex($back->toPEM()->data()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function privateKeyDataIsStillTheRawKey(string $name): void
    {
        // Given
        $pem = self::pem($name);
        $curvePrivateKey = PrivateKeyInfo::fromDER($pem->data())->privateKeyData();

        // When
        $pk = PrivateKey::fromPEM($pem);

        // Then
        static::assertSame(bin2hex(OctetString::fromDER($curvePrivateKey)->string()), bin2hex($pk->privateKeyData()));
        static::assertSame(bin2hex($curvePrivateKey), bin2hex($pk->toDER()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function openSSLLoadsThePrivateKeyInfoAsTheSameKey(string $name): void
    {
        // Given
        $pem = self::pem($name);
        $reference = @openssl_pkey_get_private($pem->string());
        if ($reference === false) {
            static::markTestSkipped(sprintf(
                'The OpenSSL extension of this runtime cannot load %s: %s',
                $name,
                self::openSSLErrors()
            ));
        }
        static::assertTrue(openssl_pkey_export($reference, $expected));

        // When
        $key = @openssl_pkey_get_private(PrivateKey::fromPEM($pem)->privateKeyInfo()->toPEM()->string());

        // Then
        static::assertNotFalse($key, 'OpenSSL refuses the key: ' . self::openSSLErrors());
        static::assertTrue(openssl_pkey_export($key, $exported));
        static::assertSame($expected, $exported);
    }

    #[Test]
    #[DataProvider('createdKeyProvider')]
    public function theKeyOfACreatedKeyIsWrittenAsToPEMWritesIt(RFC8410PrivateKey $pk): void
    {
        // When
        $info = $pk->privateKeyInfo();

        // Then
        static::assertSame(bin2hex($pk->toPEM()->data()), bin2hex($info->toDER()));
        static::assertSame(bin2hex($pk->privateKeyData()), bin2hex($info->privateKey()->privateKeyData()));
        static::assertSame(bin2hex($pk->toDER()), bin2hex($info->privateKeyData()));
    }

    #[Test]
    #[DataProvider('createdKeyProvider')]
    public function openSSLLoadsThePrivateKeyInfoOfACreatedKey(RFC8410PrivateKey $pk): void
    {
        // Given
        if (@openssl_pkey_get_private($pk->toPEM()->string()) === false) {
            static::markTestSkipped(sprintf(
                'The OpenSSL extension of this runtime cannot load %s keys: %s',
                $pk->algorithmIdentifier()
                    ->name(),
                self::openSSLErrors()
            ));
        }

        // When
        $key = @openssl_pkey_get_private($pk->privateKeyInfo()->toPEM()->string());

        // Then
        static::assertNotFalse($key, 'OpenSSL refuses the key: ' . self::openSSLErrors());
    }

    private static function pem(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rfc8410/' . $name . '.pem');
    }

    /**
     * Empty the OpenSSL error queue, so that what a failed call left behind does not leak into another test.
     */
    private static function openSSLErrors(): string
    {
        $errors = [];
        while (($error = openssl_error_string()) !== false) {
            $errors[] = $error;
        }
        return implode(', ', $errors);
    }
}
