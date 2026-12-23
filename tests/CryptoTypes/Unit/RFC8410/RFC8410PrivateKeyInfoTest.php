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
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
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
     * The keys of keyProvider(), for the tests that only need the name of the fixture.
     *
     * @return Iterator<string, array{string}>
     */
    public static function keyNameProvider(): Iterator
    {
        foreach (self::keyProvider() as $label => [$name]) {
            yield $label => [$name];
        }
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
     * Created keys, each with the fixture of its algorithm, which tells whether the OpenSSL extension of this runtime
     * supports that algorithm.
     *
     * @return Iterator<string, array{RFC8410PrivateKey, string}>
     */
    public static function createdKeyAndReferenceProvider(): Iterator
    {
        yield 'Ed25519' => [Ed25519PrivateKey::create(str_repeat("\x01", 32)), 'ed25519_private_key'];
        yield 'X25519' => [X25519PrivateKey::create(str_repeat("\x02", 32)), 'x25519_private_key'];
        yield 'Ed448' => [Ed448PrivateKey::create(str_repeat("\x03", 57)), 'ed448_private_key'];
        yield 'X448' => [X448PrivateKey::create(str_repeat("\x04", 56)), 'x448_private_key'];
    }

    /**
     * Keys created from the private and public keys of the fixtures, so that both halves belong together.
     *
     * @return Iterator<string, array{RFC8410PrivateKey}>
     */
    public static function createdKeyWithPublicKeyProvider(): Iterator
    {
        yield 'Ed25519' => [Ed25519PrivateKey::create(...self::keyPair('ed25519'))];
        yield 'X25519' => [X25519PrivateKey::create(...self::keyPair('x25519'))];
        yield 'Ed448' => [Ed448PrivateKey::create(...self::keyPair('ed448'))];
        yield 'X448' => [X448PrivateKey::create(...self::keyPair('x448'))];
    }

    /**
     * Fixtures without public key, which are version 1.
     *
     * @return Iterator<string, array{string}>
     */
    public static function version1KeyProvider(): Iterator
    {
        yield 'Ed25519' => ['ed25519_private_key'];
        yield 'X25519' => ['x25519_private_key'];
        yield 'Ed448' => ['ed448_private_key'];
        yield 'X448' => ['x448_private_key'];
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
    #[DataProvider('keyNameProvider')]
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
    #[DataProvider('keyNameProvider')]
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

    /**
     * RFC 5958 section 2: "If publicKey is present, then version is set to v2 else version is set to v1."
     */
    #[Test]
    #[DataProvider('createdKeyProvider')]
    public function aKeyCreatedWithoutItsPublicKeyIsWrittenAsVersion1(RFC8410PrivateKey $pk): void
    {
        // When
        $info = $pk->privateKeyInfo();
        $written = OneAsymmetricKey::fromDER($pk->toPEM()->data());

        // Then
        static::assertFalse($info->hasPublicKeyData());
        static::assertSame(OneAsymmetricKey::VERSION_1, $info->version());
        static::assertFalse($written->hasPublicKeyData());
        static::assertSame(OneAsymmetricKey::VERSION_1, $written->version());
        static::assertSame(OneAsymmetricKey::VERSION_1, OneAsymmetricKey::fromPrivateKey($pk)->version());
    }

    #[Test]
    #[DataProvider('createdKeyWithPublicKeyProvider')]
    public function aKeyCreatedWithItsPublicKeyIsStillWrittenAsVersion2(RFC8410PrivateKey $pk): void
    {
        // When
        $info = $pk->privateKeyInfo();
        $written = OneAsymmetricKey::fromDER($pk->toPEM()->data());

        // Then
        static::assertTrue($info->hasPublicKeyData());
        static::assertSame(OneAsymmetricKey::VERSION_2, $info->version());
        static::assertTrue($written->hasPublicKeyData());
        static::assertSame(OneAsymmetricKey::VERSION_2, $written->version());
        static::assertSame(bin2hex($pk->toPEM()->data()), bin2hex($info->toDER()));
    }

    /**
     * A key read from a structure is written back with the version it was read with, even the version 2 without
     * public key that earlier versions of this library wrote for a key created without it.
     */
    #[Test]
    #[DataProvider('version1KeyProvider')]
    public function aReadKeyKeepsTheVersionItWasReadWith(string $name): void
    {
        // Given
        $version1 = self::pem($name)->data();
        $version2 = OneAsymmetricKey::fromDER($version1)->withVersion(OneAsymmetricKey::VERSION_2)->toDER();

        foreach ([$version1, $version2] as $der) {
            // When
            $pk = PrivateKeyInfo::fromDER($der)->privateKey();

            // Then
            static::assertSame(bin2hex($der), bin2hex($pk->privateKeyInfo()->toDER()));
            static::assertSame(bin2hex($der), bin2hex($pk->toPEM()->data()));
        }
    }

    /**
     * Whether the runtime supports the algorithm is asked of a fixture, never of the code under test, so that a key
     * this library writes wrong fails instead of being skipped.
     */
    #[Test]
    #[DataProvider('createdKeyAndReferenceProvider')]
    public function openSSLLoadsThePrivateKeyInfoOfACreatedKey(RFC8410PrivateKey $pk, string $reference): void
    {
        // Given
        if (@openssl_pkey_get_private(self::pem($reference)->string()) === false) {
            static::markTestSkipped(sprintf(
                'The OpenSSL extension of this runtime cannot load %s: %s',
                $reference,
                self::openSSLErrors()
            ));
        }

        foreach ([$pk->toPEM(), $pk->privateKeyInfo()->toPEM()] as $written) {
            // When
            $key = @openssl_pkey_get_private($written->string());

            // Then
            static::assertNotFalse($key, 'OpenSSL refuses the key: ' . self::openSSLErrors());
        }
    }

    private static function pem(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rfc8410/' . $name . '.pem');
    }

    /**
     * The raw private and public keys of the fixtures of an algorithm.
     *
     * @return array{string, string}
     */
    private static function keyPair(string $algorithm): array
    {
        return [
            PrivateKey::fromPEM(self::pem($algorithm . '_private_key'))->privateKeyData(),
            PublicKeyInfo::fromPEM(self::pem($algorithm . '_public_key'))->publicKeyData()->string(),
        ];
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
