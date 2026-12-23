<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\RSA;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed25519AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\RSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\RSASSAPSSAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSASSAPSSPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use UnexpectedValueException;

/**
 * An RSASSA-PSS private key only exists as a PrivateKeyInfo: written back, it must be the structure it was read from,
 * algorithm parameters included, and OpenSSL must load it. The fixtures were written by OpenSSL (see the README of
 * the assets), which serves as the reference.
 *
 * @see https://github.com/Spomky-Labs/pki-framework/issues/140
 *
 * @internal
 */
final class RSASSAPSSPrivateKeyTest extends TestCase
{
    /**
     * @return Iterator<string, array{string}>
     */
    public static function keyProvider(): Iterator
    {
        yield 'without parameters' => ['rsassa_pss'];
        yield 'with parameters' => ['rsassa_pss_params'];
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function theKeyIsReadAsAnRSASSAPSSPrivateKey(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);

        // When
        $pk = PrivateKey::fromPEM($pem);

        // Then
        static::assertInstanceOf(RSASSAPSSPrivateKey::class, $pk);
        static::assertInstanceOf(RSASSAPSSPrivateKey::class, RSASSAPSSPrivateKey::fromPEM($pem));
        static::assertSame(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION, $pk->algorithmIdentifier()->oid());
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function theAlgorithmIdentifierKeepsItsParameters(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);
        $expected = PrivateKeyInfo::fromDER($pem->data())->algorithmIdentifier()->toASN1()->toDER();

        // When
        $pk = PrivateKey::fromPEM($pem);

        // Then
        static::assertSame(bin2hex($expected), bin2hex($pk->algorithmIdentifier()->toASN1()->toDER()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function thePrivateKeyInfoIsTheStructureTheKeyWasReadFrom(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);

        // When
        $pk = PrivateKey::fromPEM($pem);

        // Then
        static::assertSame(bin2hex($pem->data()), bin2hex($pk->privateKeyInfo()->toDER()));
        static::assertSame(bin2hex($pem->data()), bin2hex(PrivateKeyInfo::fromPrivateKey($pk)->toDER()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function toPEMWritesThePrivateKeyInfo(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);

        // When
        $written = PrivateKey::fromPEM($pem)->toPEM();

        // Then
        static::assertSame(PEM::TYPE_PRIVATE_KEY, $written->type());
        static::assertSame(bin2hex($pem->data()), bin2hex($written->data()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function whatIsWrittenIsReadBackAsTheSameKey(string $name): void
    {
        // Given
        $pk = PrivateKey::fromPEM(self::privateKeyPEM($name));

        // When
        $fromPEM = PrivateKey::fromPEM($pk->toPEM());
        $fromInfo = $pk->privateKeyInfo()
            ->privateKey();

        // Then
        static::assertInstanceOf(RSASSAPSSPrivateKey::class, $fromPEM);
        static::assertInstanceOf(RSASSAPSSPrivateKey::class, $fromInfo);
        static::assertSame(bin2hex($pk->privateKeyInfo()->toDER()), bin2hex($fromPEM->privateKeyInfo()->toDER()));
        static::assertSame(bin2hex($pk->privateKeyInfo()->toDER()), bin2hex($fromInfo->privateKeyInfo()->toDER()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function openSSLLoadsWhatIsWrittenAndWritesTheSameKeyBack(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);
        $pk = PrivateKey::fromPEM($pem);

        foreach ([$pk->toPEM(), $pk->privateKeyInfo()->toPEM()] as $written) {
            // When
            $key = @openssl_pkey_get_private($written->string());

            // Then
            static::assertNotFalse($key, 'OpenSSL refuses the key: ' . self::openSSLErrors());
            static::assertTrue(openssl_pkey_export($key, $exported));
            static::assertIsString($exported);
            static::assertSame(bin2hex($pem->data()), bin2hex(PEM::fromString($exported)->data()));
        }
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function thePublicKeyInfoIsTheOneOpenSSLDerives(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);
        $expected = PEM::fromFile(TEST_ASSETS_DIR . '/rsa/' . $name . '_public_key.pem')->data();

        // When
        $fromKey = PrivateKey::fromPEM($pem)->publicKey()->publicKeyInfo();
        $fromInfo = PrivateKeyInfo::fromPEM($pem)->publicKeyInfo();

        // Then
        static::assertSame(bin2hex($expected), bin2hex($fromKey->toDER()));
        static::assertSame(bin2hex($expected), bin2hex($fromInfo->toDER()));
        static::assertNotFalse(@openssl_pkey_get_public($fromKey->toPEM()->string()), self::openSSLErrors());
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function thePublicKeyIsStillAnRSAPublicKeyOfTheSameNumbers(string $name): void
    {
        // Given
        $pk = RSASSAPSSPrivateKey::fromPEM(self::privateKeyPEM($name));

        // When
        $public = $pk->publicKey();

        // Then
        static::assertInstanceOf(RSAPublicKey::class, $public);
        static::assertSame($pk->modulus(), $public->modulus());
        static::assertSame($pk->publicExponent(), $public->publicExponent());
        static::assertSame(PEM::TYPE_RSA_PUBLIC_KEY, $public->toPEM()->type());
        static::assertSame(
            bin2hex(RSAPublicKey::create($pk->modulus(), $pk->publicExponent())->toDER()),
            bin2hex($public->toDER())
        );
    }

    /**
     * RFC 4055 section 1.2 restricts a public key to RSASSA-PSS with id-RSASSA-PSS in the algorithm field of its
     * PublicKeyInfo, with parameters absent or RSASSA-PSS-params (section 3.1), and encodes the key as the same
     * RSAPublicKey as with rsaEncryption. The PublicKeyInfo this library writes for the key is read back as that key.
     */
    #[Test]
    #[DataProvider('keyProvider')]
    public function thePublicKeyInfoWrittenForTheKeyIsReadBackAsAnRSAPublicKey(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);
        $pk = RSASSAPSSPrivateKey::fromPEM($pem);
        $written = $pk->publicKey()
            ->publicKeyInfo();

        // When
        $read = [
            'PrivateKeyInfo::publicKeyInfo()' => PrivateKeyInfo::fromPEM($pem)->publicKeyInfo()->publicKey(),
            'PublicKeyInfo::fromDER()' => PublicKeyInfo::fromDER($written->toDER())->publicKey(),
            'PublicKey::fromPEM()' => PublicKey::fromPEM($written->toPEM()),
        ];

        // Then
        foreach ($read as $how => $public) {
            self::assertSameRSAPSSPublicKey($pk, self::publicKeyPEM($name), $public, $how);
        }
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function thePublicKeyOpenSSLDerivesIsReadAsAnRSAPublicKey(string $name): void
    {
        // Given
        $pk = RSASSAPSSPrivateKey::fromPEM(self::privateKeyPEM($name));
        $pem = self::publicKeyPEM($name);

        // When
        $read = [
            'PublicKey::fromPEM()' => PublicKey::fromPEM($pem),
            'PublicKeyInfo::publicKey()' => PublicKeyInfo::fromPEM($pem)->publicKey(),
        ];

        // Then
        foreach ($read as $how => $public) {
            self::assertSameRSAPSSPublicKey($pk, $pem, $public, $how);
        }
    }

    #[Test]
    public function anRSAEncryptionPublicKeyInfoIsStillReadWithoutRestriction(): void
    {
        // Given
        $pem = PEM::fromFile(TEST_ASSETS_DIR . '/rsa/public_key.pem');

        // When
        $public = PublicKey::fromPEM($pem);

        // Then
        static::assertInstanceOf(RSAPublicKey::class, $public);
        static::assertSame(AlgorithmIdentifier::OID_RSA_ENCRYPTION, $public->algorithmIdentifier()->oid());
        static::assertSame(bin2hex($pem->data()), bin2hex($public->publicKeyInfo()->toDER()));
    }

    #[Test]
    #[DataProvider('keyProvider')]
    public function toDERIsStillTheRSAPrivateKeyStructure(string $name): void
    {
        // Given
        $pem = self::privateKeyPEM($name);

        // When
        $der = PrivateKey::fromPEM($pem)->toDER();

        // Then
        static::assertSame(bin2hex(PrivateKeyInfo::fromDER($pem->data())->privateKeyData()), bin2hex($der));
    }

    #[Test]
    public function aKeyCreatedFromItsNumbersIsWrittenWithoutParameters(): void
    {
        // Given
        $pem = self::privateKeyPEM('rsassa_pss');
        $read = RSASSAPSSPrivateKey::fromPEM($pem);

        // When
        $created = RSASSAPSSPrivateKey::create(
            $read->modulus(),
            $read->publicExponent(),
            $read->privateExponent(),
            $read->prime1(),
            $read->prime2(),
            $read->exponent1(),
            $read->exponent2(),
            $read->coefficient()
        );
        $fromDER = RSASSAPSSPrivateKey::fromDER($read->toDER());

        // Then
        foreach ([$created, $fromDER] as $pk) {
            static::assertSame('300b06092a864886f70d01010a', bin2hex($pk->algorithmIdentifier()->toASN1()->toDER()));
            static::assertSame(bin2hex($pem->data()), bin2hex($pk->privateKeyInfo()->toDER()));
            static::assertSame(bin2hex($pem->data()), bin2hex($pk->toPEM()->data()));
            static::assertSame(
                bin2hex(PEM::fromFile(TEST_ASSETS_DIR . '/rsa/rsassa_pss_public_key.pem')->data()),
                bin2hex($pk->publicKey()->publicKeyInfo()->toDER())
            );
            static::assertNotFalse(@openssl_pkey_get_private($pk->toPEM()->string()), self::openSSLErrors());
        }
    }

    /**
     * A key created from its numbers carries id-RSASSA-PSS without parameters, which the RSASSA-PSS verifier reads as
     * a key that may be used with any parameters: its public key verifies a signature OpenSSL made with the same key,
     * as the public key of the key read from OpenSSL's PrivateKeyInfo does (see the README of the assets).
     */
    #[Test]
    public function aKeyCreatedFromItsNumbersVerifiesAnRSASSAPSSSignatureOfOpenSSL(): void
    {
        // Given
        $read = RSASSAPSSPrivateKey::fromPEM(self::privateKeyPEM('rsassa_pss'));
        $created = RSASSAPSSPrivateKey::create(
            $read->modulus(),
            $read->publicExponent(),
            $read->privateExponent(),
            $read->prime1(),
            $read->prime2(),
            $read->exponent1(),
            $read->exponent2(),
            $read->coefficient()
        );
        $algorithm = RSASSAPSSAlgorithmIdentifier::create(
            SHA256AlgorithmIdentifier::create(),
            SHA256AlgorithmIdentifier::create(),
            32
        );
        $signatureHex = file_get_contents(TEST_ASSETS_DIR . '/rsa/rsassa_pss_signature.sig');
        static::assertIsString($signatureHex);
        $signature = Signature::fromSignatureData((string) hex2bin(trim($signatureHex)), $algorithm);

        $data = 'RSASSA-PSS signature by OpenSSL';

        // When
        $createdVerifies = Crypto::getDefault()
            ->verify($data, $signature, $created->publicKey()->publicKeyInfo(), $algorithm);
        $readVerifies = Crypto::getDefault()
            ->verify($data, $signature, $read->publicKey()->publicKeyInfo(), $algorithm);

        // Then
        static::assertTrue($createdVerifies);
        static::assertTrue($readVerifies);
    }

    #[Test]
    public function aKeyWithTheNullParametersEarlierVersionsWroteIsStillReadAndKeepsThem(): void
    {
        // Given
        $rsaPrivateKey = PrivateKeyInfo::fromPEM(self::privateKeyPEM('rsassa_pss'))->privateKeyData();
        $der = Sequence::create(
            Integer::create(0),
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION), NullType::create()),
            OctetString::create($rsaPrivateKey)
        )->toDER();

        // When
        $pk = PrivateKeyInfo::fromDER($der)->privateKey();

        // Then
        static::assertInstanceOf(RSASSAPSSPrivateKey::class, $pk);
        static::assertSame(bin2hex($der), bin2hex($pk->privateKeyInfo()->toDER()));
    }

    #[Test]
    public function anRSAEncryptionKeyIsLeftAsItWas(): void
    {
        // Given
        $pem = PEM::fromFile(TEST_ASSETS_DIR . '/rsa/private_key.pem');

        // When
        $pk = PrivateKey::fromPEM($pem);

        // Then
        static::assertInstanceOf(RSAPrivateKey::class, $pk);
        static::assertSame(bin2hex($pem->data()), bin2hex($pk->privateKeyInfo()->toDER()));
        static::assertSame(
            bin2hex(PEM::fromFile(TEST_ASSETS_DIR . '/rsa/public_key.pem')->data()),
            bin2hex($pk->publicKey()->publicKeyInfo()->toDER())
        );
    }

    #[Test]
    public function onlyAnRSASSAPSSAlgorithmIdentifierIsAttachedToThePrivateKey(): void
    {
        // Given
        $pk = RSASSAPSSPrivateKey::fromPEM(self::privateKeyPEM('rsassa_pss'));

        // Then
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Not an RSASSA-PSS algorithm identifier.');

        // When
        $pk->withAlgorithmIdentifier(RSAEncryptionAlgorithmIdentifier::create());
    }

    #[Test]
    public function onlyAnRSAAlgorithmIdentifierIsAttachedToThePublicKey(): void
    {
        // Given
        $pk = RSASSAPSSPrivateKey::fromPEM(self::privateKeyPEM('rsassa_pss_params'));
        $public = RSAPublicKey::create($pk->modulus(), $pk->publicExponent());

        // When
        $restricted = $public->withAlgorithmIdentifier($pk->algorithmIdentifier());
        $unrestricted = $restricted->withAlgorithmIdentifier(RSAEncryptionAlgorithmIdentifier::create());

        // Then
        static::assertSame(
            bin2hex($pk->algorithmIdentifier()->toASN1()->toDER()),
            bin2hex($restricted->algorithmIdentifier()->toASN1()->toDER())
        );
        static::assertSame(
            bin2hex($public->publicKeyInfo()->toDER()),
            bin2hex($unrestricted->publicKeyInfo()->toDER())
        );
        static::assertSame(AlgorithmIdentifier::OID_RSA_ENCRYPTION, $public->algorithmIdentifier()->oid());
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Not an RSA algorithm identifier.');
        $public->withAlgorithmIdentifier(Ed25519AlgorithmIdentifier::create());
    }

    private static function privateKeyPEM(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rsa/' . $name . '_private_key.pem');
    }

    /**
     * The public key OpenSSL derived from the private key (`openssl pkey -pubout`).
     */
    private static function publicKeyPEM(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rsa/' . $name . '_public_key.pem');
    }

    /**
     * The public key read is an RSAPublicKey with the numbers of the private key, whose PublicKeyInfo is the one
     * OpenSSL derives, id-RSASSA-PSS and parameters included.
     */
    private static function assertSameRSAPSSPublicKey(
        RSASSAPSSPrivateKey $pk,
        PEM $expected,
        PublicKey $public,
        string $how
    ): void {
        static::assertInstanceOf(RSAPublicKey::class, $public, $how);
        static::assertSame($pk->modulus(), $public->modulus(), $how);
        static::assertSame($pk->publicExponent(), $public->publicExponent(), $how);
        static::assertSame(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION, $public->algorithmIdentifier()->oid(), $how);
        static::assertSame(bin2hex($expected->data()), bin2hex($public->publicKeyInfo()->toDER()), $how);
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
