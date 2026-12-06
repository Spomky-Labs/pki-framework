<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\AlgoId\Signature;

use InvalidArgumentException;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifierFactory;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\ECPublicKeyAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\RSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\GenericAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA1AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA512AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\RSASSAPSSAlgorithmIdentifier;
use UnexpectedValueException;

/**
 * @internal
 */
final class RSASSAPSSAITest extends TestCase
{
    /**
     * SHA-256, MGF1 with SHA-256, a salt of 32 octets: written by `openssl req -sigopt rsa_padding_mode:pss`.
     */
    private const OPENSSL_SHA256 = '304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886f7'
        . '0d010108300d06096086480165030402010500a203020120';

    /**
     * SHA-512, MGF1 with SHA-1, no salt: written by OpenSSL, which omits the default MGF.
     */
    private const OPENSSL_SHA512_MGF1_SHA1 = '302306092a864886f70d01010a3016a00f300d06096086480165030402030500a203020100';

    /**
     * Every field at its default value: an empty RSASSA-PSS-params, as OpenSSL writes it.
     */
    private const DEFAULTS = '300d06092a864886f70d01010a3000';

    #[Test]
    public function theFactoryReadsTheParameters(): void
    {
        $algo = self::decode(self::OPENSSL_SHA256);

        static::assertSame(
            RSASSAPSSAlgorithmIdentifier::class,
            AlgorithmIdentifierFactory::create()->getClass(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION)
        );
        static::assertSame('rsassa-pss', $algo->name());
        static::assertTrue($algo->hasParameters());
        static::assertSame(AlgorithmIdentifier::OID_SHA256, $algo->hashAlgorithm()->oid());
        static::assertSame(RSASSAPSSAlgorithmIdentifier::OID_MGF1, $algo->maskGenAlgorithm()->oid());
        static::assertSame(AlgorithmIdentifier::OID_SHA256, $algo->maskGenHashAlgorithm()?->oid());
        static::assertSame(32, $algo->saltLength());
        static::assertSame(1, $algo->trailerField());
    }

    #[Test]
    public function aDifferentMGF1HashIsRead(): void
    {
        $algo = self::decode(self::OPENSSL_SHA512_MGF1_SHA1);

        static::assertSame(AlgorithmIdentifier::OID_SHA512, $algo->hashAlgorithm()->oid());
        static::assertSame(AlgorithmIdentifier::OID_SHA1, $algo->maskGenHashAlgorithm()?->oid());
        static::assertSame(0, $algo->saltLength());
    }

    #[Test]
    public function emptyParametersAreTheDefaults(): void
    {
        $algo = self::decode(self::DEFAULTS);

        static::assertTrue($algo->hasParameters());
        static::assertSame(AlgorithmIdentifier::OID_SHA1, $algo->hashAlgorithm()->oid());
        static::assertSame(RSASSAPSSAlgorithmIdentifier::OID_MGF1, $algo->maskGenAlgorithm()->oid());
        static::assertSame(AlgorithmIdentifier::OID_SHA1, $algo->maskGenHashAlgorithm()?->oid());
        static::assertSame(20, $algo->saltLength());
        static::assertSame(1, $algo->trailerField());
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function encodingProvider(): Iterator
    {
        yield 'OpenSSL, SHA-256' => [self::OPENSSL_SHA256];
        yield 'OpenSSL, SHA-512 with MGF1 SHA-1' => [self::OPENSSL_SHA512_MGF1_SHA1];
        yield 'defaults' => [self::DEFAULTS];
        yield 'no parameters' => ['300b06092a864886f70d01010a'];
        yield 'NULL parameters' => ['300d06092a864886f70d01010a0500'];
        yield 'every default written out' => [
            '303e06092a864886f70d01010a3031a00b300906052b0e03021a0500a118301606092a864886f70d010108300906052b0e03021a'
            . '0500a203020114a303020101',
        ];
        yield 'hash without NULL' => [
            '303a06092a864886f70d01010a302da00d300b0609608648016503040201a11c301a06092a864886f70d010108300d0609608648'
            . '0165030402010500',
        ];
    }

    #[Test]
    #[DataProvider('encodingProvider')]
    public function theEncodingIsKeptAsItCame(string $hex): void
    {
        static::assertSame($hex, bin2hex(self::decode($hex)->toASN1()->toDER()));
    }

    #[Test]
    public function createWritesWhatOpenSSLWrites(): void
    {
        static::assertSame(
            self::OPENSSL_SHA256,
            bin2hex(
                RSASSAPSSAlgorithmIdentifier::create(
                    SHA256AlgorithmIdentifier::create(),
                    SHA256AlgorithmIdentifier::create(),
                    32
                )->toASN1()
                    ->toDER()
            )
        );
        static::assertSame(
            self::OPENSSL_SHA512_MGF1_SHA1,
            bin2hex(
                RSASSAPSSAlgorithmIdentifier::create(
                    SHA512AlgorithmIdentifier::create(),
                    SHA1AlgorithmIdentifier::create(),
                    0
                )->toASN1()
                    ->toDER()
            )
        );
        static::assertSame(
            self::DEFAULTS,
            bin2hex(
                RSASSAPSSAlgorithmIdentifier::create(
                    SHA1AlgorithmIdentifier::create(),
                    SHA1AlgorithmIdentifier::create(),
                    20
                )->toASN1()
                    ->toDER()
            )
        );
    }

    #[Test]
    public function createRefusesANegativeSaltLength(): void
    {
        $this->expectException(InvalidArgumentException::class);
        RSASSAPSSAlgorithmIdentifier::create(SHA384AlgorithmIdentifier::create(), SHA384AlgorithmIdentifier::create(), -1);
    }

    #[Test]
    public function absentAndNullParametersAreNoParameters(): void
    {
        foreach (['300b06092a864886f70d01010a', '300d06092a864886f70d01010a0500'] as $hex) {
            $algo = self::decode($hex);
            static::assertFalse($algo->hasParameters());
            static::assertSame(AlgorithmIdentifier::OID_SHA1, $algo->hashAlgorithm()->oid());
            static::assertSame(20, $algo->saltLength());
        }
    }

    #[Test]
    public function hashesAndMaskGenerationFunctionsOutsideTheProfileAreRead(): void
    {
        $sha3 = self::decode(
            '302706092a864886f70d01010a301aa00d300b0609608648016503040208a109300706032a03040500'
        );

        static::assertInstanceOf(GenericAlgorithmIdentifier::class, $sha3->hashAlgorithm());
        static::assertSame('2.16.840.1.101.3.4.2.8', $sha3->hashAlgorithm()->oid());
        static::assertSame('1.2.3.4', $sha3->maskGenAlgorithm()->oid());
        static::assertNull($sha3->maskGenHashAlgorithm());
    }

    #[Test]
    public function aMaskGenerationFunctionWithoutParametersIsRead(): void
    {
        $hex = '301606092a864886f70d01010a3009a107300506032a0304';
        $algo = self::decode($hex);

        static::assertSame('1.2.3.4', $algo->maskGenAlgorithm()->oid());
        static::assertNull($algo->maskGenHashAlgorithm());
        static::assertSame($hex, bin2hex($algo->toASN1()->toDER()));
    }

    #[Test]
    public function aTrailerFieldOtherThanOneIsRead(): void
    {
        static::assertSame(2, self::decode('301206092a864886f70d01010a3005a303020102')->trailerField());
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function malformedProvider(): Iterator
    {
        yield 'INTEGER' => ['020100'];
        yield 'unknown field' => ['3005a403020101'];
        yield 'fields out of order' => ['300aa203020120a003020101'];
        yield 'field given twice' => ['300aa203020120a203020140'];
        yield 'untagged field' => ['3003020120'];
        yield 'implicit tagging' => ['3003820120'];
        yield 'two elements in an explicit tag' => ['3008a2060201200201ff'];
        yield 'negative salt length' => ['3005a2030201ff'];
        yield 'salt length too large for an int' => ['300ea20c020a01000000000000000000'];
        yield 'hash parameters not NULL' => ['3011a00f300d06096086480165030402010400'];
        yield 'empty hash identifier' => ['3004a0023000'];
        yield 'hash identifier with three elements' => ['3013a011300f060960864801650304020105000500'];
        yield 'MGF1 without a hash' => ['300fa10d300b06092a864886f70d010108'];
        yield 'empty MGF' => ['3004a1023000'];
        yield 'MGF with three elements' => [
            '3020a11e301c06092a864886f70d010108300d060960864801650304020105000500',
        ];
        yield 'MGF1 hash not a SEQUENCE' => ['3011a10f300d06092a864886f70d0101080500'];
        yield 'trailer field not an INTEGER' => ['3004a3020500'];
    }

    #[Test]
    #[DataProvider('malformedProvider')]
    public function malformedParametersAreRefused(string $hex): void
    {
        try {
            RSASSAPSSAlgorithmIdentifier::fromASN1Params(UnspecifiedType::fromDER(hex2bin($hex)));
            static::fail('The parameters were accepted.');
        } catch (DecodeException|UnexpectedValueException $e) {
            static::assertNotSame('', $e->getMessage());
        }
    }

    #[Test]
    public function bothRSAKeyTypesAreSupported(): void
    {
        $algo = self::decode(self::OPENSSL_SHA256);

        static::assertTrue($algo->supportsKeyAlgorithm(RSAEncryptionAlgorithmIdentifier::create()));
        static::assertTrue($algo->supportsKeyAlgorithm($algo));
        static::assertFalse(
            $algo->supportsKeyAlgorithm(
                ECPublicKeyAlgorithmIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1)
            )
        );
    }

    private static function decode(string $hex): RSASSAPSSAlgorithmIdentifier
    {
        $algo = AlgorithmIdentifier::fromASN1(Sequence::fromDER(hex2bin($hex)));
        static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $algo);
        return $algo;
    }
}
