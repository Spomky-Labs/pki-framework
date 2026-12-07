<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoBridge\Unit\Crypto;

use function chr;
use Iterator;
use const OPENSSL_NO_PADDING;
use OpenSSLAsymmetricKey;
use function ord;
use function pack;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\HashAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA1AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA512AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\RSASSAPSSAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\RSASignature;
use function sprintf;
use function str_repeat;
use function strcmp;
use function strlen;
use function substr;

/**
 * OpenSSLCrypto::verify() on RSASSA-PSS signatures, held to what `openssl dgst -verify` decides: modulus sizes whose
 * encoded message is shorter than the modulus or starts with unused bits, the largest salt a key can hold, encoded
 * messages that break one rule of EMSA-PSS-VERIFY, and signature values of the wrong size.
 *
 * @internal
 */
final class RSASSAPSSVerificationTest extends TestCase
{
    private const DATA = 'RSASSA-PSS';

    private static ?string $dir = null;

    public static function setUpBeforeClass(): void
    {
        $output = [];
        $status = 1;
        exec('openssl version 2>/dev/null', $output, $status);
        if ($status === 0) {
            self::$dir = sys_get_temp_dir() . '/pki-rsassa-pss-verify-' . bin2hex(random_bytes(8));
            mkdir(self::$dir);
        }
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$dir !== null) {
            array_map(unlink(...), glob(self::$dir . '/*') ?: []);
            rmdir(self::$dir);
        }
        self::$dir = null;
    }

    /**
     * @return Iterator<string, array{int}>
     */
    public static function modulusSizeProvider(): Iterator
    {
        yield '1025 bits, the encoded message is one octet shorter than the modulus' => [1025];
        yield '1026 bits' => [1026];
        yield '1031 bits' => [1031];
        yield '1032 bits' => [1032];
        yield '2049 bits' => [2049];
    }

    #[Test]
    #[DataProvider('modulusSizeProvider')]
    public function signaturesVerifyWhateverTheModulusSize(int $bits): void
    {
        $keyFile = self::directory() . '/key-' . $bits . '.pem';
        self::openssl(
            sprintf('genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:%d -out %s', $bits, escapeshellarg($keyFile))
        );
        $public = self::publicKey($keyFile);
        $emLen = intdiv($bits + 6, 8);

        foreach ([
            ['sha256', 0, 'sha256'],
            ['sha256', 32, 'sha1'],
            ['sha1', 20, 'sha1'],
            ['sha512', $emLen - 66, 'sha512'],
        ] as [$hash, $saltLength, $maskGenHash]) {
            $signature = self::sign($keyFile, $hash, $saltLength, $maskGenHash);
            $algo = self::algorithm($hash, $saltLength, $maskGenHash);

            static::assertTrue(self::verify($signature, $public, $algo));
            static::assertFalse(self::verify($signature, $public, $algo, self::DATA . '!'));
        }
    }

    #[Test]
    public function aSaltLongerThanTheKeyCanHoldDoesNotVerify(): void
    {
        $keyFile = self::keyFile();
        $public = self::publicKey($keyFile);
        $signature = self::sign($keyFile, 'sha256', 222, 'sha256');

        static::assertTrue(self::verify($signature, $public, self::algorithm('sha256', 222, 'sha256')));
        foreach ([223, 224, 256, 100000] as $saltLength) {
            static::assertFalse(self::verify($signature, $public, self::algorithm('sha256', $saltLength, 'sha256')));
        }
    }

    #[Test]
    public function aSignatureValueOfTheWrongSizeOrOutOfRangeDoesNotVerify(): void
    {
        $keyFile = self::keyFile();
        $public = self::publicKey($keyFile);
        $algo = self::algorithm('sha256', 32, 'sha256');
        $signature = self::sign($keyFile, 'sha256', 32, 'sha256');
        $n = self::modulus(self::privateKey($keyFile));

        static::assertTrue(self::verify($signature, $public, $algo));
        foreach ([
            substr($signature, 1),
            "\0" . $signature,
            $signature . "\0",
            $n,
            str_repeat("\xff", strlen($n)),
            str_repeat("\0", strlen($n)),
            '',
        ] as $value) {
            static::assertFalse(self::verify($value, $public, $algo));
        }
    }

    /**
     * @return Iterator<string, array{string, bool}>
     */
    public static function encodingProvider(): Iterator
    {
        yield 'well formed' => ['', true];
        yield 'trailer octet other than 0xbc' => ['trailer', false];
        yield 'non-zero padding' => ['padding', false];
        yield 'no 0x01 octet after the padding' => ['separator', false];
        yield 'leftmost bit set' => ['leftmost bit', false];
        yield 'hash of other content' => ['content', false];
    }

    #[Test]
    #[DataProvider('encodingProvider')]
    public function eachRuleOfTheEncodedMessageIsChecked(string $defect, bool $valid): void
    {
        $keyFile = self::keyFile();
        $key = self::privateKey($keyFile);
        $signature = '';

        static::assertTrue(openssl_private_encrypt(
            self::encode(self::modulus($key), $defect),
            $signature,
            $key,
            OPENSSL_NO_PADDING
        ));
        static::assertSame($valid, self::opensslVerifies($keyFile, $signature, 'sha256', 32, 'sha256'));
        static::assertSame(
            $valid,
            self::verify($signature, self::publicKey($keyFile), self::algorithm('sha256', 32, 'sha256'))
        );
    }

    /**
     * EMSA-PSS-ENCODE of DATA with SHA-256, MGF1 with SHA-256 and 32 octets of salt, for a modulus of a multiple of 8
     * bits, with the given defect. The salt changes until the encoded message is below the modulus.
     */
    private static function encode(string $n, string $defect): string
    {
        $emLen = strlen($n);
        $mHash = hash('sha256', $defect === 'content' ? self::DATA . '!' : self::DATA, true);
        for ($i = 0; $i < 1000; ++$i) {
            $salt = hash('sha256', 'salt ' . $i, true);
            $h = hash('sha256', "\0\0\0\0\0\0\0\0" . $mHash . $salt, true);
            $db = str_repeat("\0", $emLen - 66) . "\x01" . $salt;
            if ($defect === 'padding') {
                $db[1] = "\x01";
            }
            if ($defect === 'separator') {
                $db[$emLen - 66] = "\x02";
            }
            $mask = '';
            for ($counter = 0; strlen($mask) < $emLen - 33; ++$counter) {
                $mask .= hash('sha256', $h . pack('N', $counter), true);
            }
            $maskedDB = $db ^ substr($mask, 0, $emLen - 33);
            $maskedDB[0] = chr((ord($maskedDB[0]) & 0x7F) | ($defect === 'leftmost bit' ? 0x80 : 0));
            $em = $maskedDB . $h . ($defect === 'trailer' ? "\xbd" : "\xbc");
            if (strcmp($em, $n) < 0) {
                return $em;
            }
        }
        static::fail('No salt gives an encoded message below the modulus.');
    }

    private static function verify(
        string $signature,
        PublicKeyInfo $public,
        RSASSAPSSAlgorithmIdentifier $algo,
        string $data = self::DATA
    ): bool {
        return (new OpenSSLCrypto())->verify($data, RSASignature::fromSignatureString($signature), $public, $algo);
    }

    private static function algorithm(string $hash, int $saltLength, string $maskGenHash): RSASSAPSSAlgorithmIdentifier
    {
        return RSASSAPSSAlgorithmIdentifier::create(
            self::hashAlgorithm($hash),
            self::hashAlgorithm($maskGenHash),
            $saltLength
        );
    }

    private static function hashAlgorithm(string $name): HashAlgorithmIdentifier
    {
        return match ($name) {
            'sha1' => SHA1AlgorithmIdentifier::create(),
            'sha256' => SHA256AlgorithmIdentifier::create(),
            'sha512' => SHA512AlgorithmIdentifier::create(),
        };
    }

    /**
     * The 2048 bit test key, whose encoded message is as long as its modulus.
     */
    private static function keyFile(): string
    {
        self::directory();

        return TEST_ASSETS_DIR . '/certs/keys/acme-interm-rsa.pem';
    }

    private static function privateKey(string $keyFile): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_private((string) file_get_contents($keyFile));
        static::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);

        return $key;
    }

    private static function publicKey(string $keyFile): PublicKeyInfo
    {
        $details = openssl_pkey_get_details(self::privateKey($keyFile));
        static::assertIsArray($details);
        static::assertIsString($details['key']);

        return PublicKeyInfo::fromPEM(PEM::fromString($details['key']));
    }

    private static function modulus(OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key);
        static::assertIsArray($details);
        static::assertIsString($details['rsa']['n']);

        return $details['rsa']['n'];
    }

    private static function sign(string $keyFile, string $hash, int $saltLength, string $maskGenHash): string
    {
        $dir = self::directory();
        file_put_contents($dir . '/data', self::DATA);
        self::openssl(sprintf(
            'dgst -%s -sign %s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d -sigopt rsa_mgf1_md:%s -out %s %s',
            $hash,
            escapeshellarg($keyFile),
            $saltLength,
            $maskGenHash,
            escapeshellarg($dir . '/signature'),
            escapeshellarg($dir . '/data')
        ));

        return (string) file_get_contents($dir . '/signature');
    }

    private static function opensslVerifies(
        string $keyFile,
        string $signature,
        string $hash,
        int $saltLength,
        string $maskGenHash
    ): bool {
        $dir = self::directory();
        file_put_contents($dir . '/data', self::DATA);
        file_put_contents($dir . '/signature', $signature);
        $output = [];
        $status = 1;
        exec(sprintf(
            'openssl dgst -%s -prverify %s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d '
            . '-sigopt rsa_mgf1_md:%s -signature %s %s 2>/dev/null',
            $hash,
            escapeshellarg($keyFile),
            $saltLength,
            $maskGenHash,
            escapeshellarg($dir . '/signature'),
            escapeshellarg($dir . '/data')
        ), $output, $status);

        return $status === 0;
    }

    private static function openssl(string $command): void
    {
        $output = [];
        $status = 1;
        exec('openssl ' . $command . ' 2>/dev/null', $output, $status);
        if ($status !== 0) {
            static::fail('openssl ' . $command . ' failed.');
        }
    }

    private static function directory(): string
    {
        if (self::$dir === null) {
            static::markTestSkipped('The openssl command line tool is not available.');
        }

        return self::$dir;
    }
}
