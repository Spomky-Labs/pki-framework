<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoBridge\Unit\Crypto;

use function chr;
use const E_ALL;
use const E_DEPRECATED;
use const E_USER_DEPRECATED;
use ErrorException;
use function is_array;
use Iterator;
use const OPENSSL_VERSION_NUMBER;
use const PHP_VERSION_ID;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed25519AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed448AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use function strlen;
use UnexpectedValueException;

/**
 * OpenSSLCrypto asks openssl_verify(), once per EdDSA algorithm, whether it can verify RFC 8032's test vector with 0
 * as the digest method. PHP 8.3 and older do not take 0 and raise "Unknown digest algorithm", silenced with @: under
 * an error handler that turns every warning into an ErrorException without checking error_reporting(), the first
 * EdDSA verification, signature or support query of a process threw it.
 *
 * The answers are kept in a static property, so each test empties it first, through reflection, for the probe to run
 * inside the call under test, and puts the previous answers back afterwards. Next to the absence of a warning, the
 * answers must stay those of every runtime: Ed25519 is verified on every one, through ext-sodium where the OpenSSL
 * extension has no EdDSA, while Ed448 and EdDSA signing need the OpenSSL extension of PHP 8.4 or later, built against
 * OpenSSL 3.0 or later.
 *
 * @internal
 */
final class OpenSSLEdDSAProbeWarningTest extends TestCase
{
    /**
     * RFC 8032 sect. 7.1 test 1 and sect. 7.4 "Blank": the private key, the public key and the signature of the empty
     * message.
     */
    private const VECTORS = [
        'ed25519' => [
            'key' => '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
            'spki' => '302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
            'signature' => 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970'
                . '1cf9b46bd25bf5f0595bbe24655141438e7a100b',
        ],
        'ed448' => [
            'key' => '6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b9449'
                . '2f8f032e7549a20098f95b',
            'spki' => '3043300506032b6571033a005fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124'
                . '769b46c7061bd6783df1e50f6cd1fa1abeafe8256180',
            'signature' => '533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22'
                . 'ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530'
                . 'a113a0f4dbb61149f05a7363268c71d95808ff2e652600',
        ],
    ];

    /**
     * @var array<string, bool>
     */
    private array $previousAnswers = [];

    protected function setUp(): void
    {
        parent::setUp();
        $answers = self::answers()->getValue();
        $this->previousAnswers = is_array($answers) ? $answers : [];
        self::answers()->setValue(null, []);
    }

    protected function tearDown(): void
    {
        self::answers()->setValue(null, $this->previousAnswers);
        parent::tearDown();
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function provideAlgorithms(): Iterator
    {
        yield 'Ed25519' => ['ed25519'];
        yield 'Ed448' => ['ed448'];
    }

    #[Test]
    #[DataProvider('provideAlgorithms')]
    public function theFirstEdDSAVerificationRaisesNoWarning(string $type): void
    {
        $crypto = new OpenSSLCrypto();
        $algo = self::algorithm($type);
        $key = PublicKeyInfo::fromDER((string) hex2bin(self::VECTORS[$type]['spki']));
        $signature = Signature::fromSignatureData((string) hex2bin(self::VECTORS[$type]['signature']), $algo);
        if ($type === 'ed448' && ! self::opensslHasEdDSA()) {
            $this->expectException(UnexpectedValueException::class);
            $this->expectExceptionMessage('verification is not supported by this PHP runtime');
        }

        static::assertTrue(
            self::underErrorExceptionHandler(static fn (): bool => $crypto->verify('', $signature, $key, $algo))
        );
        static::assertFalse(
            self::underErrorExceptionHandler(static fn (): bool => $crypto->verify('altered', $signature, $key, $algo))
        );
    }

    #[Test]
    #[DataProvider('provideAlgorithms')]
    public function theFirstEdDSASignatureRaisesNoWarning(string $type): void
    {
        $crypto = new OpenSSLCrypto();
        $algo = self::algorithm($type);
        $seed = (string) hex2bin(self::VECTORS[$type]['key']);
        $key = PrivateKeyInfo::create($algo, "\x04" . chr(strlen($seed)) . $seed);
        if (! self::opensslHasEdDSA()) {
            $this->expectException(UnexpectedValueException::class);
            $this->expectExceptionMessage('signing is not supported by this PHP runtime');
        }

        $signature = self::underErrorExceptionHandler(static fn (): Signature => $crypto->sign('', $key, $algo));

        static::assertSame(self::VECTORS[$type]['signature'], bin2hex($signature->bitString()->string()));
    }

    #[Test]
    #[DataProvider('provideAlgorithms')]
    public function theFirstEdDSASupportQueryRaisesNoWarning(string $type): void
    {
        $crypto = new OpenSSLCrypto();
        $algo = self::algorithm($type);

        static::assertSame(
            $type === 'ed25519' || self::opensslHasEdDSA(),
            self::underErrorExceptionHandler(static fn (): bool => $crypto->supportsSignatureAlgorithm($algo))
        );
    }

    /**
     * Runs the call under an error handler that turns any warning or notice into an ErrorException, without
     * checking error_reporting(), so that a warning silenced with @ throws as well, then restores the previous
     * handler whatever happens. Deprecations are left to PHPUnit, since frameworks log them rather than throw.
     *
     * @template T
     *
     * @param callable(): T $call
     *
     * @return T
     */
    private static function underErrorExceptionHandler(callable $call): mixed
    {
        set_error_handler(static function (int $no, string $str, string $file, int $line): never {
            throw new ErrorException($str, 0, $no, $file, $line);
        }, E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);
        try {
            return $call();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * Whether the OpenSSL extension of this runtime signs and verifies EdDSA: PHP 8.4 or later, built against OpenSSL
     * 3.0 or later.
     */
    private static function opensslHasEdDSA(): bool
    {
        return PHP_VERSION_ID >= 80400 && OPENSSL_VERSION_NUMBER >= 0x30000000;
    }

    /**
     * The answers OpenSSLCrypto keeps about the EdDSA support of the OpenSSL extension.
     */
    private static function answers(): ReflectionProperty
    {
        return new ReflectionProperty(OpenSSLCrypto::class, 'opensslEdDSASupport');
    }

    private static function algorithm(string $type): Ed25519AlgorithmIdentifier|Ed448AlgorithmIdentifier
    {
        return $type === 'ed25519' ? Ed25519AlgorithmIdentifier::create() : Ed448AlgorithmIdentifier::create();
    }
}
