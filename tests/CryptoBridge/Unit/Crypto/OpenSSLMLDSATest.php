<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoBridge\Unit\Crypto;

use Closure;
use Iterator;
use const OPENSSL_VERSION_NUMBER;
use const PHP_VERSION_ID;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use RuntimeException;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLMLDSA;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA44AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA65AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA87AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSAAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use function strlen;
use Throwable;
use UnexpectedValueException;

/**
 * ML-DSA goes through the OpenSSL extension, which needs PHP 8.4 to sign and verify without a digest and OpenSSL 3.5
 * to know the algorithm. Elsewhere it is reported as unsupported, and no warning reaches the error handler.
 *
 * @internal
 */
final class OpenSSLMLDSATest extends TestCase
{
    /**
     * @return Iterator<string, array{MLDSAAlgorithmIdentifier, string, int}>
     */
    public static function provideParameterSets(): Iterator
    {
        yield 'ML-DSA-44' => [MLDSA44AlgorithmIdentifier::create(), 'ml-dsa-44', 2420];
        yield 'ML-DSA-65' => [MLDSA65AlgorithmIdentifier::create(), 'ml-dsa-65', 3309];
        yield 'ML-DSA-87' => [MLDSA87AlgorithmIdentifier::create(), 'ml-dsa-87', 4627];
    }

    /**
     * @return Iterator<string, array{MLDSAAlgorithmIdentifier, string}>
     */
    public static function provideKeys(): Iterator
    {
        foreach (self::provideParameterSets() as $set => [$algo, $name]) {
            yield $set => [$algo, $name];
        }
    }

    /**
     * @return Iterator<string, array{MLDSAAlgorithmIdentifier}>
     */
    public static function provideAlgorithms(): Iterator
    {
        foreach (self::provideParameterSets() as $set => [$algo]) {
            yield $set => [$algo];
        }
    }

    #[Test]
    #[DataProvider('provideAlgorithms')]
    public function theSupportFollowsThePHPAndOpenSSLVersions(MLDSAAlgorithmIdentifier $algo): void
    {
        (new ReflectionProperty(OpenSSLMLDSA::class, 'support'))->setValue(null, []);

        [$supported, $errors] = self::collectErrors(
            static fn (): bool => (new OpenSSLCrypto())->supportsSignatureAlgorithm($algo)
        );

        static::assertSame(PHP_VERSION_ID >= 80400 && OPENSSL_VERSION_NUMBER >= 0x30500000, $supported);
        static::assertSame([], $errors);
    }

    #[Test]
    #[DataProvider('provideParameterSets')]
    public function aSignatureVerifies(MLDSAAlgorithmIdentifier $algo, string $name, int $length): void
    {
        self::requireSupport($algo);
        $crypto = new OpenSSLCrypto();
        $key = self::privateKeyInfo($name . '-seed');
        $publicKey = PublicKeyInfo::fromPEM(self::pem($name . '-public'));

        [$signature, $errors] = self::collectErrors(static fn (): Signature => $crypto->sign('data', $key, $algo));

        static::assertSame($length, strlen($signature->bitString()->string()));
        static::assertTrue($crypto->verify('data', $signature, $publicKey, $algo));
        static::assertFalse($crypto->verify('other data', $signature, $publicKey, $algo));
        static::assertSame([], $errors);
    }

    #[Test]
    #[DataProvider('provideKeys')]
    public function eachFormOfThePrivateKeySigns(MLDSAAlgorithmIdentifier $algo, string $name): void
    {
        self::requireSupport($algo);
        $crypto = new OpenSSLCrypto();
        $publicKey = PublicKeyInfo::fromPEM(self::pem($name . '-public'));

        foreach (['seed', 'expanded', 'both'] as $form) {
            $signature = $crypto->sign('data', self::privateKeyInfo($name . '-' . $form), $algo);

            static::assertTrue($crypto->verify('data', $signature, $publicKey, $algo), $form);
        }
    }

    /**
     * @return Iterator<string, array{Closure(string): string}>
     */
    public static function provideAlteredSignatures(): Iterator
    {
        yield 'empty' => [
            static fn (string $signature): string => '',
        ];
        yield 'truncated' => [
            static fn (string $signature): string => substr($signature, 0, -1),
        ];
        yield 'extended' => [
            static fn (string $signature): string => $signature . "\0",
        ];
        yield 'flipped bit' => [
            static fn (string $signature): string => ($signature[0] ^ "\1") . substr($signature, 1),
        ];
        yield 'zeros' => [
            static fn (string $signature): string => str_repeat("\0", strlen($signature)),
        ];
    }

    /**
     * @param Closure(string): string $alter
     */
    #[Test]
    #[DataProvider('provideAlteredSignatures')]
    public function anAlteredSignatureDoesNotVerify(Closure $alter): void
    {
        $algo = MLDSA44AlgorithmIdentifier::create();
        self::requireSupport($algo);
        $crypto = new OpenSSLCrypto();
        $signature = $crypto->sign('data', self::privateKeyInfo('ml-dsa-44-seed'), $algo);
        $altered = Signature::fromSignatureData($alter($signature->bitString()->string()), $algo);

        [$valid, $errors] = self::collectErrors(static fn (): bool => $crypto->verify(
            'data',
            $altered,
            PublicKeyInfo::fromPEM(self::pem('ml-dsa-44-public')),
            $algo
        ));

        static::assertFalse($valid);
        static::assertSame([], $errors);
    }

    #[Test]
    public function aKeyOfAnotherParameterSetIsRefused(): void
    {
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Signature algorithm id-ml-dsa-44 does not support key algorithm id-ml-dsa-65.');
        (new OpenSSLCrypto())->verify(
            'data',
            Signature::fromSignatureData(str_repeat("\0", 2420), MLDSA44AlgorithmIdentifier::create()),
            PublicKeyInfo::fromPEM(self::pem('ml-dsa-65-public')),
            MLDSA44AlgorithmIdentifier::create()
        );
    }

    #[Test]
    public function aPublicKeyOpenSSLCannotLoadIsAFailureWithoutWarning(): void
    {
        $algo = MLDSA44AlgorithmIdentifier::create();
        self::requireSupport($algo);
        $publicKey = PublicKeyInfo::create($algo, BitString::create(str_repeat("\0", 1311)));

        [$exception, $errors] = self::collectErrors(static function () use ($algo, $publicKey): ?Throwable {
            try {
                (new OpenSSLCrypto())->verify(
                    'data',
                    Signature::fromSignatureData(str_repeat("\0", 2420), $algo),
                    $publicKey,
                    $algo
                );
            } catch (Throwable $e) {
                return $e;
            }
            return null;
        });

        static::assertInstanceOf(RuntimeException::class, $exception);
        static::assertMatchesRegularExpression('/^Failed to load the public key: .+/', $exception->getMessage());
        static::assertSame([], $errors);
        static::assertFalse(openssl_error_string());
    }

    /**
     * RFC 9881 appendix C.4: a seed that does not give the expanded key, and two expanded keys that do not match the
     * public key they hold the hash of. OpenSSL refuses all three.
     *
     * @return Iterator<string, array{string}>
     */
    public static function provideInconsistentKeys(): Iterator
    {
        yield 'seed and expanded key' => ['ml-dsa-44-inconsistent-seed'];
        yield 'public key hash' => ['ml-dsa-44-inconsistent-tr'];
        yield 'low bits of t' => ['ml-dsa-44-inconsistent-t0'];
    }

    #[Test]
    #[DataProvider('provideInconsistentKeys')]
    public function anInconsistentPrivateKeyDoesNotSign(string $name): void
    {
        $algo = MLDSA44AlgorithmIdentifier::create();
        self::requireSupport($algo);

        [$exception, $errors] = self::collectErrors(static function () use ($algo, $name): ?Throwable {
            try {
                (new OpenSSLCrypto())->sign('data', self::privateKeyInfo($name), $algo);
            } catch (Throwable $e) {
                return $e;
            }
            return null;
        });

        static::assertInstanceOf(RuntimeException::class, $exception);
        static::assertMatchesRegularExpression('/^Failed to load the private key: .+/', $exception->getMessage());
        static::assertSame([], $errors);
        static::assertFalse(openssl_error_string());
    }

    #[Test]
    #[DataProvider('provideKeys')]
    public function anUnsupportedRuntimeSaysSoWithoutWarning(MLDSAAlgorithmIdentifier $algo, string $name): void
    {
        if ((new OpenSSLCrypto())->supportsSignatureAlgorithm($algo)) {
            static::markTestSkipped('This runtime signs and verifies ML-DSA.');
        }
        $crypto = new OpenSSLCrypto();

        [$signing, $errors] = self::collectErrors(static function () use ($crypto, $algo, $name): ?Throwable {
            try {
                $crypto->sign('data', self::privateKeyInfo($name . '-seed'), $algo);
            } catch (Throwable $e) {
                return $e;
            }
            return null;
        });
        [$verification, $moreErrors] = self::collectErrors(static function () use ($crypto, $algo, $name): ?Throwable {
            try {
                $crypto->verify(
                    'data',
                    Signature::fromSignatureData('signature', $algo),
                    PublicKeyInfo::fromPEM(self::pem($name . '-public')),
                    $algo
                );
            } catch (Throwable $e) {
                return $e;
            }
            return null;
        });

        static::assertInstanceOf(UnexpectedValueException::class, $signing);
        static::assertSame(
            $algo->name() . ' signing is not supported by this PHP runtime: it needs PHP 8.4 and OpenSSL 3.5 or later.',
            $signing->getMessage()
        );
        static::assertInstanceOf(UnexpectedValueException::class, $verification);
        static::assertSame(
            $algo->name() . ' verification is not supported by this PHP runtime: it needs PHP 8.4 and OpenSSL 3.5 or '
            . 'later.',
            $verification->getMessage()
        );
        static::assertSame([], [...$errors, ...$moreErrors]);
    }

    private static function requireSupport(MLDSAAlgorithmIdentifier $algo): void
    {
        if (! (new OpenSSLCrypto())->supportsSignatureAlgorithm($algo)) {
            static::markTestSkipped('This runtime cannot sign and verify ML-DSA: it needs PHP 8.4 and OpenSSL 3.5.');
        }
    }

    /**
     * Run the callable, collecting every error it raises, those silenced with @ included.
     *
     * @template T
     *
     * @param callable(): T $run
     *
     * @return array{T, list<string>}
     */
    private static function collectErrors(callable $run): array
    {
        $errors = [];
        set_error_handler(static function (int $errno, string $message) use (&$errors): bool {
            $errors[] = $message;
            return true;
        });

        try {
            $result = $run();
        } finally {
            restore_error_handler();
        }

        return [$result, $errors];
    }

    private static function pem(string $name): PEM
    {
        return PEM::fromFile(TEST_ASSETS_DIR . '/rfc9881/' . $name . '.pem');
    }

    private static function privateKeyInfo(string $name): PrivateKeyInfo
    {
        return PrivateKeyInfo::fromPEM(self::pem($name));
    }
}
