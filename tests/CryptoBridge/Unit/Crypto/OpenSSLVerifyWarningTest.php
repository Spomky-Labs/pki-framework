<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoBridge\Unit\Crypto;

use ErrorException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;

/**
 * openssl_verify() warns when the public key cannot be loaded, and an application turning warnings into
 * ErrorException (Laravel, Symfony debug) got an exception that is neither the false of a bad signature nor a
 * RuntimeException out of verify().
 *
 * @internal
 */
final class OpenSSLVerifyWarningTest extends TestCase
{
    #[Test]
    public function anUnloadableKeyFailsTheVerificationUnderAnErrorExceptionHandler(): void
    {
        set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
            throw new ErrorException($str, 0, $no, $file, $line);
        });
        try {
            static::assertFalse(self::csrWithUnloadableKey()->verify());
            $cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));
            static::assertFalse(
                $cert->verify(self::csrWithUnloadableKey()->certificationRequestInfo()->subjectPKInfo())
            );
            $issuer = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-interm-rsa.pem'));
            static::assertTrue($cert->verify($issuer->tbsCertificate()->subjectPublicKeyInfo()));
        } finally {
            restore_error_handler();
        }
    }

    /**
     * A CSR whose rsaEncryption key is an RSAPublicKey holding a single INTEGER, which OpenSSL cannot load.
     */
    private static function csrWithUnloadableKey(): CertificationRequest
    {
        return CertificationRequest::fromDER(hex2bin(
            '308188303402010030143112301006035504030c097265717565737465723017300d06092a864886f70d01010105000306'
            . '003003020105a000300d06092a864886f70d01010b0500034100' . str_repeat('02', 64)
        ));
    }
}
