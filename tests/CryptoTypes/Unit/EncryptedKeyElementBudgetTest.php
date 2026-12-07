<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\TooManyElementsException;
use SpomkyLabs\Pki\ASN1\Util\ElementBudget;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EncryptedPrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use function sprintf;

/**
 * A decrypted key that goes beyond the element limit is refused as such, not reported as a wrong password.
 *
 * @internal
 */
final class EncryptedKeyElementBudgetTest extends TestCase
{
    protected function tearDown(): void
    {
        parent::tearDown();
        Element::setMaxElements(null);
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function traditionalKeys(): iterable
    {
        yield 'EC key, refused while checking the plaintext or while reading the key' => ['legacy_ec_des3.pem', 6];
        yield 'RSA key, refused while checking the plaintext' => ['legacy_rsa_aes128.pem', 9];
    }

    #[Test]
    #[DataProvider('traditionalKeys')]
    public function aTraditionalKeyBeyondTheLimitIsRefused(string $file, int $highestRefusedLimit): void
    {
        $pem = PEM::fromFile(TEST_ASSETS_DIR . '/encrypted/' . $file);
        for ($limit = 1; $limit <= $highestRefusedLimit; ++$limit) {
            Element::setMaxElements($limit);
            try {
                PrivateKeyInfo::fromEncryptedPEM($pem, 'password');
                static::fail(sprintf('The key should have been refused with a limit of %d.', $limit));
            } catch (TooManyElementsException) {
            }
            static::assertNull(ElementBudget::current());
        }

        Element::setMaxElements($highestRefusedLimit + 1);
        static::assertInstanceOf(PrivateKeyInfo::class, PrivateKeyInfo::fromEncryptedPEM($pem, 'password'));
    }

    #[Test]
    public function aPKCS8KeyBeyondTheLimitIsRefused(): void
    {
        $encrypted = EncryptedPrivateKeyInfo::fromPEM(
            PEM::fromFile(TEST_ASSETS_DIR . '/encrypted/ed25519_aes256_sha256.pem')
        );
        Element::setMaxElements(5);
        static::assertInstanceOf(PrivateKeyInfo::class, $encrypted->decrypt('password'));

        Element::setMaxElements(4);
        $this->expectException(TooManyElementsException::class);
        $encrypted->decrypt('password');
    }
}
