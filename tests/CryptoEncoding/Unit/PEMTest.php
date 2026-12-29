<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoEncoding\Unit;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use function strval;
use UnexpectedValueException;

/**
 * @internal
 */
final class PEMTest extends TestCase
{
    #[Test]
    public function fromString(): void
    {
        $str = file_get_contents(TEST_ASSETS_DIR . '/public_key.pem');
        $pem = PEM::fromString($str);
        static::assertInstanceOf(PEM::class, $pem);
    }

    #[Test]
    public function fromFile(): PEM
    {
        $pem = PEM::fromFile(TEST_ASSETS_DIR . '/public_key.pem');
        static::assertInstanceOf(PEM::class, $pem);
        return $pem;
    }

    #[Test]
    #[Depends('fromFile')]
    public function type(PEM $pem): void
    {
        static::assertSame(PEM::TYPE_PUBLIC_KEY, $pem->type());
    }

    #[Test]
    public function data(): void
    {
        $data = 'payload';
        $encoded = base64_encode($data);
        $str = <<<CODE_SAMPLE
-----BEGIN TEST-----
{$encoded}
-----END TEST-----
CODE_SAMPLE;
        static::assertSame($data, PEM::fromString($str)->data());
    }

    #[Test]
    public function invalidPEM(): void
    {
        $this->expectException(UnexpectedValueException::class);
        PEM::fromString('invalid');
    }

    #[Test]
    public function invalidPEMData(): void
    {
        $str = <<<'CODE_SAMPLE'
-----BEGIN TEST-----
%%%
-----END TEST-----
CODE_SAMPLE;
        $this->expectException(UnexpectedValueException::class);
        PEM::fromString($str);
    }

    #[Test]
    public function invalidFile(): void
    {
        $this->expectException(RuntimeException::class);
        PEM::fromFile(TEST_ASSETS_DIR . '/nonexistent');
    }

    #[Test]
    #[Depends('fromFile')]
    public function string(PEM $pem): void
    {
        static::assertIsString($pem->string());
    }

    #[Test]
    #[Depends('fromFile')]
    public function toStringMethod(PEM $pem): void
    {
        static::assertIsString(strval($pem));
    }
}
