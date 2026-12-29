<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoEncoding\Unit;

use LogicException;
use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoEncoding\PEMBundle;
use function strval;
use UnexpectedValueException;

/**
 * @internal
 */
final class PEMBundleTest extends TestCase
{
    #[Test]
    public function bundle(): PEMBundle
    {
        $bundle = PEMBundle::fromFile(TEST_ASSETS_DIR . '/cacert.pem');
        static::assertInstanceOf(PEMBundle::class, $bundle);
        return $bundle;
    }

    #[Test]
    #[Depends('bundle')]
    public function all(PEMBundle $bundle): void
    {
        static::assertContainsOnlyInstancesOf(PEM::class, $bundle->all());
    }

    #[Test]
    #[Depends('bundle')]
    public function first(PEMBundle $bundle): void
    {
        static::assertInstanceOf(PEM::class, $bundle->first());
        static::assertEquals($bundle->all()[0], $bundle->first());
    }

    #[Test]
    #[Depends('bundle')]
    public function last(PEMBundle $bundle): void
    {
        static::assertInstanceOf(PEM::class, $bundle->last());
        static::assertEquals($bundle->all()[149], $bundle->last());
    }

    #[Test]
    #[Depends('bundle')]
    public function countMethod(PEMBundle $bundle): void
    {
        static::assertCount(150, $bundle);
    }

    #[Test]
    #[Depends('bundle')]
    public function iterator(PEMBundle $bundle): void
    {
        $values = [];
        foreach ($bundle as $pem) {
            $values[] = $pem;
        }
        static::assertContainsOnlyInstancesOf(PEM::class, $values);
    }

    #[Test]
    #[Depends('bundle')]
    public function string(PEMBundle $bundle): void
    {
        static::assertIsString($bundle->string());
    }

    #[Test]
    #[Depends('bundle')]
    public function toStringMethod(PEMBundle $bundle): void
    {
        static::assertIsString(strval($bundle));
    }

    #[Test]
    public function invalidPEM(): void
    {
        $this->expectException(UnexpectedValueException::class);
        PEMBundle::fromString('invalid');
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
        PEMBundle::fromString($str);
    }

    #[Test]
    public function invalidFile(): void
    {
        $this->expectException(RuntimeException::class);
        PEMBundle::fromFile(TEST_ASSETS_DIR . '/nonexistent');
    }

    #[Test]
    public function firstEmptyFail(): void
    {
        $bundle = PEMBundle::create();
        $this->expectException(LogicException::class);
        $bundle->first();
    }

    #[Test]
    public function lastEmptyFail(): void
    {
        $bundle = PEMBundle::create();
        $this->expectException(LogicException::class);
        $bundle->last();
    }

    #[Test]
    #[Depends('bundle')]
    public function withPEMs(PEMBundle $bundle): void
    {
        $bundle = $bundle->withPEMs(PEM::create('TEST', 'data'));
        static::assertCount(151, $bundle);
    }
}
