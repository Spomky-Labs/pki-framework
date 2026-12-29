<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\AlgoId\Cipher;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\AES256CBCAlgorithmIdentifier;
use UnexpectedValueException;

/**
 * @internal
 */
final class AES256CBCAITest extends TestCase
{
    private const IV = '0123456789abcdef';

    #[Test]
    public function encode(): Sequence
    {
        $ai = AES256CBCAlgorithmIdentifier::create(self::IV);
        $seq = $ai->toASN1();
        static::assertInstanceOf(Sequence::class, $seq);
        return $seq;
    }

    #[Test]
    #[Depends('encode')]
    public function decode(Sequence $seq): AES256CBCAlgorithmIdentifier
    {
        $ai = AlgorithmIdentifier::fromASN1($seq);
        static::assertInstanceOf(AES256CBCAlgorithmIdentifier::class, $ai);
        return $ai;
    }

    #[Test]
    #[Depends('decode')]
    public function iV(AES256CBCAlgorithmIdentifier $ai): void
    {
        static::assertSame(self::IV, $ai->initializationVector());
    }

    #[Test]
    #[Depends('encode')]
    public function decodeNoParamsFail(Sequence $seq): void
    {
        $seq = $seq->withoutElement(1);
        $this->expectException(UnexpectedValueException::class);
        AlgorithmIdentifier::fromASN1($seq);
    }

    #[Test]
    #[Depends('decode')]
    public function blockSize(AES256CBCAlgorithmIdentifier $ai): void
    {
        static::assertSame(16, $ai->blockSize());
    }

    #[Test]
    #[Depends('decode')]
    public function keySize(AES256CBCAlgorithmIdentifier $ai): void
    {
        static::assertSame(32, $ai->keySize());
    }

    #[Test]
    public function invalidIVSizeFail(): void
    {
        $this->expectException(UnexpectedValueException::class);
        AES256CBCAlgorithmIdentifier::create('1234');
    }

    #[Test]
    #[Depends('decode')]
    public function verifyName(?AlgorithmIdentifier $algo = null): void
    {
        static::assertIsString($algo->name());
    }
}
