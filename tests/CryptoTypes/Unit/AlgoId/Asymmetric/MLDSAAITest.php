<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\AlgoId\Asymmetric;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifierFactory;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed25519AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA44AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA65AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSA87AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\MLDSAAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\AsymmetricCryptoAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;

/**
 * @internal
 */
final class MLDSAAITest extends TestCase
{
    /**
     * @return Iterator<string, array{MLDSAAlgorithmIdentifier, string, string}>
     */
    public static function provideParameterSets(): Iterator
    {
        yield 'ML-DSA-44' => [MLDSA44AlgorithmIdentifier::create(), '2.16.840.1.101.3.4.3.17', 'id-ml-dsa-44'];
        yield 'ML-DSA-65' => [MLDSA65AlgorithmIdentifier::create(), '2.16.840.1.101.3.4.3.18', 'id-ml-dsa-65'];
        yield 'ML-DSA-87' => [MLDSA87AlgorithmIdentifier::create(), '2.16.840.1.101.3.4.3.19', 'id-ml-dsa-87'];
    }

    /**
     * @return Iterator<string, array{MLDSAAlgorithmIdentifier}>
     */
    public static function provideIdentifiers(): Iterator
    {
        foreach (self::provideParameterSets() as $set => [$ai]) {
            yield $set => [$ai];
        }
    }

    #[Test]
    #[DataProvider('provideParameterSets')]
    public function theIdentifierIsTheOidAlone(MLDSAAlgorithmIdentifier $ai, string $oid, string $name): void
    {
        static::assertSame($oid, $ai->oid());
        static::assertSame($name, $ai->name());
        static::assertSame(Sequence::create(ObjectIdentifier::create($oid))->toDER(), $ai->toASN1()->toDER());
        static::assertInstanceOf(SignatureAlgorithmIdentifier::class, $ai);
        static::assertInstanceOf(AsymmetricCryptoAlgorithmIdentifier::class, $ai);
    }

    #[Test]
    #[DataProvider('provideParameterSets')]
    public function theIdentifierIsDecoded(MLDSAAlgorithmIdentifier $ai, string $oid, string $name): void
    {
        $decoded = AlgorithmIdentifier::fromASN1(Sequence::create(ObjectIdentifier::create($oid)));

        static::assertSame($ai::class, $decoded::class);
        static::assertSame($name, $decoded->name());
        static::assertSame($ai->toASN1()->toDER(), $decoded->toASN1()->toDER());
        static::assertSame($ai::class, AlgorithmIdentifierFactory::create()->getClass($oid));
    }

    #[Test]
    #[DataProvider('provideIdentifiers')]
    public function aSignatureAlgorithmOnlySupportsTheKeyOfItsParameterSet(MLDSAAlgorithmIdentifier $ai): void
    {
        static::assertTrue($ai->supportsKeyAlgorithm($ai));
        foreach (self::provideIdentifiers() as [$other]) {
            static::assertSame($other->oid() === $ai->oid(), $ai->supportsKeyAlgorithm($other));
        }
        static::assertFalse($ai->supportsKeyAlgorithm(Ed25519AlgorithmIdentifier::create()));
    }
}
