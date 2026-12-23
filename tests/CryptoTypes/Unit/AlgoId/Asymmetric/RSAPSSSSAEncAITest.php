<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoTypes\Unit\AlgoId\Asymmetric;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\RSAPSSSSAEncryptionAlgorithmIdentifier;
use UnexpectedValueException;

/**
 * The parameters of id-RSASSA-PSS are absent or RSASSA-PSS-params, never NULL, and OpenSSL refuses a key whose
 * algorithm identifier carries NULL.
 *
 * @see https://tools.ietf.org/html/rfc4055#section-3.1
 *
 * @internal
 */
final class RSAPSSSSAEncAITest extends TestCase
{
    #[Test]
    public function itIsEncodedWithoutParameters(): void
    {
        // When
        $der = RSAPSSSSAEncryptionAlgorithmIdentifier::create()->toASN1()->toDER();

        // Then
        static::assertSame('300b06092a864886f70d01010a', bin2hex($der));
    }

    #[Test]
    public function absentParametersAreRead(): void
    {
        // When
        $algo = RSAPSSSSAEncryptionAlgorithmIdentifier::fromASN1Params();

        // Then
        static::assertSame(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION, $algo->oid());
        static::assertSame('rsassa-pss', $algo->name());
    }

    #[Test]
    public function theNullParametersEarlierVersionsWroteAreStillRead(): void
    {
        // When
        $algo = RSAPSSSSAEncryptionAlgorithmIdentifier::fromASN1Params(UnspecifiedType::create(NullType::create()));

        // Then
        static::assertSame(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION, $algo->oid());
        static::assertSame('300b06092a864886f70d01010a', bin2hex($algo->toASN1()->toDER()));
    }

    #[Test]
    public function otherParametersAreStillRefused(): void
    {
        // Then
        $this->expectException(UnexpectedValueException::class);

        // When
        RSAPSSSSAEncryptionAlgorithmIdentifier::fromASN1Params(UnspecifiedType::create(Integer::create(1)));
    }
}
