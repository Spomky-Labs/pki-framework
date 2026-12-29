<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Unit\Certificate\Extension;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\X509\Certificate\Extension\ExtendedKeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;

/**
 * @internal
 */
final class ExtendedKeyUsageTest extends TestCase
{
    #[Test]
    public function create(): ExtendedKeyUsageExtension
    {
        $ext = ExtendedKeyUsageExtension::create(
            true,
            ExtendedKeyUsageExtension::OID_SERVER_AUTH,
            ExtendedKeyUsageExtension::OID_CLIENT_AUTH
        );
        static::assertInstanceOf(ExtendedKeyUsageExtension::class, $ext);
        return $ext;
    }

    #[Test]
    #[Depends('create')]
    public function oID(Extension $ext): void
    {
        static::assertSame(Extension::OID_EXT_KEY_USAGE, $ext->oid());
    }

    #[Test]
    #[Depends('create')]
    public function critical(Extension $ext): void
    {
        static::assertTrue($ext->isCritical());
    }

    #[Test]
    #[Depends('create')]
    public function encode(Extension $ext)
    {
        $seq = $ext->toASN1();
        static::assertInstanceOf(Sequence::class, $seq);
        return $seq->toDER();
    }

    /**
     * @param string $der
     */
    #[Test]
    #[Depends('encode')]
    public function decode($der)
    {
        $ext = ExtendedKeyUsageExtension::fromASN1(Sequence::fromDER($der));
        static::assertInstanceOf(ExtendedKeyUsageExtension::class, $ext);
        return $ext;
    }

    #[Test]
    #[Depends('create')]
    #[Depends('decode')]
    public function recoded(Extension $ref, Extension $new): void
    {
        static::assertEquals($ref, $new);
    }

    #[Test]
    #[Depends('create')]
    public function has(ExtendedKeyUsageExtension $ext): void
    {
        static::assertTrue(
            $ext->has(ExtendedKeyUsageExtension::OID_SERVER_AUTH, ExtendedKeyUsageExtension::OID_CLIENT_AUTH)
        );
    }

    #[Test]
    #[Depends('create')]
    public function hasNot(ExtendedKeyUsageExtension $ext): void
    {
        static::assertFalse($ext->has(ExtendedKeyUsageExtension::OID_TIME_STAMPING));
    }

    #[Test]
    #[Depends('create')]
    public function purposes(ExtendedKeyUsageExtension $ext): void
    {
        foreach ($ext->purposes() as $value) {
            static::assertIsString($value);
        }
    }

    #[Test]
    #[Depends('create')]
    public function countMethod(ExtendedKeyUsageExtension $ext): void
    {
        static::assertCount(2, $ext);
    }

    #[Test]
    #[Depends('create')]
    public function iterator(ExtendedKeyUsageExtension $ext): void
    {
        $values = [];
        foreach ($ext as $oid) {
            $values[] = $oid;
        }
        foreach ($values as $value) {
            static::assertIsString($value);
        }
    }

    #[Test]
    #[Depends('create')]
    public function extensions(ExtendedKeyUsageExtension $ext)
    {
        $extensions = Extensions::create($ext);
        static::assertTrue($extensions->hasExtendedKeyUsage());
        return $extensions;
    }

    #[Test]
    #[Depends('extensions')]
    public function fromExtensions(Extensions $exts): void
    {
        $ext = $exts->extendedKeyUsage();
        static::assertInstanceOf(ExtendedKeyUsageExtension::class, $ext);
    }
}
