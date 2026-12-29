<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Component;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Component\Identifier;

/**
 * @internal
 */
final class IdentifierTest extends TestCase
{
    #[Test]
    public function classToName(): void
    {
        $name = Identifier::classToName(Identifier::CLASS_UNIVERSAL);
        static::assertSame('UNIVERSAL', $name);
    }

    #[Test]
    public function unknownClassToName(): void
    {
        $name = Identifier::classToName(0xFF);
        static::assertSame('CLASS 255', $name);
    }
}
