<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Type;

use Exception;
use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralizedTime;
use SpomkyLabs\Pki\ASN1\Type\TimeType;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;

/**
 * @internal
 */
final class TimeTypeTest extends TestCase
{
    public const VALUE = 'Mon Jan 2 15:04:05 MST 2006';

    #[Test]
    public function fromString(): GeneralizedTime
    {
        $el = GeneralizedTime::fromString(self::VALUE);
        static::assertInstanceOf(TimeType::class, $el);
        return $el;
    }

    #[Test]
    public function fromStringWithTz(): void
    {
        $el = GeneralizedTime::fromString(self::VALUE, 'Europe/Helsinki');
        static::assertInstanceOf(TimeType::class, $el);
    }

    #[Test]
    public function fromInvalidStringFail(): void
    {
        $this->expectException(Exception::class);
        GeneralizedTime::fromString('fail');
    }

    #[Test]
    public function fromStringWithInvalidTzFail(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Invalid timezone.');
        GeneralizedTime::fromString(self::VALUE, 'nope');
    }

    #[Test]
    #[Depends('fromString')]
    public function wrapped(TimeType $time): void
    {
        $wrap = UnspecifiedType::create($time->asElement());
        static::assertInstanceOf(TimeType::class, $wrap->asTime());
    }
}
