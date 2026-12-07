<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\ASN1\Util;

use const E_USER_DEPRECATED;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use function sprintf;
use WeakMap;

/**
 * Elements decoded from one input.
 *
 * A call of `Element::fromDER()` made while no budget is in force opens one, and every element decoded until it
 * returns is charged to it. The tagged elements it decodes hold it, and the content `implicit()` and `explicit()`
 * decode later is charged to it again, so that the elements decoded from one input, in whatever order and however
 * many times, never go beyond the limit in force when the budget was opened.
 *
 * The count of a budget is kept outside the object, so that elements decoded from the same data still compare
 * equal with ==.
 *
 * @internal
 */
final class ElementBudget
{
    private static ?self $current = null;

    private static int $count = 0;

    private static ?int $limit = null;

    /**
     * Count and limit of each budget that is not in force.
     *
     * @var null|WeakMap<self, array{int, null|int}>
     */
    private static ?WeakMap $paused = null;

    private function __construct()
    {
    }

    /**
     * Budget in force, null outside of a decoding.
     */
    public static function current(): ?self
    {
        return self::$current;
    }

    /**
     * Put the given budget in force, or a new one with the limit chosen now when null.
     *
     * @return null|self The budget it replaces, to be given back to leave() once the decoding is over
     */
    public static function enter(?self $budget = null): ?self
    {
        $previous = self::$current;
        if ($budget === null || $budget !== $previous) {
            self::switchTo($budget ?? new self());
        }
        return $previous;
    }

    /**
     * Put back the budget that enter() replaced.
     */
    public static function leave(?self $previous): void
    {
        if ($previous !== self::$current) {
            self::switchTo($previous);
        }
    }

    /**
     * Run a decoding that charges every element it decodes, including those of the data it decodes out of the
     * elements it reads, to the budget in force, or to a new one when none is.
     *
     * @template T
     *
     * @param callable(): T $decode
     *
     * @return T
     */
    public static function share(callable $decode): mixed
    {
        $previous = self::enter(self::$current);
        try {
            return $decode();
        } finally {
            self::leave($previous);
        }
    }

    /**
     * Count one more decoded element against the budget in force, or against a new one when none is.
     *
     * Beyond the limit, decoding stops with a DecodeException. With no limit, going beyond
     * `Element::DEFAULT_MAX_ELEMENTS` triggers a deprecation notice, once for the input. The first element of a new
     * budget is always within it.
     *
     * @return bool Whether a new budget was put in force, to be left with leave(null) once the decoding is over
     */
    public static function charge(): bool
    {
        $opened = self::$current === null;
        if ($opened) {
            self::switchTo(new self());
        }
        ++self::$count;
        if (self::$limit !== null) {
            if (self::$count > self::$limit) {
                throw new DecodeException(sprintf(
                    'Maximum allowed number of %d elements exceeded while decoding.',
                    self::$limit
                ));
            }
            return $opened;
        }
        if (self::$count === Element::DEFAULT_MAX_ELEMENTS + 1) {
            @trigger_error(sprintf(
                'Decoding more than %d elements from one input is deprecated and will be refused by default in '
                . '2.0.0. Cap the size of the input, or call Element::setMaxElements() to choose the limit.',
                Element::DEFAULT_MAX_ELEMENTS
            ), E_USER_DEPRECATED);
        }
        return $opened;
    }

    private static function switchTo(?self $budget): void
    {
        self::$paused ??= new WeakMap();
        if (self::$current !== null) {
            self::$paused[self::$current] = [self::$count, self::$limit];
        }
        self::$current = $budget;
        [self::$count, self::$limit] = $budget === null ? [0, null] : (self::$paused[$budget] ?? [
            0,
            Element::maxElements(),
        ]);
    }
}
