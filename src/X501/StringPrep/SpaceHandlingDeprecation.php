<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\X501\StringPrep;

use const E_USER_DEPRECATED;
use function preg_match;

/**
 * Comparisons that the space handling of 2.0.0 will decide otherwise.
 *
 * RFC 4518 section 2.6.1 counts a SPACE as a space only when no combining mark follows it, but the preparation
 * handles every SPACE as a space: two values that differ only in the spaces before a combining mark compare equal.
 * 2.0.0 will keep such a SPACE as it is and tell the two values apart.
 *
 * @internal
 *
 * @see https://tools.ietf.org/html/rfc4518#section-2.6.1
 */
final class SpaceHandlingDeprecation
{
    /**
     * Whether a prepared string carries a space followed by a combining mark, without which the strict handling
     * gives the same string.
     */
    public static function concerns(string $prepared): bool
    {
        return preg_match('/ \p{M}/u', $prepared) === 1;
    }

    public static function trigger(): void
    {
        @trigger_error(
            'Two values that differ only in the spaces before a combining mark compare equal. This is deprecated: '
            . 'in 2.0.0, a space followed by a combining mark will be kept as it is, and such values will compare '
            . 'different.',
            E_USER_DEPRECATED
        );
    }
}
