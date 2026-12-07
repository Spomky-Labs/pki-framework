<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\ASN1\Exception;

/**
 * Exception thrown when an input decodes more elements than Element::setMaxElements() allows.
 *
 * Code that turns a DecodeException into another outcome, such as a fallback or an exception of another type, lets
 * this one through, so that the refusal of an input is never mistaken for a malformed value.
 */
final class TooManyElementsException extends DecodeException
{
}
