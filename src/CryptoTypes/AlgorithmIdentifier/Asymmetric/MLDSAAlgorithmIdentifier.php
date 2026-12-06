<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric;

use const E_USER_DEPRECATED;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\AsymmetricCryptoAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\SpecificAlgorithmIdentifier;
use function sprintf;

/**
 * Algorithm identifier for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) of FIPS 204.
 *
 * Same algorithm identifier is used for public and private keys as well as for signatures. It names the pure variant
 * with an empty context string: HashML-DSA has identifiers of its own, which RFC 9881 keeps out of certificates.
 *
 * The parameters must be absent. An identifier that has some was read as a generic one before ML-DSA was supported,
 * so it is still read, with a deprecation notice, and keeps them to be written back unchanged.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9881#section-2
 */
abstract class MLDSAAlgorithmIdentifier extends SpecificAlgorithmIdentifier implements AsymmetricCryptoAlgorithmIdentifier, SignatureAlgorithmIdentifier
{
    protected function __construct(
        string $oid,
        private readonly ?UnspecifiedType $params = null
    ) {
        parent::__construct($oid);
        if ($params !== null) {
            @trigger_error(sprintf(
                'Parameters in the %s algorithm identifier are deprecated and will be refused in 2.0.0. They must '
                . 'be absent.',
                $this->name()
            ), E_USER_DEPRECATED);
        }
    }

    public function supportsKeyAlgorithm(AlgorithmIdentifier $algo): bool
    {
        return $algo->oid() === $this->oid;
    }

    protected function paramsASN1(): ?Element
    {
        return $this->params?->asElement();
    }
}
