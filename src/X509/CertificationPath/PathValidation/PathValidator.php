<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\X509\CertificationPath\PathValidation;

use function array_values;
use function count;
use const E_USER_DEPRECATED;
use function in_array;
use LogicException;
use RuntimeException;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\StringPrep\Exception\StringPreparationException;
use SpomkyLabs\Pki\X501\StringPrep\TranscodeStep;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use function sprintf;

/**
 * Implements certification path validation.
 *
 * @see https://tools.ietf.org/html/rfc5280#section-6
 */
final class PathValidator
{
    /**
     * OID's of the certificate extensions this validator is able to process.
     *
     * A critical extension whose OID is not listed here cannot be honoured, and therefore makes the path validation
     * fail as required by RFC 5280 section 6.1.4 (o) and section 6.1.5 (f).
     *
     * `subjectAltName` belongs to that set: RFC 5280 section 6.1.3 (b) and (c) define its processing during path
     * validation as the matching of its names against the name constraints, which this validator performs. Marking it
     * critical is moreover what RFC 5280 section 4.2.1.6 requires of a certificate carrying an empty subject, so
     * rejecting it would turn away the very certificates the specification mandates.
     *
     * An extension outside of this set may still be declared by an application enforcing it by its own means, through
     * `PathValidationConfig::withAdditionalCriticalExtensions()`.
     *
     * @var list<string>
     */
    private const PROCESSED_EXTENSIONS = [
        Extension::OID_BASIC_CONSTRAINTS,
        Extension::OID_KEY_USAGE,
        Extension::OID_CERTIFICATE_POLICIES,
        Extension::OID_POLICY_MAPPINGS,
        Extension::OID_POLICY_CONSTRAINTS,
        Extension::OID_INHIBIT_ANY_POLICY,
        Extension::OID_NAME_CONSTRAINTS,
        Extension::OID_SUBJECT_ALT_NAME,
    ];

    /**
     * Attribute holding an electronic mail address embedded in a subject distinguished name.
     *
     * @see https://tools.ietf.org/html/rfc5280#section-4.1.2.6
     */
    private const ATTR_EMAIL_ADDRESS = 'emailAddress';

    /**
     * Attribute holding the common name of a subject.
     */
    private const ATTR_COMMON_NAME = 'commonName';

    /**
     * Deprecation notice of a subject emailAddress that the name constraints would refuse, the reason taking the place
     * of %s.
     */
    private const EMAIL_ADDRESS_NOTICE = 'The emailAddress attributes of the subject of a certificate that has a '
        . 'subjectAltName are not checked against the name constraints, and that check would refuse the path: %s '
        . 'Accepting such a path is deprecated, and it will be refused by default in 2.0.0. Call '
        . 'PathValidationConfig::withSubjectEmailAddressesConstrained(true) to refuse it now, or '
        . 'withSubjectEmailAddressesConstrained(false) to keep accepting it.';

    /**
     * Deprecation notice of a common name holding a host name that the name constraints would refuse, the reason
     * taking the place of %s.
     */
    private const COMMON_NAME_NOTICE = 'The host names in the common name of the end-entity certificate are not '
        . 'checked against the name constraints, and that check would refuse the path: %s Accepting such a path is '
        . 'deprecated, and it will be refused by default in 2.0.0. Call '
        . 'PathValidationConfig::withCommonNameHostsConstrained(true) to refuse it now, or '
        . 'withCommonNameHostsConstrained(false) to keep accepting it.';

    /**
     * Most comparisons between a name and a name constraint subtree that the validation of a path may take.
     *
     * Every name of a certificate is compared with every subtree of its form that the certificates above it laid
     * down, and constraints only ever restrict, so a CA may add as many subtrees as it likes. Without a bound, a
     * delegated sub-CA had a self-issued certificate of its own carry 500 subtrees and a leaf carry 500 names, and
     * validating that 20 KB chain took seconds. A directoryName subtree counts once per RDN, since that is how many
     * RDNs a comparison with it may take.
     *
     * The bound lets 256 names meet 256 subtrees, a fraction of a second of comparisons. Real paths stay far below it:
     * a certificate carries a handful of names, rarely a few hundred, and a constrained CA a few dozen subtrees. Go
     * stops at 250 000 comparisons and OpenSSL at 2^20 names times subtrees, but a comparison costs them a small part
     * of what it costs here.
     */
    private const MAX_NAME_CONSTRAINT_COMPARISONS = 65536;

    /**
     * Certification path.
     *
     * @var list<Certificate>
     */
    private readonly array $certificates;

    /**
     * Certification path trust anchor.
     */
    private readonly Certificate $trustAnchor;

    /**
     * Deprecation notices that the validation raises once the path is accepted.
     *
     * @var list<string>
     */
    private array $notices = [];

    /**
     * Comparisons between a name and a name constraint subtree that the validation has taken so far.
     */
    private int $nameConstraintComparisons = 0;

    /**
     * @param Crypto $crypto Crypto engine
     * @param PathValidationConfig $config Validation config
     * @param Certificate ...$certificates Certificates from the trust anchor to
     * the end-entity certificate
     */
    private function __construct(
        private readonly Crypto $crypto,
        private readonly PathValidationConfig $config,
        Certificate ...$certificates
    ) {
        if (count($certificates) === 0) {
            throw new LogicException('No certificates.');
        }
        $this->certificates = array_values($certificates);
        // if trust anchor is explicitly given in configuration
        if ($config->hasTrustAnchor()) {
            $this->trustAnchor = $config->trustAnchor();
        } else {
            $this->trustAnchor = $certificates[0];
        }
    }

    public static function create(
        Crypto $crypto,
        PathValidationConfig $config,
        Certificate ...$certificates
    ): self {
        return new self($crypto, $config, ...$certificates);
    }

    /**
     * Validate certification path.
     *
     * A name comparison is a security decision here, so a name that cannot be prepared for comparison fails the
     * validation rather than being reported as not equal, which would let a name escape an excluded subtree. The
     * failure is reported as a PathValidationException like every other, instead of escaping as the
     * StringPreparationException raised deep inside the comparison.
     *
     * @throws PathValidationException If the path does not validate.
     */
    public function validate(): PathValidationResult
    {
        try {
            $result = $this->process();
        } catch (StringPreparationException $e) {
            throw new PathValidationException(
                'A name of the certification path cannot be prepared for comparison: ' . $e->getMessage(),
                0,
                $e
            );
        } finally {
            $notices = $this->notices;
            $this->notices = [];
        }
        foreach ($notices as $notice) {
            @trigger_error($notice, E_USER_DEPRECATED);
        }
        return $result;
    }

    /**
     * Run the validation algorithm of RFC 5280 section 6.1.
     */
    private function process(): PathValidationResult
    {
        $this->nameConstraintComparisons = 0;
        $n = count($this->certificates);
        $state = ValidatorState::initialize($this->config, $this->trustAnchor, $n);
        foreach ($this->certificates as $i => $iValue) {
            $state = $state->withIndex($i + 1);
            $cert = $iValue;
            // process certificate (section 6.1.3.)
            $state = $this->processCertificate($state, $cert);
            if (! $state->isFinal()) {
                // prepare next certificate (section 6.1.4.)
                $state = $this->prepareNext($state, $cert);
            }
        }
        if (! isset($cert)) {
            throw new LogicException('No certificates.');
        }
        // wrap-up (section 6.1.5.)
        $state = $this->wrapUp($state, $cert);
        // return outputs
        return $state->getResult($this->certificates);
    }

    /**
     * Apply basic certificate processing according to RFC 5280 section 6.1.3.
     *
     * @see https://tools.ietf.org/html/rfc5280#section-6.1.3
     */
    private function processCertificate(ValidatorState $state, Certificate $cert): ValidatorState
    {
        // (a.1) verify signature
        $this->verifySignature($state, $cert);
        // (a.2) check validity period
        $this->checkValidity($cert);
        // (a.3) check that certificate is not revoked
        $this->checkRevocation();
        // (a.4) check issuer
        $this->checkIssuer($state, $cert);
        // (b)(c) if certificate is self-issued and it is not
        // the final certificate in the path, skip this step
        if (! ($cert->isSelfIssued() && ! $state->isFinal())) {
            // bound the work of (b) and (c) before taking it
            $this->countNameConstraintComparisons($state, $cert);
            // (b) check permitted subtrees
            $this->checkPermittedSubtrees($state, $cert);
            // (c) check excluded subtrees
            $this->checkExcludedSubtrees($state, $cert);
            $this->checkSubjectIdentities($state, $cert);
        }
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if ($extensions->hasCertificatePolicies()) {
            // (d) process policy information
            if ($state->hasValidPolicyTree()) {
                $state = $state->validPolicyTree()
                    ->processPolicies($state, $cert);
            }
        } else {
            // (e) certificate policies extension not present,
            // set the valid_policy_tree to NULL
            $state = $state->withoutValidPolicyTree();
        }
        // (f) check that explicit_policy > 0 or valid_policy_tree is set
        if (! ($state->explicitPolicy() > 0 || $state->hasValidPolicyTree())) {
            throw new PathValidationException('No valid policies.');
        }
        return $state;
    }

    /**
     * Apply preparation for the certificate i+1 according to rfc5280 section 6.1.4.
     *
     * @see https://tools.ietf.org/html/rfc5280#section-6.1.4
     */
    private function prepareNext(ValidatorState $state, Certificate $cert): ValidatorState
    {
        // (a)(b) if policy mappings extension is present
        $state = $this->preparePolicyMappings($state, $cert);
        // (c) assign working_issuer_name
        $state = $state->withWorkingIssuerName($cert->tbsCertificate()->subject());
        // (d)(e)(f)
        $state = $this->setPublicKeyState($state, $cert);
        // (g) if name constraints extension is present
        $state = $this->prepareNameConstraints($state, $cert);
        // (h) if certificate is not self-issued
        if (! $cert->isSelfIssued()) {
            $state = $this->prepareNonSelfIssued($state);
        }
        // (i) if policy constraints extension is present
        $state = $this->preparePolicyConstraints($state, $cert);
        // (j) if inhibit any policy extension is present
        $state = $this->prepareInhibitAnyPolicy($state, $cert);
        // (k) check basic constraints
        $this->processBasicContraints($cert);
        // (l) verify max_path_length
        $state = $this->verifyMaxPathLength($state, $cert);
        // (m) check pathLenContraint
        $state = $this->processPathLengthContraint($state, $cert);
        // (n) check key usage
        $this->checkKeyUsage($cert);
        // (o) process relevant extensions
        return $this->processExtensions($state, $cert);
    }

    /**
     * Apply wrap-up procedure according to RFC 5280 section 6.1.5.
     *
     * @see https://tools.ietf.org/html/rfc5280#section-6.1.5
     */
    private function wrapUp(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $tbs_cert = $cert->tbsCertificate();
        $extensions = $tbs_cert->extensions();
        // (a)
        if ($state->explicitPolicy() > 0) {
            $state = $state->withExplicitPolicy($state->explicitPolicy() - 1);
        }
        // (b)
        if ($extensions->hasPolicyConstraints()) {
            $ext = $extensions->policyConstraints();
            if ($ext->hasRequireExplicitPolicy() &&
                $ext->requireExplicitPolicy() === 0) {
                $state = $state->withExplicitPolicy(0);
            }
        }
        // (c)(d)(e)
        $state = $this->setPublicKeyState($state, $cert);
        // (f) process relevant extensions
        $state = $this->processExtensions($state, $cert);
        // (g) intersection of valid_policy_tree and the initial-policy-set
        $state = $this->calculatePolicyIntersection($state);
        // check that explicit_policy > 0 or valid_policy_tree is set
        if (! ($state->explicitPolicy() > 0 || $state->hasValidPolicyTree())) {
            throw new PathValidationException('No valid policies.');
        }
        // path validation succeeded
        return $state;
    }

    /**
     * Update working_public_key, working_public_key_parameters and working_public_key_algorithm state variables from
     * certificate.
     */
    private function setPublicKeyState(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $pk_info = $cert->tbsCertificate()
            ->subjectPublicKeyInfo();
        // assign working_public_key
        $state = $state->withWorkingPublicKey($pk_info);
        // assign working_public_key_parameters
        $params = ValidatorState::getAlgorithmParameters($pk_info->algorithmIdentifier());
        if ($params !== null) {
            $state = $state->withWorkingPublicKeyParameters($params);
        } else {
            // if algorithms differ, set parameters to null
            if ($pk_info->algorithmIdentifier()->oid() !==
                $state->workingPublicKeyAlgorithm()
                    ->oid()) {
                $state = $state->withWorkingPublicKeyParameters();
            }
        }
        // assign working_public_key_algorithm
        return $state->withWorkingPublicKeyAlgorithm($pk_info->algorithmIdentifier());
    }

    /**
     * Verify certificate signature.
     */
    private function verifySignature(ValidatorState $state, Certificate $cert): void
    {
        // A signature is only as good as its digest. Without this check the validator accepts MD5, against which
        // chosen prefix collisions are practical, and the application has no way to say no.
        $algo = $cert->signatureAlgorithm();
        if (! SignaturePolicy::isAlgorithmAllowed($algo, $this->config->allowedSignatureAlgorithms())) {
            throw new PathValidationException(sprintf('Signature algorithm %s is not allowed.', $algo->name()));
        }
        $this->checkIssuerKey($state->workingPublicKey());
        try {
            $valid = $cert->verify($state->workingPublicKey(), $this->crypto);
        } catch (RuntimeException $e) {
            throw new PathValidationException('Failed to verify signature: ' . $e->getMessage(), 0, $e);
        }
        if (! $valid) {
            throw new PathValidationException("Certificate signature doesn't match.");
        }
    }

    /**
     * Check that the key which signed the certificate is strong enough to be worth verifying.
     *
     * A signature made with an RSA key whose public exponent is 1, an RSA modulus below the floor or a curve whose
     * order is below the floor proves nothing however well OpenSSL verifies it. The key is decoded to be measured, and
     * a key that does not decode fails the validation as a signature that cannot be verified does.
     */
    private function checkIssuerKey(PublicKeyInfo $pubkey_info): void
    {
        try {
            $refusal = SignaturePolicy::keyRefusal(
                $pubkey_info,
                $this->config->minimumRSAKeySize(),
                $this->config->minimumECKeySize()
            );
        } catch (RuntimeException $e) {
            throw new PathValidationException('Failed to read the issuer public key: ' . $e->getMessage(), 0, $e);
        }
        if ($refusal !== null) {
            throw new PathValidationException($refusal);
        }
    }

    /**
     * Check certificate validity.
     */
    private function checkValidity(Certificate $cert): void
    {
        $refdt = $this->config->dateTime();
        $validity = $cert->tbsCertificate()
            ->validity();
        if ($validity->notBefore()->dateTime()->diff($refdt)->invert !== 0) {
            throw new PathValidationException('Certificate validity period has not started.');
        }
        if ($refdt->diff($validity->notAfter()->dateTime())->invert !== 0) {
            throw new PathValidationException('Certificate has expired.');
        }
    }

    /**
     * Check certificate revocation.
     */
    private function checkRevocation(): void
    {
        // @todo Implement CRL handling
    }

    /**
     * Check certificate issuer.
     */
    private function checkIssuer(ValidatorState $state, Certificate $cert): void
    {
        if (! $cert->tbsCertificate()->issuer()->equals($state->workingIssuerName())) {
            throw new PathValidationException('Certification issuer mismatch.');
        }
    }

    /**
     * Count the comparisons that checking the names of the certificate takes, and refuse the path past the bound.
     *
     * @throws PathValidationException If the path takes more than MAX_NAME_CONSTRAINT_COMPARISONS comparisons.
     */
    private function countNameConstraintComparisons(ValidatorState $state, Certificate $cert): void
    {
        $costs = self::nameConstraintCosts($state);
        if (count($costs) === 0) {
            return;
        }
        $this->nameConstraintComparisons = $this->comparisonsWith($costs, $this->certificateNames($cert));
    }

    /**
     * Get the comparisons that a name of each form takes against the subtrees in force, by tag.
     *
     * @return array<int, int>
     */
    private static function nameConstraintCosts(ValidatorState $state): array
    {
        $sets = $state->permittedSubtrees();
        $excluded = $state->excludedSubtrees();
        if ($excluded !== null) {
            $sets[] = $excluded;
        }
        $costs = [];
        foreach ($sets as $subtrees) {
            foreach ($subtrees->all() as $subtree) {
                $base = $subtree->base();
                $cost = $base instanceof DirectoryName ? max(1, count($base->dn())) : 1;
                $costs[$base->tag()] = ($costs[$base->tag()] ?? 0) + $cost;
            }
        }
        return $costs;
    }

    /**
     * Get the comparisons taken so far once the given names are checked too.
     *
     * @param array<int, int> $costs
     * @param list<GeneralName> $names
     *
     * @throws PathValidationException If they are more than MAX_NAME_CONSTRAINT_COMPARISONS.
     */
    private function comparisonsWith(array $costs, array $names): int
    {
        $comparisons = $this->nameConstraintComparisons;
        foreach ($names as $name) {
            $comparisons += $costs[$name->tag()] ?? 0;
        }
        if ($comparisons > self::MAX_NAME_CONSTRAINT_COMPARISONS) {
            throw new PathValidationException(
                'Checking the names against the name constraints takes too many comparisons.'
            );
        }
        return $comparisons;
    }

    /**
     * Check that every name of the certificate falls within the permitted subtrees.
     */
    private function checkPermittedSubtrees(ValidatorState $state, Certificate $cert): void
    {
        $permitted = $state->permittedSubtrees();
        if (count($permitted) === 0) {
            return;
        }
        foreach ($this->certificateNames($cert) as $name) {
            // the state holds the intersection of the constraints of each certificate processed so far,
            // so the name must fall within every one of them
            foreach ($permitted as $subtrees) {
                $this->checkPermittedName($name, $subtrees);
            }
        }
    }

    /**
     * Check that a name falls within one of the subtrees constraining its own type.
     *
     * RFC 5280 4.2.1.10: restrictions apply only when the constrained name form is present, hence a name of a type
     * that no subtree constrains is unrestricted.
     */
    private function checkPermittedName(GeneralName $name, GeneralSubtrees $subtrees): void
    {
        $constrained = false;
        foreach ($subtrees->all() as $subtree) {
            if ($subtree->base()->tag() !== $name->tag()) {
                continue;
            }
            $constrained = true;
            if (NameConstraintsMatcher::matches($subtree, $name)) {
                return;
            }
        }
        if ($constrained) {
            throw new PathValidationException(
                "Name '{$name->string()}' is not within the permitted subtrees."
            );
        }
    }

    /**
     * Check that no name of the certificate falls within the excluded subtrees.
     */
    private function checkExcludedSubtrees(ValidatorState $state, Certificate $cert): void
    {
        $excluded = $state->excludedSubtrees();
        if ($excluded === null) {
            return;
        }
        foreach ($this->certificateNames($cert) as $name) {
            $this->checkExcludedName($name, $excluded);
        }
    }

    /**
     * Check that a name falls within none of the excluded subtrees.
     *
     * A name is excluded as soon as it may stand for a name of a subtree, which a wildcard does.
     */
    private function checkExcludedName(GeneralName $name, GeneralSubtrees $excluded): void
    {
        foreach ($excluded->all() as $subtree) {
            if ($subtree->base()->tag() !== $name->tag()) {
                continue;
            }
            if (NameConstraintsMatcher::intersects($subtree, $name)) {
                throw new PathValidationException("Name '{$name->string()}' is within an excluded subtree.");
            }
        }
    }

    /**
     * Check the identities of the subject that RFC 5280 leaves out of the name constraints.
     *
     * The emailAddress attributes of the subject are names of the certificate only when it has no subjectAltName, and
     * a common name never is, although an application may take the identity from either. OpenSSL checks every
     * emailAddress, and the common names of the end-entity certificate that are host names when its subjectAltName
     * holds no dNSName. Each check is an option: left unset, the path is accepted as before, with a deprecation notice
     * when the check would refuse it.
     */
    private function checkSubjectIdentities(ValidatorState $state, Certificate $cert): void
    {
        if (count($state->permittedSubtrees()) === 0 && $state->excludedSubtrees() === null) {
            return;
        }
        $costs = self::nameConstraintCosts($state);
        if (isset($costs[GeneralName::TAG_RFC822_NAME])) {
            $this->checkSubjectIdentity(
                $state,
                $costs,
                $this->config->subjectEmailAddressesConstrained(),
                fn (): array => $this->subjectEmailAddresses($cert),
                self::EMAIL_ADDRESS_NOTICE
            );
        }
        if ($state->isFinal()) {
            $this->checkSubjectIdentity(
                $state,
                $costs,
                $this->config->commonNameHostsConstrained(),
                fn (): array => $this->commonNameHosts($cert, isset($costs[GeneralName::TAG_DNS_NAME])),
                self::COMMON_NAME_NOTICE
            );
        }
    }

    /**
     * Check names of the subject against the constraints in force, refusing the path or noting a deprecation.
     *
     * Unless the check is enforced, the names do not count towards the bound on comparisons, which would otherwise
     * refuse a path that validates without them.
     *
     * @param array<int, int> $costs
     * @param null|bool $enforced Whether a failure refuses the path, null for a deprecation notice instead
     * @param callable(): list<GeneralName> $names
     */
    private function checkSubjectIdentity(
        ValidatorState $state,
        array $costs,
        ?bool $enforced,
        callable $names,
        string $notice
    ): void {
        if ($enforced === false) {
            return;
        }
        try {
            $identities = $names();
            $comparisons = $this->comparisonsWith($costs, $identities);
            if ($enforced === true) {
                $this->nameConstraintComparisons = $comparisons;
            }
            $excluded = $state->excludedSubtrees();
            foreach ($identities as $name) {
                foreach ($state->permittedSubtrees() as $subtrees) {
                    $this->checkPermittedName($name, $subtrees);
                }
                if ($excluded !== null) {
                    $this->checkExcludedName($name, $excluded);
                }
            }
        } catch (PathValidationException $e) {
            if ($enforced === true) {
                throw $e;
            }
            $this->notices[] = sprintf($notice, $e->getMessage());
        }
    }

    /**
     * Get the emailAddress attributes of the subject when the subjectAltName keeps them from the names of the
     * certificate.
     *
     * @return list<GeneralName>
     */
    private function subjectEmailAddresses(Certificate $cert): array
    {
        $tbsCert = $cert->tbsCertificate();
        if (! $tbsCert->extensions()->hasSubjectAlternativeName()) {
            return [];
        }
        $names = [];
        foreach ($tbsCert->subject()->all() as $rdn) {
            foreach ($rdn->allOf(self::ATTR_EMAIL_ADDRESS) as $attribute) {
                $names[] = self::emailAddressName($attribute);
            }
        }
        return $names;
    }

    /**
     * Get the common names of the subject that are host names, when the subjectAltName holds no dNSName.
     *
     * One trailing dot is dropped, as a client does. The names are returned only when a dNSName constraint is in force,
     * but every common name is read, for a NUL character fails the check whatever the constraints.
     *
     * @throws PathValidationException If a host name is longer than a dNSName can be.
     * @return list<GeneralName>
     */
    private function commonNameHosts(Certificate $cert, bool $constrained): array
    {
        $tbsCert = $cert->tbsCertificate();
        $extensions = $tbsCert->extensions();
        if ($extensions->hasSubjectAlternativeName()
            && count($extensions->subjectAlternativeName()->names()->allOf(GeneralName::TAG_DNS_NAME)) !== 0) {
            return [];
        }
        $names = [];
        foreach ($tbsCert->subject()->all() as $rdn) {
            foreach ($rdn->allOf(self::ATTR_COMMON_NAME) as $attribute) {
                $text = self::commonNameText($attribute);
                $host = $text !== null && str_ends_with($text, '.') ? substr($text, 0, -1) : $text;
                if (! $constrained || $host === null || ! self::isHostName($host)) {
                    continue;
                }
                if (mb_strlen($host, '8bit') > GeneralName::MAX_DNS_NAME_LENGTH) {
                    throw new PathValidationException(sprintf(
                        'A host name in the common name of the subject is longer than %d octets and cannot be checked '
                        . 'against the name constraints.',
                        GeneralName::MAX_DNS_NAME_LENGTH
                    ));
                }
                $names[] = DNSName::create($host);
            }
        }
        return $names;
    }

    /**
     * Whether a common name has the syntax of a host name: two labels or more, of letters, digits, underscores and
     * wildcards, with hyphens inside a label. OpenSSL takes no wildcard, but a client may match one.
     *
     * The neighbours of the dots and hyphens are checked without a backtracking pattern, as the name has no bound.
     */
    private static function isHostName(string $name): bool
    {
        return preg_match('/\A[A-Za-z0-9_*.-]++\z/', $name) === 1 && trim($name, '.-') === $name
            && str_contains($name, '.') && ! str_contains($name, '..')
            && ! str_contains($name, '.-') && ! str_contains($name, '-.');
    }

    /**
     * Read a common name as text, whatever its string type, without its trailing NUL characters.
     *
     * A value that is no character string, or none that reads as text, cannot be a host name.
     *
     * @throws PathValidationException If a NUL character remains, which a client might read as the end of the name.
     */
    private static function commonNameText(AttributeTypeAndValue $attribute): ?string
    {
        $value = $attribute->value();
        $tag = $value->toASN1()
            ->tag();
        if (! TranscodeStep::isTypeSupported($tag)) {
            return null;
        }
        try {
            $text = rtrim(TranscodeStep::create($tag)->apply($value->stringValue()), "\0");
        } catch (StringPreparationException) {
            return null;
        }
        if (str_contains($text, "\0")) {
            throw new PathValidationException(
                'A common name of the subject holds a NUL character and cannot be checked against the name constraints.'
            );
        }
        return $text;
    }

    /**
     * Get the names of a certificate that are subject to name constraints.
     *
     * These are the subject distinguished name, as a directoryName, and every name of the subjectAltName extension.
     * For a certificate carrying no subjectAltName extension, RFC 5280 4.2.1.10 additionally submits the legacy
     * emailAddress attributes of the subject to the rfc822Name constraints.
     *
     * @return list<GeneralName>
     */
    private function certificateNames(Certificate $cert): array
    {
        $tbsCert = $cert->tbsCertificate();
        $names = [];
        $subject = $tbsCert->subject();
        // an empty subject carries no identity and is constrained by the subjectAltName extension alone
        if (count($subject) !== 0) {
            $names[] = DirectoryName::create($subject);
        }
        $extensions = $tbsCert->extensions();
        if ($extensions->hasSubjectAlternativeName()) {
            foreach ($extensions->subjectAlternativeName()->names()->all() as $name) {
                $names[] = $name;
            }
            return $names;
        }
        foreach ($subject->all() as $rdn) {
            foreach ($rdn->allOf(self::ATTR_EMAIL_ADDRESS) as $attribute) {
                $names[] = RFC822Name::create($attribute->value()->stringValue());
            }
        }
        return $names;
    }

    /**
     * Read an emailAddress attribute of the subject as an rfc822Name.
     *
     * @throws PathValidationException If the address cannot be an rfc822Name.
     */
    private static function emailAddressName(AttributeTypeAndValue $attribute): RFC822Name
    {
        try {
            return RFC822Name::create($attribute->value()->stringValue());
        } catch (RuntimeException $e) {
            throw new PathValidationException(
                'An emailAddress of the subject cannot be checked against the name constraints: ' . $e->getMessage(),
                0,
                $e
            );
        }
    }

    /**
     * Apply policy mappings handling for the preparation step.
     */
    private function preparePolicyMappings(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if ($extensions->hasPolicyMappings()) {
            // (a) verify that anyPolicy mapping is not used
            if ($extensions->policyMappings()->hasAnyPolicyMapping()) {
                throw new PathValidationException('anyPolicy mapping found.');
            }
            // (b) process policy mappings
            if ($state->hasValidPolicyTree()) {
                $state = $state->validPolicyTree()
                    ->processMappings($state, $cert);
            }
        }
        return $state;
    }

    /**
     * Apply name constraints handling for the preparation step.
     */
    private function prepareNameConstraints(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if ($extensions->hasNameConstraints()) {
            $state = $this->processNameConstraints($state, $cert);
        }
        return $state;
    }

    /**
     * Apply preparation for a non-self-signed certificate.
     */
    private function prepareNonSelfIssued(ValidatorState $state): ValidatorState
    {
        // (h.1)
        if ($state->explicitPolicy() > 0) {
            $state = $state->withExplicitPolicy($state->explicitPolicy() - 1);
        }
        // (h.2)
        if ($state->policyMapping() > 0) {
            $state = $state->withPolicyMapping($state->policyMapping() - 1);
        }
        // (h.3)
        if ($state->inhibitAnyPolicy() > 0) {
            $state = $state->withInhibitAnyPolicy($state->inhibitAnyPolicy() - 1);
        }
        return $state;
    }

    /**
     * Apply policy constraints handling for the preparation step.
     */
    private function preparePolicyConstraints(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if (! $extensions->hasPolicyConstraints()) {
            return $state;
        }
        $ext = $extensions->policyConstraints();
        // (i.1)
        if ($ext->hasRequireExplicitPolicy() &&
            $ext->requireExplicitPolicy() < $state->explicitPolicy()) {
            $state = $state->withExplicitPolicy($ext->requireExplicitPolicy());
        }
        // (i.2)
        if ($ext->hasInhibitPolicyMapping() &&
            $ext->inhibitPolicyMapping() < $state->policyMapping()) {
            $state = $state->withPolicyMapping($ext->inhibitPolicyMapping());
        }
        return $state;
    }

    /**
     * Apply inhibit any-policy handling for the preparation step.
     */
    private function prepareInhibitAnyPolicy(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if ($extensions->hasInhibitAnyPolicy()) {
            $ext = $extensions->inhibitAnyPolicy();
            if ($ext->skipCerts() < $state->inhibitAnyPolicy()) {
                $state = $state->withInhibitAnyPolicy($ext->skipCerts());
            }
        }
        return $state;
    }

    /**
     * Verify maximum certification path length for the preparation step.
     */
    private function verifyMaxPathLength(ValidatorState $state, Certificate $cert): ValidatorState
    {
        if (! $cert->isSelfIssued()) {
            if ($state->maxPathLength() <= 0) {
                throw new PathValidationException('Certification path length exceeded.');
            }
            $state = $state->withMaxPathLength($state->maxPathLength() - 1);
        }
        return $state;
    }

    /**
     * Check key usage extension for the preparation step.
     */
    private function checkKeyUsage(Certificate $cert): void
    {
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if ($extensions->hasKeyUsage()) {
            $ext = $extensions->keyUsage();
            if (! $ext->isKeyCertSign()) {
                throw new PathValidationException('keyCertSign usage not set.');
            }
        }
    }

    /**
     * Intersect the permitted subtrees and unite the excluded subtrees of the certificate into the state.
     *
     * @see https://tools.ietf.org/html/rfc5280#section-6.1.4
     */
    private function processNameConstraints(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $ext = $cert->tbsCertificate()
            ->extensions()
            ->nameConstraints();
        if (! $ext->hasPermittedSubtrees() && ! $ext->hasExcludedSubtrees()) {
            throw new PathValidationException('Name constraints extension must contain at least one subtree.');
        }
        if ($ext->hasPermittedSubtrees()) {
            $subtrees = $ext->permittedSubtrees();
            $this->assertSubtreesSupported($subtrees);
            $state = $state->withAdditionalPermittedSubtrees($subtrees);
        }
        if ($ext->hasExcludedSubtrees()) {
            $subtrees = $ext->excludedSubtrees();
            $this->assertSubtreesSupported($subtrees);
            $state = $state->withAdditionalExcludedSubtrees($subtrees);
        }
        return $state;
    }

    /**
     * Reject constraints that cannot be enforced instead of letting the names they cover through unchecked.
     */
    private function assertSubtreesSupported(GeneralSubtrees $subtrees): void
    {
        foreach ($subtrees->all() as $subtree) {
            NameConstraintsMatcher::assertSupported($subtree);
        }
    }

    /**
     * Process basic constraints extension.
     */
    private function processBasicContraints(Certificate $cert): void
    {
        // a v1 or v2 certificate carries no extensions, so it asserts nothing about being a CA. RFC 5280 section
        // 6.1.4 (k) requires it to be either confirmed as a CA certificate out-of-band or rejected; the application
        // states that confirmation through the configuration.
        if ($cert->tbsCertificate()->version() !== TBSCertificate::VERSION_3) {
            if (! $this->config->legacyV1IntermediatesTrusted()) {
                throw new PathValidationException(
                    'Certificate is not a v3 certificate and cannot be verified as a CA certificate.'
                );
            }
            return;
        }
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if (! $extensions->hasBasicConstraints()) {
            throw new PathValidationException('v3 certificate must have basicConstraints extension.');
        }
        // verify that cA is set to TRUE
        if (! $extensions->basicConstraints()->isCA()) {
            throw new PathValidationException('Certificate is not a CA certificate.');
        }
    }

    /**
     * Process pathLenConstraint.
     */
    private function processPathLengthContraint(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $extensions = $cert->tbsCertificate()
            ->extensions();
        if ($extensions->hasBasicConstraints()) {
            $ext = $extensions->basicConstraints();
            if ($ext->hasPathLen()) {
                if ($ext->pathLen() < $state->maxPathLength()) {
                    $state = $state->withMaxPathLength($ext->pathLen());
                }
            }
        }
        return $state;
    }

    /**
     * Process the extensions of the current certificate.
     *
     * Every critical extension must be recognized and processed, otherwise the certificate must be rejected.
     *
     * @see https://tools.ietf.org/html/rfc5280#section-4.2
     */
    private function processExtensions(ValidatorState $state, Certificate $cert): ValidatorState
    {
        $recognized = [...self::PROCESSED_EXTENSIONS, ...$this->config->additionalCriticalExtensions()];
        foreach ($cert->tbsCertificate()->extensions() as $extension) {
            if (! $extension->isCritical()) {
                continue;
            }
            if (! in_array($extension->oid(), $recognized, true)) {
                throw new PathValidationException(sprintf(
                    'Certificate contains an unhandled critical extension: %s.',
                    $extension->extensionName()
                ));
            }
        }
        return $state;
    }

    private function calculatePolicyIntersection(ValidatorState $state): ValidatorState
    {
        // (i) If the valid_policy_tree is NULL, the intersection is NULL
        if (! $state->hasValidPolicyTree()) {
            return $state;
        }
        // (ii) If the valid_policy_tree is not NULL and
        // the user-initial-policy-set is any-policy, the intersection
        // is the entire valid_policy_tree
        $initial_policies = $this->config->policySet();
        if (in_array(PolicyInformation::OID_ANY_POLICY, $initial_policies, true)) {
            return $state;
        }
        // (iii) If the valid_policy_tree is not NULL and the
        // user-initial-policy-set is not any-policy, calculate
        // the intersection of the valid_policy_tree and the
        // user-initial-policy-set as follows
        return $state->validPolicyTree()
            ->calculateIntersection($state, $initial_policies);
    }
}
