<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use const E_USER_DEPRECATED;
use Iterator;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\AAControlsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;

/**
 * requireExplicitPolicy and inhibitPolicyMapping in policyConstraints, the SkipCerts of inhibitAnyPolicy and the
 * pathLenConstraint of aaControls are counts, so none of them can be negative. A negative value is still read as it
 * is, with a deprecation notice naming the field, and will be refused in 2.0.0. Zero, positive values up to
 * PHP_INT_MAX and absent fields decode as before, without any notice.
 *
 * Each case goes through Certificate::fromDER() on a certificate signed over the bytes it carries.
 *
 * @internal
 */
final class NegativeSkipCertsTest extends TestCase
{
    private const REQUIRE_EXPLICIT_POLICY = 'requireExplicitPolicy';

    private const INHIBIT_POLICY_MAPPING = 'inhibitPolicyMapping';

    private const INHIBIT_ANY_POLICY = 'inhibitAnyPolicy';

    private const AA_CONTROLS = 'aaControls';

    private const FIELDS = [
        self::REQUIRE_EXPLICIT_POLICY,
        self::INHIBIT_POLICY_MAPPING,
        self::INHIBIT_ANY_POLICY,
        self::AA_CONTROLS,
    ];

    private const NOTICES = [
        self::REQUIRE_EXPLICIT_POLICY => 'A negative requireExplicitPolicy in policyConstraints is deprecated and will '
            . 'be refused in 2.0.0.',
        self::INHIBIT_POLICY_MAPPING => 'A negative inhibitPolicyMapping in policyConstraints is deprecated and will '
            . 'be refused in 2.0.0.',
        self::INHIBIT_ANY_POLICY => 'A negative SkipCerts in inhibitAnyPolicy is deprecated and will be refused in '
            . '2.0.0.',
        self::AA_CONTROLS => 'A negative pathLenConstraint in aaControls is deprecated and will be refused in 2.0.0.',
    ];

    private static ?PrivateKeyInfo $issuerKey = null;

    private static ?PrivateKeyInfo $subjectKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$issuerKey = self::key('acme-ca-rsa');
        self::$subjectKey = self::key('acme-interm-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$issuerKey = null;
        self::$subjectKey = null;
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function negativeProvider(): Iterator
    {
        foreach (self::FIELDS as $field) {
            foreach ([-1, -128, PHP_INT_MIN] as $value) {
                yield "{$field} {$value}" => [$field, $value];
            }
        }
    }

    /**
     * @return Iterator<string, array{string, int}>
     */
    public static function conformingProvider(): Iterator
    {
        foreach (self::FIELDS as $field) {
            foreach ([0, 1, PHP_INT_MAX] as $value) {
                yield "{$field} {$value}" => [$field, $value];
            }
        }
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function fieldProvider(): Iterator
    {
        foreach (self::FIELDS as $field) {
            yield $field => [$field];
        }
    }

    #[Test]
    #[DataProvider('negativeProvider')]
    public function aNegativeValueIsReadWithADeprecationNotice(string $field, int $value): void
    {
        [$extensions, $notices] = self::decode(self::extensionWith($field, $value));

        static::assertSame([self::NOTICES[$field]], $notices);
        static::assertSame($value, self::read($extensions, $field));
    }

    #[Test]
    #[DataProvider('conformingProvider')]
    public function aConformingValueIsReadSilently(string $field, int $value): void
    {
        [$extensions, $notices] = self::decode(self::extensionWith($field, $value));

        static::assertSame([], $notices);
        static::assertSame($value, self::read($extensions, $field));
    }

    #[Test]
    #[DataProvider('fieldProvider')]
    public function anAbsentFieldIsReadSilently(string $field): void
    {
        [$extensions, $notices] = self::decode(self::extensionWithout($field));

        static::assertSame([], $notices);
        static::assertNull(self::read($extensions, $field));
    }

    #[Test]
    public function bothPolicyConstraintsFieldsAreReportedWhenBothAreNegative(): void
    {
        [$extensions, $notices] = self::decode(self::policyConstraints(-1, -2));

        static::assertSame(
            [self::NOTICES[self::REQUIRE_EXPLICIT_POLICY], self::NOTICES[self::INHIBIT_POLICY_MAPPING]],
            $notices
        );
        static::assertSame(-1, self::read($extensions, self::REQUIRE_EXPLICIT_POLICY));
        static::assertSame(-2, self::read($extensions, self::INHIBIT_POLICY_MAPPING));
    }

    #[Test]
    public function onlyTheNegativePolicyConstraintsFieldIsReported(): void
    {
        [$extensions, $notices] = self::decode(self::policyConstraints(1, -1));

        static::assertSame([self::NOTICES[self::INHIBIT_POLICY_MAPPING]], $notices);
        static::assertSame(1, self::read($extensions, self::REQUIRE_EXPLICIT_POLICY));
        static::assertSame(-1, self::read($extensions, self::INHIBIT_POLICY_MAPPING));
    }

    private static function extensionWith(string $field, int $value): Sequence
    {
        return match ($field) {
            self::REQUIRE_EXPLICIT_POLICY => self::policyConstraints($value, null),
            self::INHIBIT_POLICY_MAPPING => self::policyConstraints(null, $value),
            self::INHIBIT_ANY_POLICY => self::extension(Extension::OID_INHIBIT_ANY_POLICY, Integer::create($value)),
            self::AA_CONTROLS => self::extension(Extension::OID_AA_CONTROLS, Sequence::create(Integer::create($value))),
        };
    }

    private static function extensionWithout(string $field): ?Sequence
    {
        return match ($field) {
            self::REQUIRE_EXPLICIT_POLICY => self::policyConstraints(null, 2),
            self::INHIBIT_POLICY_MAPPING => self::policyConstraints(2, null),
            self::INHIBIT_ANY_POLICY => null,
            self::AA_CONTROLS => self::extension(Extension::OID_AA_CONTROLS, Sequence::create(Boolean::create(false))),
        };
    }

    private static function read(Extensions $extensions, string $field): ?int
    {
        if ($field === self::INHIBIT_ANY_POLICY) {
            return $extensions->hasInhibitAnyPolicy() ? $extensions->inhibitAnyPolicy()->skipCerts() : null;
        }
        if ($field === self::AA_CONTROLS) {
            $aaControls = $extensions->get(Extension::OID_AA_CONTROLS);
            static::assertInstanceOf(AAControlsExtension::class, $aaControls);

            return $aaControls->hasPathLen() ? $aaControls->pathLen() : null;
        }
        $policyConstraints = $extensions->policyConstraints();
        if ($field === self::REQUIRE_EXPLICIT_POLICY) {
            return $policyConstraints->hasRequireExplicitPolicy() ? $policyConstraints->requireExplicitPolicy() : null;
        }

        return $policyConstraints->hasInhibitPolicyMapping() ? $policyConstraints->inhibitPolicyMapping() : null;
    }

    private static function policyConstraints(?int $requireExplicitPolicy, ?int $inhibitPolicyMapping): Sequence
    {
        $fields = [];
        if ($requireExplicitPolicy !== null) {
            $fields[] = ImplicitlyTaggedType::create(0, Integer::create($requireExplicitPolicy));
        }
        if ($inhibitPolicyMapping !== null) {
            $fields[] = ImplicitlyTaggedType::create(1, Integer::create($inhibitPolicyMapping));
        }

        return self::extension(Extension::OID_POLICY_CONSTRAINTS, Sequence::create(...$fields));
    }

    /**
     * Decode a signed certificate carrying the given extension and collect the deprecation notices it raises.
     *
     * @return array{Extensions, list<string>}
     */
    private static function decode(?Sequence $extension): array
    {
        $der = self::certificate($extension);
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $certificate = Certificate::fromDER($der);
        } finally {
            restore_error_handler();
        }

        return [$certificate->tbsCertificate()->extensions(), $notices];
    }

    /**
     * An Extension SEQUENCE carrying the given value as it is, marked critical, so that a negative value reaches the
     * decoder.
     */
    private static function extension(string $oid, Element $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create($oid), Boolean::create(true), OctetString::create(
            $value->toDER()
        ));
    }

    /**
     * Build a CA certificate carrying basicConstraints and the given extension, signed over exactly the bytes
     * produced.
     */
    private static function certificate(?Sequence $extension): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $tbs = TBSCertificate::create(
            Name::fromString('cn=Sub'),
            self::$subjectKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->withSignature($algorithm)
            ->withVersion(TBSCertificate::VERSION_3);
        $elements = [];
        foreach ($tbs->toASN1()->elements() as $element) {
            $elements[] = $element->asElement();
        }
        $extensions = [self::extension(Extension::OID_BASIC_CONSTRAINTS, Sequence::create(Boolean::create(true)))];
        if ($extension !== null) {
            $extensions[] = $extension;
        }
        $elements[] = ExplicitlyTaggedType::create(3, Sequence::create(...$extensions));
        $signed = Sequence::create(...$elements);
        $signature = Crypto::getDefault()->sign($signed->toDER(), self::$issuerKey, $algorithm);

        return Sequence::create($signed, $algorithm->toASN1(), $signature->bitString())->toDER();
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
