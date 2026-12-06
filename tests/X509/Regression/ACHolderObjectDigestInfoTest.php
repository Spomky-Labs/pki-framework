<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\AlgorithmIdentifierType;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\MD5AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA1AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA224AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA512AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\AttributeCertificate\ObjectDigestInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\Exception\ACValidationException;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;

/**
 * The validator identified the holder of an attribute certificate by its baseCertificateID and entityName and never
 * looked at its objectDigestInfo. An issuer that bound the attribute certificate to one key, next to a name or an
 * issuer and serial number, had that binding ignored: any certificate with that name was accepted, whatever its
 * key. A holder made of an objectDigestInfo alone identified no certificate, even the right one.
 *
 * Refusing those attribute certificates changes what validates, so the digest is ignored by default as before. An
 * attribute certificate accepted only because its digest is ignored now triggers a deprecation notice, and
 * ACValidationConfig::withObjectDigestInfoChecked() lets the caller check the digest or keep ignoring it.
 *
 * @internal
 */
final class ACHolderObjectDigestInfoTest extends TestCase
{
    private const NAME_MISMATCH = "Name mismatch of AC's holder PKC.";

    private const DIGEST_MISMATCH = "Object digest of AC's holder doesn't identify the holder PKC.";

    private const NOTICE = 'The objectDigestInfo of the attribute certificate holder does not match the holder '
        . 'certificate, or cannot be checked, and is ignored. Accepting such an attribute certificate is deprecated: '
        . 'it will be refused by default in 2.0.0. Call ACValidationConfig::withObjectDigestInfoChecked(true) to '
        . 'refuse it now, or withObjectDigestInfoChecked(false) to keep ignoring the digest.';

    private const EVALUATION_TIME = '2026-01-01';

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $aaKey = null;

    private static ?PrivateKeyInfo $holderKey = null;

    private static ?PrivateKeyInfo $otherKey = null;

    /**
     * @var null|array{Certificate, Certificate, Certificate}
     */
    private static ?array $chain = null;

    public static function setUpBeforeClass(): void
    {
        self::$caKey = self::key('acme-ca-rsa');
        self::$aaKey = self::key('acme-interm-rsa');
        self::$holderKey = self::key('acme-rsa');
        self::$otherKey = self::key('acme-ec');
        $root = self::certificate('cn=Root', 1, self::$caKey, null, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
        $aa = self::certificate('cn=AA', 2, self::$aaKey, 'cn=Root', Extensions::create(
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
        ));
        $holder = self::certificate('cn=Holder', 3, self::$holderKey, 'cn=Root', Extensions::create(
            BasicConstraintsExtension::create(true, false)
        ));
        self::$chain = [$root, $aa, $holder];
    }

    public static function tearDownAfterClass(): void
    {
        self::$caKey = null;
        self::$aaKey = null;
        self::$holderKey = null;
        self::$otherKey = null;
        self::$chain = null;
    }

    /**
     * Holder options, objectDigestInfo, outcome when the digest is ignored, whether that outcome is announced as
     * deprecated, outcome when the digest is checked. An outcome is null when the attribute certificate is accepted,
     * the message of the refusal otherwise.
     *
     * @return iterable<string, array{list<string>, null|array{int, string, string, int}, ?string, bool, ?string}>
     */
    public static function holders(): iterable
    {
        yield 'objectDigestInfo only, of the holder key' => [
            [],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'sha256', 0],
            self::NAME_MISMATCH,
            false,
            null,
        ];
        yield 'objectDigestInfo only, of the holder certificate' => [
            [],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT, 'holder', 'sha256', 0],
            self::NAME_MISMATCH,
            false,
            null,
        ];
        yield 'objectDigestInfo only, of another key' => [
            [],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'other', 'sha256', 0],
            self::NAME_MISMATCH,
            false,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo of another key' => [
            ['base'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'other', 'sha256', 0],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'entityName and objectDigestInfo of another key' => [
            ['entity'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'other', 'sha256', 0],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo of another certificate' => [
            ['base'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT, 'other', 'sha256', 0],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo of the holder certificate digested as a key' => [
            ['base'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder-certificate', 'sha256', 0],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo of another object type' => [
            ['base'],
            [ObjectDigestInfo::TYPE_OTHER_OBJECT_TYPES, 'holder', 'sha256', 0],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo with an unsupported digest algorithm' => [
            ['base'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'md5', 0],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo with unused bits' => [
            ['base'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'sha256', 1],
            null,
            true,
            self::DIGEST_MISMATCH,
        ];
        yield 'baseCertificateID and objectDigestInfo of the holder key' => [
            ['base'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'sha256', 0],
            null,
            false,
            null,
        ];
        yield 'entityName and objectDigestInfo of the holder certificate' => [
            ['entity'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT, 'holder', 'sha256', 0],
            null,
            false,
            null,
        ];
        yield 'all three options, matching' => [
            ['base', 'entity'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'sha512', 0],
            null,
            false,
            null,
        ];
        yield 'baseCertificateID only' => [['base'], null, null, false, null];
        yield 'entityName only' => [['entity'], null, null, false, null];
        yield 'baseCertificateID and entityName' => [['base', 'entity'], null, null, false, null];
        yield 'no option' => [[], null, self::NAME_MISMATCH, false, self::NAME_MISMATCH];
        yield 'baseCertificateID of another certificate and objectDigestInfo of the holder key' => [
            ['base-other'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'sha256', 0],
            self::NAME_MISMATCH,
            false,
            self::NAME_MISMATCH,
        ];
        yield 'entityName of another subject and objectDigestInfo of the holder key' => [
            ['entity-other'],
            [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'holder', 'sha256', 0],
            self::NAME_MISMATCH,
            false,
            self::NAME_MISMATCH,
        ];
    }

    /**
     * @param list<string> $options
     * @param null|array{int, string, string, int} $digest
     */
    #[Test]
    #[DataProvider('holders')]
    public function byDefaultTheDigestIsIgnoredAndAnAcceptanceItWouldRefuseIsAnnounced(
        array $options,
        ?array $digest,
        ?string $ignored,
        bool $announced,
        ?string $checked
    ): void {
        [$outcome, $notices] = self::validate(self::holder($options, $digest), null);

        static::assertSame($ignored, $outcome);
        static::assertSame($announced ? [self::NOTICE] : [], $notices);
    }

    /**
     * @param list<string> $options
     * @param null|array{int, string, string, int} $digest
     */
    #[Test]
    #[DataProvider('holders')]
    public function theDigestCanBeIgnoredOnPurposeWithoutNotice(
        array $options,
        ?array $digest,
        ?string $ignored,
        bool $announced,
        ?string $checked
    ): void {
        [$outcome, $notices] = self::validate(self::holder($options, $digest), false);

        static::assertSame($ignored, $outcome);
        static::assertSame([], $notices);
    }

    /**
     * @param list<string> $options
     * @param null|array{int, string, string, int} $digest
     */
    #[Test]
    #[DataProvider('holders')]
    public function theDigestCanBeChecked(
        array $options,
        ?array $digest,
        ?string $ignored,
        bool $announced,
        ?string $checked
    ): void {
        [$outcome, $notices] = self::validate(self::holder($options, $digest), true);

        static::assertSame($checked, $outcome);
        static::assertSame([], $notices);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function digestAlgorithms(): iterable
    {
        yield 'SHA-1' => ['sha1'];
        yield 'SHA-224' => ['sha224'];
        yield 'SHA-256' => ['sha256'];
        yield 'SHA-384' => ['sha384'];
        yield 'SHA-512' => ['sha512'];
    }

    #[Test]
    #[DataProvider('digestAlgorithms')]
    public function aDigestOfEverySupportedAlgorithmIsChecked(string $algorithm): void
    {
        foreach ([ObjectDigestInfo::TYPE_PUBLIC_KEY, ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT] as $type) {
            [$outcome, $notices] = self::validate(self::holder(['base'], [$type, 'holder', $algorithm, 0]), null);
            static::assertNull($outcome);
            static::assertSame([], $notices);

            [$outcome] = self::validate(self::holder([], [$type, 'holder', $algorithm, 0]), true);
            static::assertNull($outcome);

            [$outcome] = self::validate(self::holder([], [$type, 'other', $algorithm, 0]), true);
            static::assertSame(self::DIGEST_MISMATCH, $outcome);
        }
    }

    #[Test]
    public function anAttributeCertificateRefusedForAnotherReasonIsNotAnnounced(): void
    {
        $holder = self::holder(['base'], [ObjectDigestInfo::TYPE_PUBLIC_KEY, 'other', 'sha256', 0]);

        [$outcome, $notices] = self::validate($holder, null, '2024-06-01');

        static::assertSame('Validity period has not started.', $outcome);
        static::assertSame([], $notices);
    }

    /**
     * A holder name that cannot be compared with the certificate is a validation failure when the digest is checked,
     * as it is otherwise.
     */
    #[Test]
    public function aHolderNameThatCannotBeComparedIsAValidationFailureWhenTheDigestIsChecked(): void
    {
        $holder = Holder::create()->withEntityName(GeneralNames::create(RFC822Name::create('holder@example.com')));

        foreach ([null, true, false] as $checked) {
            [$outcome] = self::validate($holder, $checked);

            static::assertIsString($outcome);
            static::assertStringStartsWith("Failed to match AC's holder PKC: ", $outcome);
        }
    }

    #[Test]
    public function theChoiceIsKeptByTheConfiguration(): void
    {
        [$root, $aa, $holder] = self::$chain;
        $config = ACValidationConfig::create(
            CertificationPath::create($root, $holder),
            CertificationPath::create($root, $aa)
        );

        static::assertNull($config->objectDigestInfoChecked());
        static::assertTrue($config->withObjectDigestInfoChecked(true)->objectDigestInfoChecked());
        static::assertFalse($config->withObjectDigestInfoChecked(false)->objectDigestInfoChecked());
        static::assertNull($config->objectDigestInfoChecked());
    }

    /**
     * @return array{?string, list<string>}
     */
    private static function validate(Holder $holder, ?bool $checked, ?string $at = null): array
    {
        [$root, $aa, $holderCertificate] = self::$chain;
        $time = new DateTimeImmutable($at ?? self::EVALUATION_TIME);
        $config = ACValidationConfig::create(
            CertificationPath::create($root, $holderCertificate),
            CertificationPath::create($root, $aa)
        )
            ->withPathValidationConfig(PathValidationConfig::create($time, 3)->withTrustAnchor($root))
            ->withEvaluationTime($time);
        if ($checked !== null) {
            $config = $config->withObjectDigestInfoChecked($checked);
        }
        $acinfo = AttributeCertificateInfo::create(
            $holder,
            AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )->withSerialNumber(1);
        $ac = AttributeCertificate::fromDER(
            $acinfo->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$aaKey)->toDER()
        );

        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);
        try {
            static::assertSame($ac, ACValidator::create($ac, $config)->validate());
            $outcome = null;
        } catch (ACValidationException $e) {
            $outcome = $e->getMessage();
        } finally {
            restore_error_handler();
        }

        return [$outcome, $notices];
    }

    /**
     * @param list<string> $options
     * @param null|array{int, string, string, int} $digest
     */
    private static function holder(array $options, ?array $digest): Holder
    {
        [$root, $aa, $holderCertificate] = self::$chain;
        $holder = Holder::create();
        foreach ($options as $option) {
            $holder = match ($option) {
                'base' => $holder->withBaseCertificateID(IssuerSerial::fromPKC($holderCertificate)),
                'base-other' => $holder->withBaseCertificateID(IssuerSerial::fromPKC($aa)),
                'entity' => $holder->withEntityName(
                    GeneralNames::create(DirectoryName::create($holderCertificate->tbsCertificate()->subject()))
                ),
                'entity-other' => $holder->withEntityName(
                    GeneralNames::create(DirectoryName::create($root->tbsCertificate()->subject()))
                ),
            };
        }
        if ($digest === null) {
            return $holder;
        }
        [$type, $of, $algorithm, $unusedBits] = $digest;
        $data = match ([$type === ObjectDigestInfo::TYPE_PUBLIC_KEY_CERT, $of]) {
            [false, 'holder'] => self::$holderKey->publicKeyInfo()->toDER(),
            [false, 'other'] => self::$otherKey->publicKeyInfo()->toDER(),
            [false, 'holder-certificate'], [true, 'holder'] => $holderCertificate->toDER(),
            [true, 'other'] => $aa->toDER(),
        };

        return $holder->withObjectDigestInfo(ObjectDigestInfo::create(
            $type,
            self::algorithm($algorithm),
            BitString::create(hash($algorithm, $data, true), $unusedBits),
            $type === ObjectDigestInfo::TYPE_OTHER_OBJECT_TYPES ? '1.3.6.1.4.1.99999.2' : null
        ));
    }

    private static function algorithm(string $name): AlgorithmIdentifierType
    {
        return match ($name) {
            'md5' => MD5AlgorithmIdentifier::create(),
            'sha1' => SHA1AlgorithmIdentifier::create(),
            'sha224' => SHA224AlgorithmIdentifier::create(),
            'sha256' => SHA256AlgorithmIdentifier::create(),
            'sha384' => SHA384AlgorithmIdentifier::create(),
            'sha512' => SHA512AlgorithmIdentifier::create(),
        };
    }

    private static function certificate(
        string $subject,
        int $serial,
        PrivateKeyInfo $subjectKey,
        ?string $issuer,
        Extensions $extensions
    ): Certificate {
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer ?? $subject),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber($serial);

        return Certificate::fromDER(
            $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$caKey)->toDER()
        );
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
