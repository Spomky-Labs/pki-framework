<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use const E_USER_DEPRECATED;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\Exception\ACValidationException;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;

/**
 * The attribute certificate validator checks the holder and issuer paths with PathValidator, under the path
 * validation configuration of the application, so the choice made with
 * PathValidationConfig::withTrustAnchorConstraintsEnforced() holds for both paths. When the paths leave the trust
 * anchor out, its restrictions refuse them with true, are ignored with false, and are announced once per path without
 * a choice. With true, the verdict no longer depends on whether the paths start with the anchor.
 *
 * @internal
 */
final class ACTrustAnchorConstraintsTest extends TestCase
{
    private const ROLE = 'urn:administrator';

    private const HOLDER_PATH_REFUSED = "Failed to validate holder PKC's certification path.";

    private const ISSUER_PATH_REFUSED = "Failed to validate issuer PKC's certification path.";

    private const NOT_APPLIED = ' They were not applied because the path does not start with that certificate.';

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $aaKey = null;

    private static ?PrivateKeyInfo $holderKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$caKey = self::key('acme-ca-rsa');
        self::$aaKey = self::key('acme-interm-rsa');
        self::$holderKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$caKey = null;
        self::$aaKey = null;
        self::$holderKey = null;
    }

    /**
     * @return Iterator<string, array{Extensions, string, string}>
     */
    public static function restrictionProvider(): Iterator
    {
        yield 'keyUsage without keyCertSign' => [
            Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
            ),
            '2034-01-01 12:00:00 UTC',
            'keyCertSign usage not set.',
        ];
        yield 'expired' => [
            Extensions::create(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            ),
            '2025-06-01 12:00:00 UTC',
            'Certificate has expired.',
        ];
        yield 'basicConstraints cA FALSE' => [
            Extensions::create(BasicConstraintsExtension::create(true, false)),
            '2034-01-01 12:00:00 UTC',
            'Certificate is not a CA certificate.',
        ];
        yield 'critical extension the validator does not process' => [
            Extensions::create(
                BasicConstraintsExtension::create(true, true),
                UnknownExtension::create('1.3.6.1.4.1.99999.1', true, NullType::create())
            ),
            '2034-01-01 12:00:00 UTC',
            'Certificate contains an unhandled critical extension: 1.3.6.1.4.1.99999.1.',
        ];
    }

    #[Test]
    #[DataProvider('restrictionProvider')]
    public function enforcedConstraintsRefuseThePathsThatLeaveTheAnchorOut(
        Extensions $rootExtensions,
        string $rootNotAfter,
        string $reason
    ): void {
        $root = self::root($rootExtensions, $rootNotAfter);

        static::assertSame([self::HOLDER_PATH_REFUSED, $reason, []], self::validate($root, true));
    }

    #[Test]
    #[DataProvider('restrictionProvider')]
    public function enforcedConstraintsGiveTheSameVerdictWhenThePathsStartWithTheAnchor(
        Extensions $rootExtensions,
        string $rootNotAfter,
        string $reason
    ): void {
        $root = self::root($rootExtensions, $rootNotAfter);

        static::assertSame([self::HOLDER_PATH_REFUSED, $reason, []], self::validate($root, true, true));
    }

    #[Test]
    #[DataProvider('restrictionProvider')]
    public function ignoredConstraintsLetThePathsThrough(
        Extensions $rootExtensions,
        string $rootNotAfter,
        string $reason
    ): void {
        $root = self::root($rootExtensions, $rootNotAfter);

        static::assertSame([null, null, []], self::validate($root, false), $reason);
        static::assertSame([null, null, []], self::validate($root, false, true), $reason);
    }

    #[Test]
    #[DataProvider('restrictionProvider')]
    public function withoutAChoiceEachPathThatLeavesTheAnchorOutIsAnnounced(
        Extensions $rootExtensions,
        string $rootNotAfter,
        string $reason
    ): void {
        $root = self::root($rootExtensions, $rootNotAfter);
        [$refusal, $pathRefusal, $notices] = self::validate($root, null);

        static::assertNull($refusal);
        static::assertNull($pathRefusal);
        static::assertCount(2, $notices);
        foreach ($notices as $notice) {
            static::assertStringStartsWith(
                'The constraints of the trust anchor certificate refuse this path: ' . $reason . self::NOT_APPLIED,
                $notice
            );
        }
    }

    #[Test]
    #[DataProvider('restrictionProvider')]
    public function withoutAChoicePathsThatStartWithTheAnchorAreStillRefused(
        Extensions $rootExtensions,
        string $rootNotAfter,
        string $reason
    ): void {
        $root = self::root($rootExtensions, $rootNotAfter);

        static::assertSame([self::HOLDER_PATH_REFUSED, $reason, []], self::validate($root, null, true));
    }

    #[Test]
    public function theConstraintsApplyToTheIssuerPathToo(): void
    {
        $root = self::root(Extensions::create(
            BasicConstraintsExtension::create(true, true),
            NameConstraintsExtension::create(
                true,
                GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::fromDNString('cn=Holder')))
            )
        ));
        $reason = "Name 'cn=AA' is not within the permitted subtrees.";

        static::assertSame([self::ISSUER_PATH_REFUSED, $reason, []], self::validate($root, true));
        static::assertSame([null, null, []], self::validate($root, false));
        [$refusal, $pathRefusal, $notices] = self::validate($root, null);
        static::assertNull($refusal);
        static::assertNull($pathRefusal);
        static::assertCount(1, $notices);
        static::assertStringStartsWith(
            'The constraints of the trust anchor certificate refuse this path: ' . $reason . self::NOT_APPLIED,
            $notices[0]
        );
    }

    #[Test]
    public function anUnrestrictedAnchorValidatesWhateverTheChoice(): void
    {
        $root = self::root(Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));

        foreach ([null, true, false] as $enforced) {
            static::assertSame([null, null, []], self::validate($root, $enforced), var_export($enforced, true));
            static::assertSame([null, null, []], self::validate($root, $enforced, true), var_export($enforced, true));
        }
    }

    #[Test]
    public function anAnchorWhoseConstraintsThePathsMeetValidatesWhateverTheChoice(): void
    {
        $root = self::root(Extensions::create(
            BasicConstraintsExtension::create(true, true),
            NameConstraintsExtension::create(
                true,
                GeneralSubtrees::create(
                    GeneralSubtree::create(DirectoryName::fromDNString('cn=Holder')),
                    GeneralSubtree::create(DirectoryName::fromDNString('cn=AA'))
                )
            )
        ));

        foreach ([null, true, false] as $enforced) {
            static::assertSame([null, null, []], self::validate($root, $enforced), var_export($enforced, true));
        }
    }

    /**
     * Validate an attribute certificate issued by an attribute authority, an end entity that may sign and is never a
     * CA, to a holder, both certified by the given root.
     *
     * The paths hold the end-entity certificates only, the anchor coming from the configuration, unless they are asked
     * to start with the anchor.
     *
     * @return array{?string, ?string, list<string>} The refusal of the attribute certificate and the reason the path
     *                                                validation gave, both null when it validates, and the deprecation
     *                                                notices
     */
    private static function validate(Certificate $root, ?bool $enforced, bool $pathsStartWithTheAnchor = false): array
    {
        $aa = self::certificate('cn=AA', self::$aaKey, 2, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
        ));
        $holder = self::certificate('cn=Holder', self::$holderKey, 3, Extensions::create(
            BasicConstraintsExtension::create(true, false)
        ));
        $ac = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($holder)),
            AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString(self::ROLE))
        )
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$aaKey);
        $pathConfig = PathValidationConfig::create(new DateTimeImmutable('2026-01-01 00:00:00 UTC'), 3)
            ->withTrustAnchor($root);
        if ($enforced !== null) {
            $pathConfig = $pathConfig->withTrustAnchorConstraintsEnforced($enforced);
        }
        $config = ACValidationConfig::create(
            $pathsStartWithTheAnchor ? CertificationPath::create($root, $holder) : CertificationPath::create($holder),
            $pathsStartWithTheAnchor ? CertificationPath::create($root, $aa) : CertificationPath::create($aa)
        )
            ->withPathValidationConfig($pathConfig)
            ->withEvaluationTime(new DateTimeImmutable('2026-01-01 00:00:00 UTC'));

        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);
        try {
            ACValidator::create($ac, $config)->validate();
            $outcome = [null, null];
        } catch (ACValidationException $e) {
            $outcome = [$e->getMessage(), $e->getPrevious()?->getMessage()];
        } finally {
            restore_error_handler();
        }

        return [...$outcome, $notices];
    }

    private static function root(Extensions $extensions, string $notAfter = '2034-01-01 12:00:00 UTC'): Certificate
    {
        $subject = Name::fromString('cn=Root');
        return TBSCertificate::create(
            $subject,
            self::$caKey->publicKeyInfo(),
            $subject,
            Validity::fromStrings('2024-01-01 12:00:00 UTC', $notAfter)
        )
            ->withExtensions($extensions)
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$caKey);
    }

    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        int $serial,
        Extensions $extensions
    ): Certificate {
        return TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber($serial)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$caKey);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
