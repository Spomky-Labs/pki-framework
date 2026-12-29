<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\NameConstraintsMatcher;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use Throwable;

/**
 * A space followed by a combining mark is still handled like any other space, so the comparisons of a certification
 * path decide as before when two names differ only there: an issuer chains to a subject, a certificate is
 * self-issued, a name falls within a directoryName subtree. Each such comparison raises the deprecation notice, since
 * 2.0.0 will decide it the other way.
 *
 * @internal
 */
final class SpaceBeforeCombiningMarkPathTest extends TestCase
{
    private const NOTICE = 'Two values that differ only in the spaces before a combining mark compare equal. This is '
        . 'deprecated: in 2.0.0, a space followed by a combining mark will be kept as it is, and such values will '
        . 'compare different.';

    private const SPELLING = "Victim\u{00B4}Bank";

    private const OTHER_SPELLING = "Victim \u{00B4}Bank";

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $subKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$subKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$subKey = null;
        self::$leafKey = null;
    }

    #[Test]
    public function anIssuerSpelledThatWayStillChainsWithANotice(): void
    {
        $validity = Validity::fromStrings('now - 1 hour', 'now + 1 hour');
        $caName = self::dn(self::SPELLING, 'Issuing CA');
        $ca = self::ca($caName, $caName, self::$rootKey);
        $leaf = TBSCertificate::create(
            self::dn('Example', 'leaf'),
            self::$leafKey->publicKeyInfo(),
            self::dn(self::OTHER_SPELLING, 'Issuing CA'),
            $validity
        )
            ->withSerialNumber(2)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);

        [$path, $notices] = self::collect(
            static fn (): CertificationPath => CertificationPath::toTarget($leaf, CertificateBundle::create($ca))
        );
        static::assertCount(2, $path);
        static::assertSame([self::NOTICE], array_unique($notices));

        [$result, $notices] = self::collect(
            static fn () => $path->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($ca))
        );
        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([self::NOTICE], array_unique($notices));
    }

    #[Test]
    public function aCertificateSpelledThatWayIsStillSelfIssuedWithANotice(): void
    {
        $ca = self::ca(
            self::dn(self::SPELLING, 'Issuing CA'),
            self::dn(self::OTHER_SPELLING, 'Issuing CA'),
            self::$rootKey
        );

        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): bool => $ca->isSelfIssued()));
    }

    #[Test]
    public function aPermittedSubtreeStillAcceptsTheNameWithANotice(): void
    {
        [$result, $notices] = self::collect(fn (): PathValidationResult => $this->validate(
            NameConstraintsExtension::create(true, self::subtrees(self::dn(self::SPELLING))),
            self::dn(self::OTHER_SPELLING, 'leaf')
        ));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([self::NOTICE], array_unique($notices));
    }

    #[Test]
    public function anExcludedSubtreeStillRefusesTheNameWithANotice(): void
    {
        [$result, $notices] = self::collect(fn (): PathValidationResult => $this->validate(
            NameConstraintsExtension::create(true, null, self::subtrees(self::dn(self::SPELLING))),
            self::dn(self::OTHER_SPELLING, 'leaf')
        ));

        static::assertInstanceOf(PathValidationException::class, $result);
        static::assertStringContainsString('is within an excluded subtree', $result->getMessage());
        static::assertSame([self::NOTICE], array_unique($notices));
    }

    #[Test]
    public function theSameSpellingIsSilent(): void
    {
        [$result, $notices] = self::collect(fn (): PathValidationResult => $this->validate(
            NameConstraintsExtension::create(true, self::subtrees(self::dn(self::SPELLING))),
            self::dn(self::SPELLING, 'leaf')
        ));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([], $notices);
    }

    #[Test]
    public function aDirectoryNameThatDiffersInAnotherRdnIsSilent(): void
    {
        $subtree = GeneralSubtree::create(DirectoryName::create(self::ou(self::SPELLING, 'A')));
        $within = DirectoryName::create(self::ou(self::OTHER_SPELLING, 'A', 'x'));
        $outside = DirectoryName::create(self::ou(self::OTHER_SPELLING, 'B', 'x'));

        static::assertSame(
            [true, [self::NOTICE]],
            self::collect(static fn (): bool => NameConstraintsMatcher::matches($subtree, $within))
        );
        static::assertSame(
            [false, []],
            self::collect(static fn (): bool => NameConstraintsMatcher::matches($subtree, $outside))
        );
    }

    #[Test]
    public function aPermittedSubtreeThatDiffersInAnotherRdnRefusesTheNameSilently(): void
    {
        [$result, $notices] = self::collect(fn (): PathValidationResult => $this->validate(
            NameConstraintsExtension::create(true, self::subtrees(self::ou(self::SPELLING, 'A'))),
            self::ou(self::OTHER_SPELLING, 'B', 'leaf')
        ));

        static::assertInstanceOf(PathValidationException::class, $result);
        static::assertStringContainsString('is not within the permitted subtrees', $result->getMessage());
        static::assertSame([], $notices);
    }

    #[Test]
    public function anExcludedSubtreeThatDiffersInAnotherRdnAcceptsTheNameSilently(): void
    {
        [$result, $notices] = self::collect(fn (): PathValidationResult => $this->validate(
            NameConstraintsExtension::create(true, null, self::subtrees(self::ou(self::SPELLING, 'A'))),
            self::ou(self::OTHER_SPELLING, 'B', 'leaf')
        ));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([], $notices);
    }

    private function validate(NameConstraintsExtension $constraints, Name $subject): PathValidationResult
    {
        $validity = Validity::fromStrings('now - 1 hour', 'now + 1 hour');
        $rootName = self::dn('Root');
        $subName = self::dn('Constrained Sub-CA');
        $root = self::ca($rootName, $rootName, self::$rootKey);
        $sub = TBSCertificate::create($subName, self::$subKey->publicKeyInfo(), $rootName, $validity)
            ->withSerialNumber(2)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
                $constraints
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);
        $leaf = TBSCertificate::create($subject, self::$leafKey->publicKeyInfo(), $subName, $validity)
            ->withSerialNumber(3)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$subKey);

        return CertificationPath::create($root, $sub, $leaf)
            ->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($root));
    }

    private static function ca(Name $subject, Name $issuer, PrivateKeyInfo $key): Certificate
    {
        return TBSCertificate::create(
            $subject,
            $key->publicKeyInfo(),
            $issuer,
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $key);
    }

    private static function subtrees(Name $base): GeneralSubtrees
    {
        return GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::create($base)));
    }

    /**
     * @param string ...$values The organization, then a common name if any, in encoding order
     */
    private static function dn(string ...$values): Name
    {
        $types = [AttributeType::OID_ORGANIZATION_NAME, AttributeType::OID_COMMON_NAME];
        $rdns = [];
        foreach ($values as $i => $value) {
            $rdns[] = RDN::create(AttributeTypeAndValue::create(
                AttributeType::create($types[$i]),
                AttributeValue::fromASN1ByOID($types[$i], UTF8String::create($value)->asUnspecified())
            ));
        }

        return Name::create(...$rdns);
    }

    /**
     * @param string ...$values The organization, the organizational unit, then a common name if any
     */
    private static function ou(string ...$values): Name
    {
        $types = [
            AttributeType::OID_ORGANIZATION_NAME,
            AttributeType::OID_ORGANIZATIONAL_UNIT_NAME,
            AttributeType::OID_COMMON_NAME,
        ];
        $rdns = [];
        foreach ($values as $i => $value) {
            $rdns[] = RDN::create(AttributeTypeAndValue::create(
                AttributeType::create($types[$i]),
                AttributeValue::fromASN1ByOID($types[$i], UTF8String::create($value)->asUnspecified())
            ));
        }

        return Name::create(...$rdns);
    }

    /**
     * @return array{mixed, list<string>}
     */
    private static function collect(callable $run): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $run();
        } catch (Throwable $e) {
            $result = $e;
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
