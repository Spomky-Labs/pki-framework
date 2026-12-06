<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\IPv4Address;

/**
 * The comparison bound counts only the subtrees of a name's own form, but the checks still walked every subtree of
 * every form for every name, so 1000 iPAddress names under 1000 dNSName subtrees passed the bound and took seconds.
 *
 * @internal
 */
final class NameConstraintFormTest extends TestCase
{
    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    public static function setUpBeforeClass(): void
    {
        self::$rootKey = self::key('acme-ca-rsa');
        self::$caKey = self::key('acme-interm-rsa');
        self::$leafKey = self::key('acme-rsa');
    }

    public static function tearDownAfterClass(): void
    {
        self::$rootKey = null;
        self::$caKey = null;
        self::$leafKey = null;
    }

    /**
     * @return Iterator<string, array{bool}>
     */
    public static function subtreeKindProvider(): Iterator
    {
        yield 'permitted' => [true];
        yield 'excluded' => [false];
    }

    #[Test]
    #[DataProvider('subtreeKindProvider')]
    public function subtreesOfAnotherFormAreNotWalked(bool $permitted): void
    {
        $subtrees = [];
        for ($i = 0; $i < 2000; ++$i) {
            $subtrees[] = GeneralSubtree::create(DNSName::create("q{$i}.invalid"));
        }
        $subtrees = GeneralSubtrees::create(...$subtrees);
        $names = [];
        for ($i = 0; $i < 2000; ++$i) {
            $names[] = IPv4Address::create('10.0.' . intdiv($i, 256) . '.' . ($i % 256));
        }
        $path = self::path(
            $permitted ? NameConstraintsExtension::create(true, $subtrees) : NameConstraintsExtension::create(
                true,
                null,
                $subtrees
            ),
            Name::create(),
            SubjectAlternativeNameExtension::create(true, GeneralNames::create(...$names))
        );
        $start = microtime(true);
        static::assertInstanceOf(PathValidationResult::class, $path->validate(self::config()));
        static::assertLessThan(1.0, microtime(true) - $start);
    }

    private static function path(NameConstraintsExtension $nc, Name $subject, Extension ...$leafExtensions): CertificationPath
    {
        $alg = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $validity = Validity::fromStrings('2024-01-01', '2034-01-01');
        $root = TBSCertificate::create(
            Name::fromString('cn=Root'),
            self::$rootKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            $validity
        )->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, true)))->sign($alg, self::$rootKey);
        $ca = TBSCertificate::create(
            Name::fromString('cn=CA'),
            self::$caKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            $validity
        )->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, true), $nc))
            ->sign($alg, self::$rootKey);
        $leaf = TBSCertificate::create($subject, self::$leafKey->publicKeyInfo(), Name::fromString('cn=CA'), $validity)
            ->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, false), ...$leafExtensions))
            ->sign($alg, self::$caKey);
        return CertificationPath::create(
            $root,
            Certificate::fromDER($ca->toDER()),
            Certificate::fromDER($leaf->toDER())
        );
    }

    private static function config(): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 5);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
