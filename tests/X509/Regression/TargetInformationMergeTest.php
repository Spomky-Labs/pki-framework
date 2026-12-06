<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use function count;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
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
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\Exception\ACValidationException;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\Target;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\TargetGroup;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\TargetName;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\Targets;
use SpomkyLabs\Pki\X509\Certificate\Extension\TargetInformationExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;

/**
 * The targets of every Targets element of the extension were merged one element at a time, each merge copying the
 * targets gathered so far. An extension made of many one-target Targets elements, which the validator reads after
 * the signature of the attribute certificate is verified, cost a time quadratic in its size: tens of thousands of
 * them took seconds. The targets are now gathered in one pass, in the same order.
 *
 * @internal
 */
final class TargetInformationMergeTest extends TestCase
{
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
     * @return iterable<string, array{list<Targets>|array<string, Targets>}>
     */
    public static function extensions(): iterable
    {
        yield 'no Targets element' => [[]];
        yield 'one empty Targets element' => [[Targets::create()]];
        yield 'one Targets element of mixed targets' => [[
            Targets::create(self::targetName('a'), self::targetGroup('b'), self::targetName('c'), self::targetUri('d')),
        ]];
        yield 'one target per Targets element' => [[
            Targets::create(self::targetName('a')),
            Targets::create(self::targetGroup('b')),
            Targets::create(self::targetName('c')),
        ]];
        yield 'empty, single and long Targets elements interleaved' => [[
            Targets::create(),
            Targets::create(self::targetGroup('a'), self::targetName('b')),
            Targets::create(),
            Targets::create(self::targetName('c')),
            Targets::create(self::targetGroup('d'), self::targetGroup('e'), self::targetName('f'), self::targetUri('g'), self::targetName('h')),
            Targets::create(),
        ]];
        yield 'the same target repeated across Targets elements' => [[
            Targets::create(self::targetName('a'), self::targetName('a')),
            Targets::create(self::targetName('a')),
            Targets::create(self::targetGroup('a'), self::targetName('a')),
        ]];
        yield 'Targets elements passed by name' => [[
            'first' => Targets::create(self::targetName('a'), self::targetGroup('b')),
            'second' => Targets::create(self::targetName('c')),
        ]];
    }

    /**
     * @param array<Targets> $elements
     */
    #[Test]
    #[DataProvider('extensions')]
    public function theTargetsAreTheSameAsWithTheFormerMerge(array $elements): void
    {
        $extension = TargetInformationExtension::create(true, ...$elements);
        $expected = self::formerMerge($elements);

        static::assertSame($expected, $extension->targets()->all());
        static::assertSame($expected, iterator_to_array($extension));
        static::assertCount(count($expected), $extension);
        static::assertSame(
            array_values(array_filter($expected, static fn (Target $t): bool => $t->type() === Target::TYPE_NAME)),
            $extension->names()
        );
        static::assertSame(
            array_values(array_filter($expected, static fn (Target $t): bool => $t->type() === Target::TYPE_GROUP)),
            $extension->groups()
        );
    }

    /**
     * @param array<Targets> $elements
     */
    #[Test]
    #[DataProvider('extensions')]
    public function aDecodedExtensionKeepsTheOrderOfTheFormerMerge(array $elements): void
    {
        $der = TargetInformationExtension::create(true, ...$elements)->toASN1()->toDER();
        $decoded = TargetInformationExtension::fromASN1(Sequence::fromDER($der));
        static::assertInstanceOf(TargetInformationExtension::class, $decoded);

        static::assertSame(
            self::describe(self::formerMerge($elements)),
            self::describe($decoded->targets()->all())
        );
    }

    #[Test]
    public function manyOneTargetElementsAreMergedInLinearTime(): void
    {
        $elements = [];
        for ($i = 0; $i < 32000; ++$i) {
            $elements[] = Targets::create(self::targetName('a'));
        }
        $extension = TargetInformationExtension::create(true, ...$elements);

        $started = microtime(true);
        $count = count($extension->targets());
        $elapsed = microtime(true) - $started;

        static::assertSame(32000, $count);
        static::assertLessThan(1.0, $elapsed);
    }

    #[Test]
    public function aTargetInALaterTargetsElementStillMatches(): void
    {
        $ac = self::attributeCertificate(
            Targets::create(self::targetName('a')),
            Targets::create(),
            Targets::create(self::targetGroup('b'), self::targetName('c'))
        );

        static::assertSame($ac, self::validate($ac, self::targetName('c')));
        static::assertSame($ac, self::validate($ac, self::targetGroup('b')));
    }

    #[Test]
    public function aTargetInNoTargetsElementIsStillRefused(): void
    {
        $ac = self::attributeCertificate(
            Targets::create(self::targetName('a')),
            Targets::create(self::targetGroup('b'), self::targetName('c'))
        );

        $this->expectException(ACValidationException::class);
        $this->expectExceptionMessage("doesn't have a matching target");
        self::validate($ac, self::targetName('d'));
    }

    /**
     * The merge as it was written before.
     *
     * @param array<Targets> $elements
     *
     * @return Target[]
     */
    private static function formerMerge(array $elements): array
    {
        $a = [];
        foreach ($elements as $targets) {
            $a = array_merge($a, $targets->all());
        }

        return Targets::create(...$a)->all();
    }

    /**
     * @param Target[] $targets
     *
     * @return list<string>
     */
    private static function describe(array $targets): array
    {
        return array_values(array_map(static fn (Target $t): string => $t->type() . ':' . $t->string(), $targets));
    }

    private static function targetName(string $label): TargetName
    {
        return TargetName::create(DNSName::create($label . '.example'));
    }

    private static function targetGroup(string $label): TargetGroup
    {
        return TargetGroup::create(DirectoryName::fromDNString('cn=' . $label));
    }

    private static function targetUri(string $label): TargetName
    {
        return TargetName::create(UniformResourceIdentifier::create('urn:' . $label));
    }

    private static function validate(AttributeCertificate $ac, Target $target): AttributeCertificate
    {
        [$root, $aa, $holder] = self::chain();
        $config = ACValidationConfig::create(
            CertificationPath::create($root, $holder),
            CertificationPath::create($root, $aa)
        )
            ->withPathValidationConfig(PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3))
            ->withEvaluationTime(new DateTimeImmutable('2026-01-01'))
            ->withTargets($target);

        return ACValidator::create($ac, $config)->validate();
    }

    private static function attributeCertificate(Targets ...$elements): AttributeCertificate
    {
        [, $aa, $holder] = self::chain();
        $acinfo = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($holder)),
            AttCertIssuer::fromPKC($aa),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(TargetInformationExtension::create(true, ...$elements));

        return AttributeCertificate::fromDER(
            $acinfo->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$aaKey)->toDER()
        );
    }

    /**
     * @return array{Certificate, Certificate, Certificate}
     */
    private static function chain(): array
    {
        $root = self::certificate('cn=Root', self::$caKey, null, self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
        $aa = self::certificate('cn=AA', self::$aaKey, 'cn=Root', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            KeyUsageExtension::create(true, KeyUsageExtension::DIGITAL_SIGNATURE)
        ));
        $holder = self::certificate('cn=Holder', self::$holderKey, 'cn=Root', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false)
        ));

        return [$root, $aa, $holder];
    }

    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        ?string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        $tbs = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer ?? $subject),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber(1);

        return $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
