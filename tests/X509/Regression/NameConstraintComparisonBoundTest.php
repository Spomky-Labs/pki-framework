<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use BadMethodCallException;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\MatchingRule\MatchingRule;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\NameConstraintsMatcher;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;

/**
 * Every name of a certificate is compared with every name constraint subtree of its form that the certificates above
 * it laid down, and constraints only ever restrict, so a CA may add as many subtrees as it likes. A delegated sub-CA,
 * even one with a pathLenConstraint of 0, issued itself a self-issued certificate carrying 500 subtrees and a leaf
 * carrying 500 names, and validating that 20 KB chain took seconds.
 *
 * Each comparison also prepared both names afresh, so a single long name compared with a few thousand subtrees cost
 * as much again, whatever the number of comparisons.
 *
 * @internal
 */
final class NameConstraintComparisonBoundTest extends TestCase
{
    private const COMMON_NAME = '2.5.4.3';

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

    #[Test]
    public function aPathTakingOneComparisonMoreThanTheBoundIsRefused(): void
    {
        // the bound is 65 536: 256 names times 256 subtrees, and one more pair of another form
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('Checking the names against the name constraints takes too many comparisons.');
        self::validate(
            [...self::dnsNames('x', 256), RFC822Name::create('example.org')],
            [...self::dnsNames('y', 256), RFC822Name::create('bob@example.com')]
        );
    }

    #[Test]
    public function aPathTakingExactlyTheBoundStillValidates(): void
    {
        static::assertInstanceOf(
            PathValidationResult::class,
            self::validate(self::dnsNames('x', 256), self::dnsNames('y', 256))
        );
    }

    #[Test]
    public function namesOfAnotherFormThanTheSubtreesCostNothing(): void
    {
        // the leaf carries 256 names, none of them of the form of the 512 subtrees
        static::assertInstanceOf(
            PathValidationResult::class,
            self::validate(self::dnsNames('x', 512), self::uris(256))
        );
    }

    #[Test]
    public function aDirectoryNameSubtreeCountsOncePerRDN(): void
    {
        // 16 384 pairs only, but each subtree compares up to 5 RDNs: the subject and 255 names, times 64 subtrees of
        // 4 RDNs, is the bound, and a fifth RDN goes past it
        static::assertInstanceOf(
            PathValidationResult::class,
            self::validate(self::directoryNames(64, 4), self::sanDirectoryNames(255))
        );
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('takes too many comparisons');
        self::validate(self::directoryNames(64, 5), self::sanDirectoryNames(255));
    }

    #[Test]
    public function theBoundAppliesToTheWholePath(): void
    {
        // a CA below the constrained one carries 128 names, the leaf 129: each of them stays under the bound, the
        // path does not
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('takes too many comparisons');
        self::validate(
            [...self::dnsNames('x', 256), RFC822Name::create('example.org')],
            [...self::dnsNames('y', 128), RFC822Name::create('bob@example.com')],
            self::dnsNames('z', 128)
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function hostLengths(): iterable
    {
        yield 'the longest host a DNS name can be' => [str_repeat('a', 243) . '.example.com', true];
        yield 'one octet more' => [str_repeat('a', 244) . '.example.com', false];
    }

    #[Test]
    #[DataProvider('hostLengths')]
    public function aURIHostLongerThanADomainNameIsRefused(string $host, bool $compared): void
    {
        if (! $compared) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage('is not a host name that can be matched against a name constraint');
        }
        static::assertTrue(NameConstraintsMatcher::matches(
            GeneralSubtree::create(UniformResourceIdentifier::create('.example.com')),
            UniformResourceIdentifier::create('https://' . $host . '/')
        ));
    }

    #[Test]
    #[DataProvider('hostLengths')]
    public function aMailboxHostLongerThanADomainNameIsRefused(string $host, bool $compared): void
    {
        if (! $compared) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage('is not a host name that can be matched against a name constraint');
        }
        static::assertTrue(NameConstraintsMatcher::matches(
            GeneralSubtree::create(RFC822Name::create('.example.com')),
            RFC822Name::create('bob@' . $host)
        ));
    }

    #[Test]
    public function eachRDNIsPreparedOnceWhateverTheNumberOfComparisons(): void
    {
        $rule = self::countingRule(true);
        $subtrees = [];
        $names = [];
        for ($i = 0; $i < 20; ++$i) {
            $subtrees[] = GeneralSubtree::create(self::directoryName($rule, 'x' . $i));
            $names[] = self::directoryName($rule, 'y' . $i);
        }
        foreach ($subtrees as $subtree) {
            foreach ($names as $name) {
                static::assertFalse(NameConstraintsMatcher::matches($subtree, $name));
            }
        }
        // 20 subtrees and 20 names, prepared once each rather than once per comparison of 400
        static::assertSame(40, $rule->keys);
    }

    #[Test]
    public function aRuleThatGivesNoKeyIsStillCompared(): void
    {
        $rule = self::countingRule(false);
        $subtree = GeneralSubtree::create(self::directoryName($rule, 'Acme'));
        static::assertTrue(NameConstraintsMatcher::matches($subtree, self::directoryName($rule, 'ACME')));
        static::assertFalse(NameConstraintsMatcher::matches($subtree, self::directoryName($rule, 'Other')));
    }

    /**
     * @return iterable<string, array{Name, Name, bool}>
     */
    public static function directoryNamePairs(): iterable
    {
        $o = static fn (Element $value): AttributeTypeAndValue => AttributeTypeAndValue::create(
            AttributeType::create('2.5.4.10'),
            AttributeValue::fromASN1ByOID('2.5.4.10', $value->asUnspecified())
        );
        yield 'a prefix' => [Name::fromString('o=Acme,c=FI'), Name::fromString('cn=EE,o=Acme,c=FI'), true];
        yield 'the name itself' => [Name::fromString('o=Acme,c=FI'), Name::fromString('o=Acme,c=FI'), true];
        yield 'not a prefix' => [Name::fromString('o=Acme,c=FI'), Name::fromString('cn=EE,o=Other,c=FI'), false];
        yield 'longer than the name' => [Name::fromString('cn=EE,o=Acme,c=FI'), Name::fromString('o=Acme,c=FI'), false];
        yield 'the empty name' => [Name::fromString(''), Name::fromString('cn=EE,c=FI'), true];
        yield 'case and inner spaces' => [
            Name::fromString('o=Acme  Bank,c=FI'),
            Name::fromString('cn=EE,o=ACME BANK,c=fi'),
            true,
        ];
        yield 'printable and bmp' => [
            Name::create(RDN::create($o(PrintableString::create('Acme Bank')))),
            Name::create(RDN::create($o(BMPString::create(mb_convert_encoding('Acme Bank', 'UCS-2BE', 'UTF-8'))))),
            true,
        ];
        yield 'printable and utf8' => [
            Name::create(RDN::create($o(PrintableString::create('Acme Bank')))),
            Name::create(RDN::create($o(UTF8String::create('Acme Bank')))),
            true,
        ];
        yield 'a multi-valued RDN in another order' => [
            Name::fromString('cn=a+cn=B'),
            Name::fromString('cn=A+cn=b'),
            true,
        ];
        yield 'a multi-valued RDN with one value more' => [
            Name::fromString('cn=a+cn=b'),
            Name::fromString('cn=a+cn=b+cn=c'),
            false,
        ];
        yield 'the same values in another RDN' => [
            Name::fromString('cn=a+cn=b'),
            Name::fromString('cn=a,cn=b'),
            false,
        ];
        yield 'the same value under another type' => [Name::fromString('o=Acme'), Name::fromString('ou=Acme'), false];
    }

    #[Test]
    #[DataProvider('directoryNamePairs')]
    public function directoryNamesMatchAsBefore(Name $base, Name $name, bool $expected): void
    {
        static::assertSame($expected, NameConstraintsMatcher::matches(
            GeneralSubtree::create(DirectoryName::create($base)),
            DirectoryName::create($name)
        ));
        // asking again answers from the prepared keys, and the answer does not change
        static::assertSame($expected, NameConstraintsMatcher::matches(
            GeneralSubtree::create(DirectoryName::create($base)),
            DirectoryName::create($name)
        ));
    }

    /**
     * Validate root -> delegated CA -> self-issued CA carrying the excluded subtrees -> leaf carrying the names.
     *
     * When names are given for it, a CA carrying them is issued below the self-issued one, and issues the leaf.
     *
     * @param list<GeneralName> $excluded
     * @param list<GeneralName> $names
     * @param null|list<GeneralName> $caNames
     */
    private static function validate(array $excluded, array $names, ?array $caNames = null): PathValidationResult
    {
        $ca = static fn (string $subject, string $issuer, Extension ...$extensions): Certificate => self::certificate(
            $subject,
            self::$caKey,
            $issuer,
            $issuer === 'cn=Root' ? self::$rootKey : self::$caKey,
            Extensions::create(
                BasicConstraintsExtension::create(true, true, $caNames === null && $issuer === 'cn=Root' ? 0 : null),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
                ...$extensions
            )
        );
        $root = self::certificate('cn=Root', self::$rootKey, 'cn=Root', self::$rootKey, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
        $path = [
            $ca('cn=Delegated', 'cn=Root'),
            $ca('cn=Delegated', 'cn=Delegated', NameConstraintsExtension::create(true, null, GeneralSubtrees::create(
                ...array_map(static fn (GeneralName $base): GeneralSubtree => GeneralSubtree::create($base), $excluded)
            ))),
        ];
        $leafIssuer = 'cn=Delegated';
        if ($caNames !== null) {
            $path[] = $ca('cn=Sub', 'cn=Delegated', SubjectAlternativeNameExtension::create(
                false,
                GeneralNames::create(...$caNames)
            ));
            $leafIssuer = 'cn=Sub';
        }
        $path[] = self::certificate('cn=Leaf', self::$leafKey, $leafIssuer, self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            SubjectAlternativeNameExtension::create(false, GeneralNames::create(...$names))
        ));

        return CertificationPath::create(...$path)->validate(
            PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 5)->withTrustAnchor($root)
        );
    }

    /**
     * @return list<GeneralName>
     */
    private static function dnsNames(string $prefix, int $count): array
    {
        return array_map(static fn (int $i): DNSName => DNSName::create("{$prefix}{$i}.example.com"), range(1, $count));
    }

    /**
     * @return list<GeneralName>
     */
    private static function uris(int $count): array
    {
        return array_map(
            static fn (int $i): UniformResourceIdentifier => UniformResourceIdentifier::create("https://u{$i}.example.com/"),
            range(1, $count)
        );
    }

    /**
     * Subtrees of the given number of RDNs, none of them a prefix of the names of sanDirectoryNames().
     *
     * @return list<GeneralName>
     */
    private static function directoryNames(int $count, int $rdns): array
    {
        return array_map(
            static fn (int $i): DirectoryName => DirectoryName::fromDNString(
                implode(',', array_map(static fn (int $j): string => "ou=x{$i}r{$j}", range(1, $rdns)))
            ),
            range(1, $count)
        );
    }

    /**
     * @return list<GeneralName>
     */
    private static function sanDirectoryNames(int $count): array
    {
        return array_map(
            static fn (int $i): DirectoryName => DirectoryName::fromDNString("cn=y{$i},ou=r4,ou=r3,ou=r2,ou=r1"),
            range(1, $count)
        );
    }

    private static function directoryName(MatchingRule $rule, string $value): DirectoryName
    {
        return DirectoryName::create(Name::create(RDN::create(AttributeTypeAndValue::create(
            AttributeType::create(self::COMMON_NAME),
            new class($value, $rule) extends AttributeValue {
                public function __construct(
                    private readonly string $value,
                    private readonly MatchingRule $rule
                ) {
                    parent::__construct('2.5.4.3');
                }

                public function toASN1(): Element
                {
                    return UTF8String::create($this->value);
                }

                public function stringValue(): string
                {
                    return $this->value;
                }

                public function equalityMatchingRule(): MatchingRule
                {
                    return $this->rule;
                }

                public function rfc2253String(): string
                {
                    return $this->value;
                }

                public static function fromASN1(UnspecifiedType $el): AttributeValue
                {
                    throw new BadMethodCallException('Not decoded in this test.');
                }

                protected function _transcodedString(): string
                {
                    return $this->value;
                }
            }
        ))));
    }

    /**
     * A case insensitive rule that counts the keys it gives, or gives none.
     */
    private static function countingRule(bool $givesKeys): MatchingRule
    {
        return new class($givesKeys) extends MatchingRule {
            public int $keys = 0;

            public function __construct(
                private readonly bool $givesKeys
            ) {
            }

            public function compare(string $assertion, string $value): bool
            {
                return mb_strtolower($assertion) === mb_strtolower($value);
            }

            public function comparisonKey(string $value): ?string
            {
                if (! $this->givesKeys) {
                    return null;
                }
                ++$this->keys;

                return mb_strtolower($value);
            }
        };
    }

    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        return TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
