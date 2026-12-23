<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use BadMethodCallException;
use Closure;
use DateTimeImmutable;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\TaggedType;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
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
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\IPv4Address;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;

/**
 * The comparison bound counts, for each name, the subtrees of the name's own form only, so a name of another form
 * than every subtree costs nothing. The checks still walked every subtree of every form for every name, and every
 * certificate that laid down permitted subtrees for every name, so 2000 iPAddress names under 2000 dNSName subtrees
 * passed the bound and took seconds.
 *
 * The work is shown by how often the form of a name or of a subtree base is read while the path validates: it must
 * not grow with the number of names, subtrees or certificates of another form.
 *
 * @internal
 */
final class NameConstraintFormTest extends TestCase
{
    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    /**
     * Times the form of a counting name was read since the last reset.
     */
    private int $lookups = 0;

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

    /**
     * 2000 iPAddress names under 2000 dNSName subtrees: no name is constrained, and the path validates.
     */
    #[Test]
    #[DataProvider('subtreeKindProvider')]
    public function subtreesOfAnotherFormAreNotWalked(bool $permitted): void
    {
        $subtrees = [];
        for ($i = 0; $i < 2000; ++$i) {
            $subtrees[] = DNSName::create("q{$i}.invalid");
        }
        $names = [];
        for ($i = 0; $i < 2000; ++$i) {
            $names[] = IPv4Address::create('10.0.' . intdiv($i, 256) . '.' . ($i % 256));
        }
        $constraints = $permitted ? [$subtrees, []] : [[], $subtrees];
        static::assertInstanceOf(PathValidationResult::class, self::validate([$constraints], '', $names));
    }

    /**
     * The form of a name is read as often under one dNSName subtree as under 256.
     */
    #[Test]
    #[DataProvider('subtreeKindProvider')]
    public function aNameIsNotComparedWithTheSubtreesOfAnotherForm(bool $permitted): void
    {
        static::assertSame($this->lookupsOfOneName($permitted, 1, 1), $this->lookupsOfOneName($permitted, 1, 256));
    }

    /**
     * The form of a name is read as often below one certificate laying down a dNSName subtree as below 32 of them.
     */
    #[Test]
    #[DataProvider('subtreeKindProvider')]
    public function aNameIsNotComparedWithTheCertificatesConstrainingAnotherForm(bool $permitted): void
    {
        static::assertSame($this->lookupsOfOneName($permitted, 1, 1), $this->lookupsOfOneName($permitted, 32, 1));
    }

    /**
     * The form of a subtree base is read as often above one iPAddress name as above 256.
     */
    #[Test]
    #[DataProvider('subtreeKindProvider')]
    public function aSubtreeIsNotComparedWithTheNamesOfAnotherForm(bool $permitted): void
    {
        static::assertSame($this->lookupsOfOneSubtree($permitted, 1), $this->lookupsOfOneSubtree($permitted, 256));
    }

    /**
     * The form of a dNSName subtree base is read as often above a subject carrying one emailAddress as above one
     * carrying 256, when the emailAddress attributes of the subject are checked against the rfc822Name subtrees.
     */
    #[Test]
    #[DataProvider('subtreeKindProvider')]
    public function aSubjectEmailAddressIsNotComparedWithTheSubtreesOfAnotherForm(bool $permitted): void
    {
        static::assertSame(
            $this->lookupsOfSubjectEmailAddresses($permitted, 1),
            $this->lookupsOfSubjectEmailAddresses($permitted, 256)
        );
    }

    /**
     * @return Iterator<string, array{list<array{list<GeneralName>, list<GeneralName>}>, string, list<GeneralName>, null|string}>
     */
    public static function verdictProvider(): Iterator
    {
        $mixed = [[DNSName::create('example.com'), IPv4Address::create('10.0.0.0', '255.0.0.0')], []];
        $below = [[DNSName::create('www.example.com'), IPv4Address::create('10.0.0.0', '255.0.0.0')], []];
        $above = [[DNSName::create('example.com')], []];
        $excluded = [[[], [DNSName::create('bad.example.com')]], [[], [IPv4Address::create('192.0.2.0', '255.255.255.0')]]];
        $directory = [[DirectoryName::fromDNString('o=Acme'), DNSName::create('example.com')], []];
        yield 'a dNSName within its subtree, next to an iPAddress subtree' => [
            [$mixed],
            '',
            [DNSName::create('www.example.com')],
            null,
        ];
        yield 'an iPAddress within its subtree, next to a dNSName subtree' => [
            [$mixed],
            '',
            [IPv4Address::create('10.1.2.3')],
            null,
        ];
        yield 'a dNSName outside its subtree, next to an iPAddress subtree' => [
            [$mixed],
            '',
            [DNSName::create('www.example.org')],
            "Name 'www.example.org' is not within the permitted subtrees.",
        ];
        yield 'an iPAddress outside its subtree, next to a dNSName subtree' => [
            [$mixed],
            '',
            [IPv4Address::create('192.0.2.1')],
            "Name '192.0.2.1' is not within the permitted subtrees.",
        ];
        yield 'a URI that no subtree constrains' => [
            [$mixed],
            '',
            [UniformResourceIdentifier::create('https://www.example.org/')],
            null,
        ];
        yield 'an iPAddress within the subtree of a certificate below one constraining dNSNames only' => [
            [$above, $below],
            '',
            [IPv4Address::create('10.1.2.3')],
            null,
        ];
        yield 'an iPAddress outside the subtree of a certificate below one constraining dNSNames only' => [
            [$above, $below],
            '',
            [IPv4Address::create('192.0.2.1')],
            "Name '192.0.2.1' is not within the permitted subtrees.",
        ];
        yield 'an iPAddress outside the subtree of a certificate above one constraining dNSNames only' => [
            [$below, $above],
            '',
            [IPv4Address::create('192.0.2.1')],
            "Name '192.0.2.1' is not within the permitted subtrees.",
        ];
        yield 'a dNSName within the subtree above but not within the one below' => [
            [$above, $below],
            '',
            [DNSName::create('mail.example.com')],
            "Name 'mail.example.com' is not within the permitted subtrees.",
        ];
        yield 'a dNSName within the subtrees of every certificate' => [
            [$above, $below],
            '',
            [DNSName::create('a.www.example.com'), IPv4Address::create('10.1.2.3')],
            null,
        ];
        yield 'a dNSName within the subtree excluded above an iPAddress exclusion' => [
            $excluded,
            '',
            [DNSName::create('x.bad.example.com')],
            "Name 'x.bad.example.com' is within an excluded subtree.",
        ];
        yield 'an iPAddress within the subtree excluded below a dNSName exclusion' => [
            $excluded,
            '',
            [IPv4Address::create('192.0.2.7')],
            "Name '192.0.2.7' is within an excluded subtree.",
        ];
        yield 'names outside the excluded subtrees of both forms' => [
            $excluded,
            '',
            [DNSName::create('good.example.com'), IPv4Address::create('10.1.2.3')],
            null,
        ];
        yield 'a subject within its directoryName subtree, next to a dNSName subtree' => [
            [$directory],
            'cn=Leaf,o=Acme',
            [],
            null,
        ];
        yield 'a subject outside its directoryName subtree, next to a dNSName subtree' => [
            [$directory],
            'cn=Leaf,o=Other',
            [],
            "Name 'cn=Leaf,o=Other' is not within the permitted subtrees.",
        ];
    }

    /**
     * A name is still checked against the subtrees of its own form of every certificate above it, whatever the
     * subtrees of other forms next to them.
     *
     * @param list<array{list<GeneralName>, list<GeneralName>}> $constraints
     * @param list<GeneralName> $names
     */
    #[Test]
    #[DataProvider('verdictProvider')]
    public function aNameIsCheckedAgainstTheSubtreesOfItsForm(
        array $constraints,
        string $subject,
        array $names,
        ?string $refusal
    ): void {
        if ($refusal !== null) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage($refusal);
        }
        static::assertInstanceOf(PathValidationResult::class, self::validate($constraints, $subject, $names));
    }

    /**
     * @return Iterator<string, array{list<array{list<GeneralName>, list<GeneralName>}>, string, null|string}>
     */
    public static function subjectEmailAddressVerdictProvider(): Iterator
    {
        $dnsOnly = [[DNSName::create('example.org')], []];
        $emailOnly = [[RFC822Name::create('example.com')], []];
        yield 'within the rfc822Name subtree of a certificate below one constraining dNSNames only' => [
            [$dnsOnly, $emailOnly],
            'cn=Leaf,emailAddress=a@example.com',
            null,
        ];
        yield 'within the rfc822Name subtree of a certificate above one constraining dNSNames only' => [
            [$emailOnly, $dnsOnly],
            'cn=Leaf,emailAddress=a@example.com',
            null,
        ];
        yield 'outside the rfc822Name subtree of a certificate below one constraining dNSNames only' => [
            [$dnsOnly, $emailOnly],
            'cn=Leaf,emailAddress=b@example.org',
            "Name 'b@example.org' is not within the permitted subtrees.",
        ];
        yield 'within the permitted rfc822Name subtree, next to an excluded dNSName subtree' => [
            [[[RFC822Name::create('example.com')], [DNSName::create('example.org')]]],
            'cn=Leaf,emailAddress=a@example.com',
            null,
        ];
        yield 'within an excluded rfc822Name subtree, next to an excluded dNSName subtree' => [
            [[[], [DNSName::create('example.org'), RFC822Name::create('example.com')]]],
            'cn=Leaf,emailAddress=a@example.com',
            "Name 'a@example.com' is within an excluded subtree.",
        ];
    }

    /**
     * An emailAddress of the subject, checked as an rfc822Name, meets the rfc822Name subtrees of every certificate
     * above it and nothing else: a certificate that lays down only dNSName subtrees leaves it unrestricted.
     *
     * @param list<array{list<GeneralName>, list<GeneralName>}> $constraints
     */
    #[Test]
    #[DataProvider('subjectEmailAddressVerdictProvider')]
    public function aSubjectEmailAddressIsCheckedAgainstTheSubtreesOfItsForm(
        array $constraints,
        string $subject,
        ?string $refusal
    ): void {
        if ($refusal !== null) {
            $this->expectException(PathValidationException::class);
            $this->expectExceptionMessage($refusal);
        }
        $path = self::path($constraints, $subject, [IPv4Address::create('10.0.0.1')]);
        static::assertInstanceOf(
            PathValidationResult::class,
            $path->validate(self::config()->withSubjectEmailAddressesConstrained(true))
        );
    }

    /**
     * Read how often the form of the one iPAddress name of the leaf is read while the path validates, below the given
     * number of certificates laying down each the given number of dNSName subtrees.
     */
    private function lookupsOfOneName(bool $permitted, int $certificates, int $subtrees): int
    {
        $bases = [];
        for ($i = 0; $i < $subtrees; ++$i) {
            $bases[] = DNSName::create("q{$i}.invalid");
        }
        $constraints = array_fill(0, $certificates, $permitted ? [$bases, []] : [[], $bases]);
        $name = $this->countingName(IPv4Address::create('10.0.0.1'));

        return $this->lookups($constraints, [$name]);
    }

    /**
     * Read how often the form of the one dNSName subtree base is read while the path validates, above a leaf
     * carrying the given number of iPAddress names.
     */
    private function lookupsOfOneSubtree(bool $permitted, int $names): int
    {
        $base = [$this->countingName(DNSName::create('q.invalid'))];
        $leafNames = [];
        for ($i = 0; $i < $names; ++$i) {
            $leafNames[] = IPv4Address::create('10.0.' . intdiv($i, 256) . '.' . ($i % 256));
        }

        return $this->lookups([$permitted ? [$base, []] : [[], $base]], $leafNames);
    }

    /**
     * Read how often the form of the one dNSName subtree base is read while the path validates, above a leaf whose
     * subject carries the given number of emailAddress attributes, checked against the rfc822Name subtrees. The
     * subtrees hold an rfc822Name next to the dNSName, so that the emailAddress attributes are checked at all, and the
     * leaf has a subjectAltName, without which they are not.
     */
    private function lookupsOfSubjectEmailAddresses(bool $permitted, int $addresses): int
    {
        $bases = [
            $this->countingName(DNSName::create('q.invalid')),
            RFC822Name::create($permitted ? 'example.com' : 'example.net'),
        ];
        $subject = ['cn=Leaf'];
        for ($i = 0; $i < $addresses; ++$i) {
            $subject[] = "emailAddress=u{$i}@example.com";
        }
        $path = self::path(
            [$permitted ? [$bases, []] : [[], $bases]],
            implode(',', $subject),
            [IPv4Address::create('10.0.0.1')]
        );
        $config = self::config()->withSubjectEmailAddressesConstrained(true);
        $this->lookups = 0;
        static::assertInstanceOf(PathValidationResult::class, $path->validate($config));

        return $this->lookups;
    }

    /**
     * Validate the path and read how often the form of a counting name was read meanwhile.
     *
     * @param list<array{list<GeneralName>, list<GeneralName>}> $constraints
     * @param list<GeneralName> $names
     */
    private function lookups(array $constraints, array $names): int
    {
        $path = self::path($constraints, '', $names);
        $config = self::config();
        $this->lookups = 0;
        static::assertInstanceOf(PathValidationResult::class, $path->validate($config));

        return $this->lookups;
    }

    /**
     * A name that counts how often its form is read, and is the given name otherwise.
     */
    private function countingName(GeneralName $name): GeneralName
    {
        $count = function (): void {
            ++$this->lookups;
        };

        return new class($name, $count) extends GeneralName {
            public function __construct(
                private readonly GeneralName $name,
                private readonly Closure $count
            ) {
                parent::__construct($name->tag());
            }

            public function tag(): int
            {
                ($this->count)();

                return parent::tag();
            }

            public function string(): string
            {
                return $this->name->string();
            }

            public static function fromChosenASN1(UnspecifiedType $el): GeneralName
            {
                throw new BadMethodCallException('Not decoded in this test.');
            }

            protected function choiceASN1(): TaggedType
            {
                return $this->name->choiceASN1();
            }
        };
    }

    /**
     * Validate root -> CA -> one self-issued CA certificate per item of the constraints, carrying its permitted and
     * excluded subtrees -> leaf of the given subject and subject alternative names.
     *
     * @param list<array{list<GeneralName>, list<GeneralName>}> $constraints
     * @param list<GeneralName> $names
     */
    private static function validate(array $constraints, string $subject, array $names): PathValidationResult
    {
        return self::path($constraints, $subject, $names)->validate(self::config());
    }

    /**
     * @param list<array{list<GeneralName>, list<GeneralName>}> $constraints
     * @param list<GeneralName> $names
     */
    private static function path(array $constraints, string $subject, array $names): CertificationPath
    {
        $subtrees = static fn (array $bases): ?GeneralSubtrees => $bases === [] ? null : GeneralSubtrees::create(
            ...array_map(static fn (GeneralName $base): GeneralSubtree => GeneralSubtree::create($base), $bases)
        );
        $path = [self::certificate('cn=CA', self::$caKey, 'cn=Root', self::$rootKey, self::caExtensions())];
        foreach ($constraints as [$permitted, $excluded]) {
            $path[] = self::certificate('cn=CA', self::$caKey, 'cn=CA', self::$caKey, self::caExtensions(
                NameConstraintsExtension::create(true, $subtrees($permitted), $subtrees($excluded))
            ));
        }
        $leafExtensions = [BasicConstraintsExtension::create(true, false)];
        if ($names !== []) {
            $leafExtensions[] = SubjectAlternativeNameExtension::create(false, GeneralNames::create(...$names));
        }
        $path[] = self::certificate(
            $subject,
            self::$leafKey,
            'cn=CA',
            self::$caKey,
            Extensions::create(...$leafExtensions)
        );

        return CertificationPath::create(...$path);
    }

    private static function config(): PathValidationConfig
    {
        $root = self::certificate('cn=Root', self::$rootKey, 'cn=Root', self::$rootKey, self::caExtensions());

        return PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 5)->withTrustAnchor($root);
    }

    private static function caExtensions(NameConstraintsExtension ...$constraints): Extensions
    {
        return Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
            ...$constraints
        );
    }

    private static function certificate(
        string $subject,
        ?PrivateKeyInfo $subjectKey,
        string $issuer,
        ?PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        static::assertNotNull($subjectKey);
        static::assertNotNull($issuerKey);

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
