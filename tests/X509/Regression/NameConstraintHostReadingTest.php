<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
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
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;

/**
 * The matcher read a URI host with a parser of its own, and compared a wildcard dNSName as if "*" were a letter.
 *
 * The scheme was not parsed: the authority started after the first "://" found anywhere, so "https:evil.example.com://
 * good.tld/" was matched on good.tld, while a WHATWG URL parser, which needs no "//" after a special scheme, connects
 * to evil.example.com. And the authority ended at a backslash whatever the scheme, which WHATWG does for the special
 * schemes only and parse_url() never does, so "ldap://good.tld\@evil.example.com/" was matched on good.tld and is
 * evil.example.com to both of them. No reading of the backslash agrees with every parser.
 *
 * "*.example.com", "b*.example.com" and "*ank.example.com" are not within an excluded "bank.example.com", so they
 * passed, yet TLS clients accept each of them for bank.example.com.
 *
 * @internal
 */
final class NameConstraintHostReadingTest extends TestCase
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
     * @return iterable<string, array{string}>
     */
    public static function urisReadDifferently(): iterable
    {
        yield 'a special scheme without slashes' => ['https:evil.example.com://good.tld/'];
        yield 'a special scheme with one slash' => ['http:/evil.example.com://good.tld/'];
        yield 'a scheme that does not start the string' => ['x https://good.tld/'];
        yield 'a scheme starting with a digit' => ['1https://good.tld/'];
        yield 'backslashes for slashes' => ['https:\\\\evil.example.com\\'];
        yield 'a backslash opening the authority' => ['https://\\evil.example.com/'];
        yield 'a backslash in the userinfo of another scheme' => ['ldap://good.tld\\@evil.example.com/'];
        yield 'a backslash in a SPIFFE ID' => ['spiffe://good.tld\\@evil.example.com/workload'];
        yield 'a backslash in the userinfo of a special scheme' => ['http://evil.example.com\\@good.tld/'];
        yield 'the mirror image' => ['http://good.tld\\@evil.example.com/'];
        yield 'a backslash in the path' => ['https://good.tld/\\@evil.example.com/'];
        yield 'two at signs' => ['http://a@good.tld@evil.example.com/'];
        yield 'a port that is not a number' => ['https://good.tld:evil.example.com/'];
        yield 'a hexadecimal port' => ['https://good.tld:0x50/'];
        yield 'two ports' => ['https://good.tld:443:80/'];
    }

    #[Test]
    #[DataProvider('urisReadDifferently')]
    public function aURIThatParsersReadDifferentlyIsRefused(string $uri): void
    {
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('cannot be matched against a name constraint');
        NameConstraintsMatcher::matches(
            GeneralSubtree::create(UniformResourceIdentifier::create('good.tld')),
            UniformResourceIdentifier::create($uri)
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function urisNamingAnAddress(): iterable
    {
        yield 'dotted decimal' => ['https://10.1.2.3/'];
        yield 'dotted decimal with a port' => ['https://10.1.2.3:8443/'];
        yield 'shortened' => ['https://127.1/'];
        yield 'a single number' => ['https://2130706433/'];
        yield 'hexadecimal' => ['https://0x7f.1/'];
        yield 'a hexadecimal last label' => ['https://good.tld.0x/'];
        yield 'a numeric last label' => ['https://good.123/'];
        yield 'an IPv6 literal' => ['https://[::1]/'];
        yield 'an IPv6 literal with a port' => ['https://[2001:db8::1]:8443/'];
    }

    #[Test]
    #[DataProvider('urisNamingAnAddress')]
    public function aURIWhoseHostIsAnAddressIsRefused(string $uri): void
    {
        // RFC 5280 4.2.1.10: such a URI is rejected whenever a uniformResourceIdentifier constraint applies
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('names its host by an IP address');
        NameConstraintsMatcher::matches(
            GeneralSubtree::create(UniformResourceIdentifier::create('.good.tld')),
            UniformResourceIdentifier::create($uri)
        );
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function urisReadAlike(): iterable
    {
        yield 'a plain URI' => ['good.tld', 'https://good.tld/', true];
        yield 'no path' => ['good.tld', 'https://good.tld', true];
        yield 'upper case' => ['good.tld', 'HTTPS://GOOD.TLD/', true];
        yield 'userinfo, port, path, query and fragment' => [
            'good.tld',
            'https://user:pw@good.tld:8443/p/a/t/h?q=1#f',
            true,
        ];
        yield 'an empty userinfo' => ['good.tld', 'https://@good.tld/', true];
        yield 'an empty port' => ['good.tld', 'https://good.tld:/', true];
        yield 'an LDAP URL' => ['good.tld', 'ldap://good.tld/o=Acme,c=FI?cn', true];
        yield 'a SPIFFE ID' => ['good.tld', 'spiffe://good.tld/ns/prod/sa/web', true];
        yield 'a scheme with + . and -' => ['good.tld', 'git+ssh.v-2://good.tld/repo', true];
        yield 'an at sign in the path' => ['good.tld', 'https://good.tld/@evil.example.com', true];
        yield 'an at sign in the query' => ['good.tld', 'https://good.tld?@evil.example.com', true];
        yield 'an at sign in the fragment' => ['good.tld', 'https://good.tld#@evil.example.com', true];
        yield 'a subdomain' => ['.good.tld', 'https://www.good.tld/', true];
        yield 'labels starting with a digit' => ['.good.tld', 'https://1.2a.good.tld/', true];
        yield 'a hexadecimal-looking label' => ['.good.tld', 'https://0x7f.good.tld/', true];
        yield 'another host' => ['good.tld', 'https://evil.example.com/', false];
        yield 'the userinfo is not the host' => ['good.tld', 'https://good.tld@evil.example.com/', false];
        yield 'the domain itself is not below it' => ['.good.tld', 'https://good.tld/', false];
    }

    #[Test]
    #[DataProvider('urisReadAlike')]
    public function aURIThatParsersReadAlikeIsStillMatched(string $base, string $uri, bool $expected): void
    {
        static::assertSame($expected, NameConstraintsMatcher::matches(
            GeneralSubtree::create(UniformResourceIdentifier::create($base)),
            UniformResourceIdentifier::create($uri)
        ));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function wildcards(): iterable
    {
        // the wildcard covers the host the constraint names
        yield 'a whole label' => ['bank.example.com', '*.example.com', true];
        yield 'a label prefix' => ['bank.example.com', 'b*.example.com', true];
        yield 'a label suffix' => ['bank.example.com', '*ank.example.com', true];
        yield 'both ends of a label' => ['bank.example.com', 'b*k.example.com', true];
        yield 'an empty run' => ['bank.example.com', 'bank*.example.com', true];
        yield 'two stars' => ['bank.example.com', 'b*n*.example.com', true];
        yield 'upper case' => ['bank.example.com', '*.EXAMPLE.COM', true];
        yield 'a top-level wildcard' => ['example.com', '*.com', true];
        yield 'a constraint on the subdomains' => ['.example.com', '*.example.com', true];
        yield 'below the constraint' => ['bank.example.com', '*.bank.example.com', true];
        yield 'the empty constraint' => ['', '*.example.com', true];
        // the wildcard covers no host the constraint names
        yield 'a label the pattern does not match' => ['bank.example.com', 'x*.example.com', false];
        yield 'a suffix the pattern does not match' => ['bank.example.com', '*x.example.com', false];
        yield 'a label too short for both ends' => ['bank.example.com', 'ban*ank.example.com', false];
        yield 'a star covers one label only' => ['www.bank.example.com', '*.example.com', false];
        yield 'a constraint on the subdomains of the host' => ['.bank.example.com', '*.example.com', false];
        yield 'another domain' => ['bank.example.com', '*.example.org', false];
        yield 'a host one level up' => ['example.com', '*', false];
        yield 'no wildcard, another host' => ['bank.example.com', 'www.example.com', false];
        yield 'no wildcard, the host itself' => ['bank.example.com', 'bank.example.com', true];
        yield 'no wildcard, below the host' => ['bank.example.com', 'www.bank.example.com', true];
    }

    #[Test]
    #[DataProvider('wildcards')]
    public function anExclusionCatchesTheWildcardsThatCoverIt(string $base, string $name, bool $expected): void
    {
        static::assertSame($expected, NameConstraintsMatcher::intersects(
            GeneralSubtree::create(DNSName::create($base)),
            DNSName::create($name)
        ));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function wildcardsWithinPermittedSubtrees(): iterable
    {
        yield 'every host it covers is within' => ['example.com', '*.example.com', true];
        yield 'every host it covers is below' => ['.example.com', '*.example.com', true];
        yield 'some hosts it covers are not within' => ['bank.example.com', '*.example.com', false];
        yield 'a pattern on the constrained label' => ['bank.example.com', 'b*.example.com', false];
        yield 'a top-level wildcard' => ['example.com', '*.com', false];
    }

    #[Test]
    #[DataProvider('wildcardsWithinPermittedSubtrees')]
    public function aWildcardIsPermittedOnlyWhenEveryHostItCoversIs(string $base, string $name, bool $expected): void
    {
        static::assertSame($expected, NameConstraintsMatcher::matches(
            GeneralSubtree::create(DNSName::create($base)),
            DNSName::create($name)
        ));
    }

    #[Test]
    public function intersectsAnswersLikeMatchesForOtherForms(): void
    {
        $subtree = GeneralSubtree::create(UniformResourceIdentifier::create('evil.example.com'));
        static::assertTrue(NameConstraintsMatcher::intersects(
            $subtree,
            UniformResourceIdentifier::create('https://evil.example.com/')
        ));
        static::assertFalse(NameConstraintsMatcher::intersects(
            $subtree,
            UniformResourceIdentifier::create('https://good.tld/')
        ));
        static::assertFalse(NameConstraintsMatcher::intersects($subtree, DNSName::create('evil.example.com')));
    }

    /**
     * @return iterable<string, array{NameConstraintsExtension, GeneralName}>
     */
    public static function evasions(): iterable
    {
        $excluded = static fn (GeneralName $base): NameConstraintsExtension => NameConstraintsExtension::create(
            true,
            null,
            GeneralSubtrees::create(GeneralSubtree::create($base))
        );
        $permitted = static fn (GeneralName $base): NameConstraintsExtension => NameConstraintsExtension::create(
            true,
            GeneralSubtrees::create(GeneralSubtree::create($base))
        );
        $evil = UniformResourceIdentifier::create('evil.example.com');
        $good = UniformResourceIdentifier::create('good.tld');
        yield 'excluded host behind a scheme without slashes' => [
            $excluded($evil),
            UniformResourceIdentifier::create('https:evil.example.com://good.tld/'),
        ];
        yield 'excluded host behind one slash' => [
            $excluded($evil),
            UniformResourceIdentifier::create('http:/evil.example.com://good.tld/'),
        ];
        yield 'excluded host behind a backslash' => [
            $excluded($evil),
            UniformResourceIdentifier::create('ldap://good.tld\\@evil.example.com/'),
        ];
        yield 'excluded host of a SPIFFE ID' => [
            $excluded($evil),
            UniformResourceIdentifier::create('spiffe://good.tld\\@evil.example.com/workload'),
        ];
        yield 'excluded host named by its address' => [
            $excluded($evil),
            UniformResourceIdentifier::create('https://10.1.2.3/'),
        ];
        yield 'host outside the permitted one behind a scheme without slashes' => [
            $permitted($good),
            UniformResourceIdentifier::create('https:evil.example.com://good.tld/'),
        ];
        yield 'host outside the permitted one behind a backslash' => [
            $permitted($good),
            UniformResourceIdentifier::create('ldap://good.tld\\@evil.example.com/'),
        ];
        yield 'excluded host covered by a wildcard' => [
            $excluded(DNSName::create('bank.example.com')),
            DNSName::create('*.example.com'),
        ];
        yield 'excluded host covered by a label prefix' => [
            $excluded(DNSName::create('bank.example.com')),
            DNSName::create('b*.example.com'),
        ];
        yield 'excluded host covered by a label suffix' => [
            $excluded(DNSName::create('bank.example.com')),
            DNSName::create('*ank.example.com'),
        ];
    }

    #[Test]
    #[DataProvider('evasions')]
    public function aConstrainedCACannotIssueForTheNamesItIsFencedOffFrom(
        NameConstraintsExtension $constraints,
        GeneralName $name
    ): void {
        $this->expectException(PathValidationException::class);
        self::validate($constraints, $name);
    }

    /**
     * @return iterable<string, array{NameConstraintsExtension, GeneralName}>
     */
    public static function legitimateNames(): iterable
    {
        yield 'a host outside the exclusion' => [
            NameConstraintsExtension::create(true, null, GeneralSubtrees::create(
                GeneralSubtree::create(UniformResourceIdentifier::create('evil.example.com'))
            )),
            UniformResourceIdentifier::create('https://good.tld/'),
        ];
        yield 'a SPIFFE ID of the permitted trust domain' => [
            NameConstraintsExtension::create(true, GeneralSubtrees::create(
                GeneralSubtree::create(UniformResourceIdentifier::create('good.tld'))
            )),
            UniformResourceIdentifier::create('spiffe://good.tld/ns/prod/sa/web'),
        ];
        yield 'a wildcard beside the exclusion' => [
            NameConstraintsExtension::create(true, null, GeneralSubtrees::create(
                GeneralSubtree::create(DNSName::create('bank.example.com'))
            )),
            DNSName::create('*.www.example.com'),
        ];
        yield 'a wildcard within the permitted domain' => [
            NameConstraintsExtension::create(true, GeneralSubtrees::create(
                GeneralSubtree::create(DNSName::create('example.com'))
            )),
            DNSName::create('*.example.com'),
        ];
    }

    #[Test]
    #[DataProvider('legitimateNames')]
    public function aConstrainedCAStillIssuesForItsOwnNames(
        NameConstraintsExtension $constraints,
        GeneralName $name
    ): void {
        static::assertInstanceOf(PathValidationResult::class, self::validate($constraints, $name));
    }

    /**
     * Validate root -> sub-CA carrying the constraints -> leaf carrying the name, from DER.
     */
    private static function validate(NameConstraintsExtension $constraints, GeneralName $name): PathValidationResult
    {
        $root = self::certificate('cn=Root', self::$rootKey, 'cn=Root', self::$rootKey, Extensions::create(
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
        ));
        $ca = self::certificate('cn=Sub CA', self::$caKey, 'cn=Root', self::$rootKey, Extensions::create(
            BasicConstraintsExtension::create(true, true, 0),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
            $constraints
        ));
        $leaf = self::certificate('cn=Leaf', self::$leafKey, 'cn=Sub CA', self::$caKey, Extensions::create(
            BasicConstraintsExtension::create(true, false),
            SubjectAlternativeNameExtension::create(false, GeneralNames::create($name))
        ));

        return CertificationPath::create($ca, $leaf)->validate(
            PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3)->withTrustAnchor($root)
        );
    }

    private static function certificate(
        string $subject,
        PrivateKeyInfo $subjectKey,
        string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        $certificate = TBSCertificate::create(
            Name::fromString($subject),
            $subjectKey->publicKeyInfo(),
            Name::fromString($issuer),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withExtensions($extensions)
            ->withSerialNumber(1)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), $issuerKey);

        return Certificate::fromDER($certificate->toDER());
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
