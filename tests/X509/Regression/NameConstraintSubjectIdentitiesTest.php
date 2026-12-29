<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use const E_USER_DEPRECATED;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\UnknownAttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\IPv4Address;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;

/**
 * Name constraints left out two identities that a certificate may carry in its subject.
 *
 * The emailAddress attributes of the subject were checked against the rfc822Name constraints only when the certificate
 * had no subjectAltName, as RFC 5280 section 4.2.1.10 requires, and a common name holding a host name never was. OpenSSL
 * checks both: every emailAddress, and the common names of the end-entity certificate that have the syntax of a host
 * name when its subjectAltName holds no dNSName. A sub-CA constrained to some domains could thus issue a certificate
 * naming an address or a host outside them in its subject, and the path validated.
 *
 * Refusing such a path changes a validation decision, so each check is an option. Left unset, the path is accepted as
 * before, with a deprecation notice; the checks apply by default in 2.0.0.
 *
 * @internal
 */
final class NameConstraintSubjectIdentitiesTest extends TestCase
{
    private const EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

    private const EMAIL_OPTION = 'withSubjectEmailAddressesConstrained';

    private const HOST_OPTION = 'withCommonNameHostsConstrained';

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
     * The chains of the issue and the edge cases of each check, with what each mode decides.
     *
     * Every case was also run through `openssl verify` 3.5: it refuses the paths that the enforced checks refuse, except
     * that it accepts a common name with a wildcard or a trailing dot, a permitted common name longer than 255 octets
     * and an emailAddress holding a control character, and refuses a UTF8String emailAddress as soon as a name
     * constraint is in force.
     *
     * @return iterable<string, array{null|NameConstraintsExtension, list<RDN>, null|GeneralNames, bool, bool, null|string}>
     */
    public static function subjects(): iterable
    {
        $victimEmail = self::constraint(excluded: RFC822Name::create('victim.example'));
        $goodEmail = self::constraint(permitted: RFC822Name::create('good.example'));
        $victimHost = self::constraint(excluded: DNSName::create('victim.example'));
        $goodHost = self::constraint(permitted: DNSName::create('good.example'));

        yield 'emailAddress excluded, no subjectAltName' => [
            $victimEmail, [self::cn('Leaf'), self::email('alice@victim.example')], null, true, true, null,
        ];
        yield 'emailAddress excluded, subjectAltName dNSName' => [
            $victimEmail,
            [self::cn('Leaf'), self::email('alice@victim.example')],
            GeneralNames::create(DNSName::create('www.good.example')),
            false,
            true,
            self::EMAIL_OPTION,
        ];
        yield 'emailAddress not permitted, no subjectAltName' => [
            $goodEmail, [self::cn('Leaf'), self::email('alice@evil.example')], null, true, true, null,
        ];
        yield 'emailAddress not permitted, subjectAltName rfc822Name permitted' => [
            $goodEmail,
            [self::cn('Leaf'), self::email('alice@evil.example')],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            true,
            self::EMAIL_OPTION,
        ];
        yield 'subjectAltName dNSName excluded' => [
            $victimHost, [self::cn('Leaf')], GeneralNames::create(DNSName::create('www.victim.example')), true, true,
            null,
        ];
        yield 'common name excluded, no subjectAltName' => [
            $victimHost, [self::cn('www.victim.example')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name excluded after an rfc822Name exclusion' => [
            NameConstraintsExtension::create(true, null, GeneralSubtrees::create(
                GeneralSubtree::create(RFC822Name::create('victim.example')),
                GeneralSubtree::create(DNSName::create('victim.example'))
            )),
            [self::cn('www.victim.example')],
            null,
            false,
            true,
            self::HOST_OPTION,
        ];
        yield 'common name excluded within the permitted subtrees' => [
            self::constraint(permitted: DNSName::create('good.example'), excluded: DNSName::create('www.good.example')),
            [self::cn('www.good.example')],
            null,
            false,
            true,
            self::HOST_OPTION,
        ];
        yield 'common name with a NUL inside, no name constraints' => [
            null, [self::cn("www.evil.example\0.good.example")], null, false, false, null,
        ];
        yield 'many emailAddress within, no subjectAltName' => [
            self::manyEmailSubtrees(256), self::manyEmails(200), null, false, false, null,
        ];
        yield 'subjectAltName dNSName not permitted' => [
            $goodHost, [self::cn('Leaf')], GeneralNames::create(DNSName::create('www.evil.example')), true, true,
            null,
        ];
        yield 'common name not permitted, no subjectAltName' => [
            $goodHost, [self::cn('www.evil.example')], null, false, true, self::HOST_OPTION,
        ];

        yield 'emailAddress permitted, subjectAltName rfc822Name permitted' => [
            $goodEmail,
            [self::cn('Leaf'), self::email('alice@good.example')],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            false,
            null,
        ];
        yield 'one emailAddress of two not permitted, subjectAltName' => [
            $goodEmail,
            [self::cn('Leaf'), self::email('alice@good.example'), self::email('mallory@evil.example')],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            true,
            self::EMAIL_OPTION,
        ];
        yield 'emailAddress under a dNSName constraint only, subjectAltName' => [
            $goodHost,
            [self::cn('Leaf'), self::email('alice@evil.example')],
            GeneralNames::create(DNSName::create('www.good.example')),
            false,
            false,
            null,
        ];
        yield 'emailAddress as a BMPString, subjectAltName' => [
            $goodEmail,
            [self::cn('Leaf'), self::emailAs(BMPString::create(self::utf16('alice@good.example')))],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            true,
            self::EMAIL_OPTION,
        ];
        yield 'emailAddress as a UTF8String, subjectAltName' => [
            $goodEmail,
            [self::cn('Leaf'), self::emailAs(UTF8String::create('alice@good.example'))],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            false,
            null,
        ];
        yield 'malformed emailAddress, subjectAltName' => [
            $goodEmail,
            [self::cn('Leaf'), self::email("alice\x01@good.example")],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            true,
            self::EMAIL_OPTION,
        ];
        yield 'malformed emailAddress under a dNSName constraint only, subjectAltName' => [
            $goodHost,
            [self::cn('Leaf'), self::email("alice\x01@evil.example")],
            GeneralNames::create(DNSName::create('www.good.example')),
            false,
            false,
            null,
        ];

        yield 'common name permitted' => [$goodHost, [self::cn('www.good.example')], null, false, false, null];
        yield 'common name spelling an IPv4 address' => [
            $goodHost, [self::cn('10.0.0.1')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name under an iPAddress constraint only' => [
            self::constraint(permitted: IPv4Address::create('10.0.0.0', '255.0.0.0')),
            [self::cn('www.evil.example')],
            null,
            false,
            false,
            null,
        ];
        yield 'common name with a wildcard' => [
            $goodHost, [self::cn('*.evil.example')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name with a wildcard, excluded' => [
            $victimHost, [self::cn('*.victim.example')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name with a wildcard inside a label, excluded' => [
            $victimHost, [self::cn('w*.victim.example')], null, false, true, self::HOST_OPTION,
        ];
        yield 'permitted common name with a wildcard' => [
            $goodHost, [self::cn('*.good.example')], null, false, false, null,
        ];
        yield 'common name with a space' => [$goodHost, [self::cn('www evil.example')], null, false, false, null];
        yield 'common name of one label' => [$goodHost, [self::cn('localhost')], null, false, false, null];
        yield 'common name of one label and a trailing dot' => [
            $goodHost, [self::cn('localhost.')], null, false, false, null,
        ];
        yield 'common name with a trailing dot' => [
            $goodHost, [self::cn('www.evil.example.')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name with a trailing dot, excluded' => [
            $victimHost, [self::cn('www.victim.example.')], null, false, true, self::HOST_OPTION,
        ];
        yield 'permitted common name with a trailing dot' => [
            $goodHost, [self::cn('www.good.example.')], null, false, false, null,
        ];
        yield 'common name with a trailing dot, one letter before the permitted domain' => [
            $goodHost, [self::cn('xgood.example.')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name with two trailing dots' => [
            $victimHost, [self::cn('www.victim.example..')], null, false, false, null,
        ];
        yield 'common name of 255 octets, excluded' => [
            $victimHost, [self::cn(self::longHost(255, 'victim.example'))], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name of 290 octets, excluded' => [
            $victimHost, [self::cn(self::longHost(290, 'victim.example'))], null, false, true, self::HOST_OPTION,
        ];
        yield 'permitted common name of 255 octets' => [
            $goodHost, [self::cn(self::longHost(255, 'good.example'))], null, false, false, null,
        ];
        yield 'permitted common name of 256 octets' => [
            $goodHost, [self::cn(self::longHost(256, 'good.example'))], null, false, true, self::HOST_OPTION,
        ];
        yield 'permitted common name of 256 octets with a trailing dot' => [
            $goodHost, [self::cn(self::longHost(255, 'good.example') . '.')], null, false, false, null,
        ];
        yield 'common name of 290 octets under an rfc822Name constraint only' => [
            $goodEmail, [self::cn(self::longHost(290, 'evil.example'))], null, false, false, null,
        ];
        yield 'common name with a leading hyphen' => [
            $goodHost, [self::cn('-www.evil.example')], null, false, false, null,
        ];
        yield 'common name with a trailing hyphen' => [
            $goodHost, [self::cn('www.evil.example-')], null, false, false, null,
        ];
        yield 'common name with a leading dot' => [
            $goodHost, [self::cn('.www.evil.example')], null, false, false, null,
        ];
        yield 'common name with an empty label' => [
            $goodHost, [self::cn('www..evil.example')], null, false, false, null,
        ];
        yield 'common name with a label starting with a hyphen' => [
            $goodHost, [self::cn('www.-evil.example')], null, false, false, null,
        ];
        yield 'common name with a label ending with a hyphen' => [
            $goodHost, [self::cn('www-.evil.example')], null, false, false, null,
        ];
        yield 'common name with a hyphen inside a label' => [
            $goodHost, [self::cn('www.evil-site.example')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name with an underscore' => [
            $goodHost, [self::cn('_srv.evil.example')], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name in upper case, excluded' => [
            $victimHost, [self::cn('WWW.VICTIM.EXAMPLE')], null, false, true, self::HOST_OPTION,
        ];
        yield 'two common names, the second not permitted' => [
            $goodHost, [self::cn('www.good.example'), self::cn('www.evil.example')], null, false, true,
            self::HOST_OPTION,
        ];
        yield 'common name, subjectAltName rfc822Name only' => [
            $goodHost,
            [self::cn('www.evil.example')],
            GeneralNames::create(RFC822Name::create('bob@good.example')),
            false,
            true,
            self::HOST_OPTION,
        ];
        yield 'common name, subjectAltName iPAddress only' => [
            $goodHost,
            [self::cn('www.evil.example')],
            GeneralNames::create(IPv4Address::create('10.0.0.1')),
            false,
            true,
            self::HOST_OPTION,
        ];
        yield 'common name, subjectAltName dNSName' => [
            $goodHost,
            [self::cn('www.evil.example')],
            GeneralNames::create(DNSName::create('www.good.example')),
            false,
            false,
            null,
        ];
        yield 'common name as a BMPString' => [
            $goodHost,
            [RDN::fromAttributeValues(CommonNameValue::create(self::utf16('www.evil.example'), Element::TYPE_BMP_STRING))],
            null,
            false,
            true,
            self::HOST_OPTION,
        ];
        yield 'common name as a TeletexString' => [
            $goodHost,
            [RDN::fromAttributeValues(CommonNameValue::create('www.evil.example', Element::TYPE_T61_STRING))],
            null,
            false,
            true,
            self::HOST_OPTION,
        ];
        yield 'common name with a trailing NUL' => [
            $goodHost, [self::cn("www.evil.example\0")], null, false, true, self::HOST_OPTION,
        ];
        yield 'common name with a NUL inside' => [
            $goodHost, [self::cn("www.evil.example\0.good.example")], null, false, true, self::HOST_OPTION,
        ];
        yield 'permitted common name with a trailing NUL' => [
            $goodHost, [self::cn("www.good.example\0")], null, false, false, null,
        ];
    }

    /**
     * @param list<RDN> $subject
     */
    #[Test]
    #[DataProvider('subjects')]
    public function withoutAChoiceThePathIsDecidedAsBeforeWithANotice(
        ?NameConstraintsExtension $constraint,
        array $subject,
        ?GeneralNames $altNames,
        bool $refused,
        bool $refusedWhenEnforced,
        ?string $option
    ): void {
        [$outcome, $notices] = self::validate($constraint, $subject, $altNames, self::config());

        static::assertSame($refused ? 'refused' : 'valid', $outcome);
        if ($refused || ! $refusedWhenEnforced) {
            static::assertSame([], $notices);
            return;
        }
        static::assertCount(1, $notices);
        static::assertStringContainsString('will be refused by default in 2.0.0', $notices[0]);
        static::assertStringContainsString($option . '(true)', $notices[0]);
        static::assertStringContainsString($option . '(false)', $notices[0]);
    }

    /**
     * @param list<RDN> $subject
     */
    #[Test]
    #[DataProvider('subjects')]
    public function theEnforcedChecksRefuseThePath(
        ?NameConstraintsExtension $constraint,
        array $subject,
        ?GeneralNames $altNames,
        bool $refused,
        bool $refusedWhenEnforced,
        ?string $option
    ): void {
        $config = self::config()
            ->withSubjectEmailAddressesConstrained(true)
            ->withCommonNameHostsConstrained(true);

        static::assertSame(
            [$refusedWhenEnforced ? 'refused' : 'valid', []],
            self::validate($constraint, $subject, $altNames, $config)
        );
    }

    /**
     * @param list<RDN> $subject
     */
    #[Test]
    #[DataProvider('subjects')]
    public function theDeclinedChecksAcceptThePathWithoutNotice(
        ?NameConstraintsExtension $constraint,
        array $subject,
        ?GeneralNames $altNames,
        bool $refused,
        bool $refusedWhenEnforced,
        ?string $option
    ): void {
        $config = self::config()
            ->withSubjectEmailAddressesConstrained(false)
            ->withCommonNameHostsConstrained(false);

        static::assertSame(
            [$refused ? 'refused' : 'valid', []],
            self::validate($constraint, $subject, $altNames, $config)
        );
    }

    #[Test]
    public function eachOptionGovernsItsOwnCheck(): void
    {
        $constraint = NameConstraintsExtension::create(true, GeneralSubtrees::create(
            GeneralSubtree::create(DNSName::create('good.example')),
            GeneralSubtree::create(RFC822Name::create('good.example'))
        ));
        $subject = [self::cn('www.evil.example'), self::email('alice@evil.example')];
        $altNames = GeneralNames::create(RFC822Name::create('bob@good.example'));

        [$outcome, $notices] = self::validate($constraint, $subject, $altNames, self::config());
        static::assertSame('valid', $outcome);
        static::assertCount(2, $notices);

        [$outcome, $notices] = self::validate(
            $constraint,
            $subject,
            $altNames,
            self::config()->withSubjectEmailAddressesConstrained(false)
        );
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);
        static::assertStringContainsString(self::HOST_OPTION, $notices[0]);

        static::assertSame(['refused', []], self::validate(
            $constraint,
            $subject,
            $altNames,
            self::config()->withSubjectEmailAddressesConstrained(false)->withCommonNameHostsConstrained(true)
        ));
    }

    #[Test]
    public function theCommonNameOfACACertificateIsNotChecked(): void
    {
        $root = self::root();
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(self::constraint(permitted: DNSName::create('good.example')), 1)
        );
        $innerCA = self::certificate(
            [self::cn('ca.evil.example')],
            self::$leafKey,
            'cn=Sub CA',
            self::$caKey,
            self::caExtensions(null, 0)
        );
        $leaf = self::certificate(
            [self::cn('www.good.example')],
            self::$leafKey,
            $innerCA->tbsCertificate()
                ->subject(),
            self::$leafKey,
            Extensions::create(BasicConstraintsExtension::create(true, false))
        );
        $config = self::config($root)->withCommonNameHostsConstrained(true);

        static::assertSame(['valid', []], self::outcome(static fn (): PathValidationResult => CertificationPath::create($ca, $innerCA, $leaf)
            ->validate($config)));
    }

    #[Test]
    public function theEmailAddressOfACACertificateIsChecked(): void
    {
        $root = self::root();
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(self::constraint(excluded: RFC822Name::create('victim.example')), 1)
        );
        $innerCA = self::certificate(
            [self::cn('Inner CA'), self::email('ca@victim.example')],
            self::$leafKey,
            'cn=Sub CA',
            self::$caKey,
            self::caExtensions(null, 0, GeneralNames::create(DNSName::create('ca.good.example')))
        );
        $leaf = self::certificate(
            [self::cn('Leaf')],
            self::$leafKey,
            $innerCA->tbsCertificate()
                ->subject(),
            self::$leafKey,
            Extensions::create(BasicConstraintsExtension::create(true, false))
        );
        $path = CertificationPath::create($ca, $innerCA, $leaf);

        [$outcome, $notices] = self::outcome(static fn () => $path->validate(self::config($root)));
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'ca@victim.example' is within an excluded subtree.");
        $path->validate(self::config($root)->withSubjectEmailAddressesConstrained(true));
    }

    #[Test]
    public function aPathRefusedForAnotherReasonRaisesNoNotice(): void
    {
        $root = self::root();
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(self::constraint(permitted: DNSName::create('good.example')), 0)
        );
        $leaf = self::certificate(
            [self::cn('www.evil.example')],
            self::$leafKey,
            'cn=Sub CA',
            self::$caKey,
            Extensions::create(
                BasicConstraintsExtension::create(true, false),
                UnknownExtension::create('1.3.6.1.4.1.99999.1', true, NullType::create())
            )
        );

        [$outcome, $notices] = self::outcome(
            static fn (): PathValidationResult => CertificationPath::create($ca, $leaf)
                ->validate(self::config($root))
        );

        static::assertSame(['refused', []], [$outcome, $notices]);
    }

    #[Test]
    public function theSubjectIdentitiesCountTowardsTheBoundOnComparisons(): void
    {
        $constraint = self::manyEmailSubtrees(300);
        $subject = self::manyEmails(300);
        $altNames = GeneralNames::create(RFC822Name::create('bob@good0.example'));

        [$outcome, $notices] = self::validate($constraint, $subject, $altNames, self::config());
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);
        static::assertStringContainsString('too many comparisons', $notices[0]);

        static::assertSame(['valid', []], self::validate(
            $constraint,
            $subject,
            $altNames,
            self::config()->withSubjectEmailAddressesConstrained(false)
        ));

        static::assertSame(['refused', []], self::validate(
            $constraint,
            $subject,
            $altNames,
            self::config()->withSubjectEmailAddressesConstrained(true)
        ));
    }

    /**
     * The names of a check count for the next certificates of the path: past the bound, an enforced check refuses the
     * path, and one left unset raises its notice.
     */
    #[Test]
    public function theNamesOfACheckCountForTheNextCertificates(): void
    {
        $root = self::root();
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(self::manyEmailSubtrees(256), 1)
        );
        $innerCA = self::certificate(
            self::manyEmails(200, 'Inner CA'),
            self::$leafKey,
            'cn=Sub CA',
            self::$caKey,
            self::caExtensions(null, 0, GeneralNames::create(DNSName::create('ca.example')))
        );
        $altNames = [];
        for ($i = 0; $i < 100; ++$i) {
            $altNames[] = RFC822Name::create("bob{$i}@good0.example");
        }
        $leaf = self::certificate(
            [self::cn('Leaf')],
            self::$leafKey,
            $innerCA->tbsCertificate()
                ->subject(),
            self::$leafKey,
            Extensions::create(
                BasicConstraintsExtension::create(true, false),
                SubjectAlternativeNameExtension::create(false, GeneralNames::create(...$altNames))
            )
        );
        $path = CertificationPath::create($ca, $innerCA, $leaf);

        [$outcome, $notices] = self::outcome(static fn () => $path->validate(self::config($root)));
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);
        static::assertStringContainsString('too many comparisons', $notices[0]);
        static::assertStringContainsString(self::EMAIL_OPTION . '(true)', $notices[0]);
        static::assertSame(['refused', []], self::outcome(
            static fn () => $path->validate(self::config($root)->withSubjectEmailAddressesConstrained(true))
        ));
        static::assertSame(['valid', []], self::outcome(
            static fn () => $path->validate(self::config($root)->withSubjectEmailAddressesConstrained(false))
        ));
    }

    /**
     * Past the bound, a check left unset raises its notice once and stops, so that it takes no more work than an
     * enforced one would: neither the excluded address of the inner CA nor the malformed one of the leaf raises a
     * notice of its own.
     */
    #[Test]
    public function aCheckLeftUnsetStopsPastTheBound(): void
    {
        $root = self::root();
        $excluded = [];
        for ($i = 0; $i < 255; ++$i) {
            $excluded[] = GeneralSubtree::create(RFC822Name::create("victim{$i}.example"));
        }
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(NameConstraintsExtension::create(true, null, GeneralSubtrees::create(...$excluded)), 1)
        );
        $altNames = GeneralNames::create(DNSName::create('www.good.example'));
        $subject = [self::cn('Inner CA'), self::email('alice@victim0.example')];
        for ($i = 1; $i < 258; ++$i) {
            $subject[] = self::email("alice{$i}@other{$i}.example");
        }
        $innerCA = self::certificate($subject, self::$leafKey, 'cn=Sub CA', self::$caKey, self::caExtensions(
            null,
            0,
            $altNames
        ));
        $leaf = self::certificate(
            [self::cn('Leaf'), self::email("alice\x01@victim0.example")],
            self::$leafKey,
            $innerCA->tbsCertificate()
                ->subject(),
            self::$leafKey,
            Extensions::create(
                BasicConstraintsExtension::create(true, false),
                SubjectAlternativeNameExtension::create(false, $altNames)
            )
        );
        $path = CertificationPath::create($ca, $innerCA, $leaf);

        [$outcome, $notices] = self::outcome(static fn () => $path->validate(self::config($root)));
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);
        static::assertStringContainsString('too many comparisons', $notices[0]);
        static::assertSame(['refused', []], self::outcome(
            static fn () => $path->validate(self::config($root)->withSubjectEmailAddressesConstrained(true))
        ));
    }

    /**
     * Comparisons that reach the bound without going past it leave the checks running, and the next comparison goes
     * past it.
     */
    #[Test]
    public function theBoundItselfIsNotPastIt(): void
    {
        $root = self::root();
        $excluded = [];
        for ($i = 0; $i < 256; ++$i) {
            $excluded[] = GeneralSubtree::create(RFC822Name::create("victim{$i}.example"));
        }
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(NameConstraintsExtension::create(true, null, GeneralSubtrees::create(...$excluded)), 1)
        );
        $altNames = GeneralNames::create(DNSName::create('www.good.example'));
        $path = static function (string $firstEmail, array $leafSubject, GeneralNames $leafAltNames) use (
            $ca,
            $altNames
        ): CertificationPath {
            $subject = [self::cn('Inner CA'), self::email($firstEmail)];
            for ($i = 1; $i < 256; ++$i) {
                $subject[] = self::email("alice{$i}@other{$i}.example");
            }
            $innerCA = self::certificate($subject, self::$leafKey, 'cn=Sub CA', self::$caKey, self::caExtensions(
                null,
                0,
                $altNames
            ));
            $leaf = self::certificate(
                $leafSubject,
                self::$leafKey,
                $innerCA->tbsCertificate()
                    ->subject(),
                self::$leafKey,
                Extensions::create(
                    BasicConstraintsExtension::create(true, false),
                    SubjectAlternativeNameExtension::create(false, $leafAltNames)
                )
            );

            return CertificationPath::create($ca, $innerCA, $leaf);
        };

        $atTheBound = $path(
            'alice@victim0.example',
            [self::cn('Leaf'), self::email("alice\x01@other.example")],
            $altNames
        );
        [$outcome, $notices] = self::outcome(static fn (): PathValidationResult => $atTheBound->validate(self::config($root)));
        static::assertSame('valid', $outcome);
        static::assertCount(2, $notices);
        static::assertStringContainsString("'alice@victim0.example' is within an excluded subtree", $notices[0]);
        static::assertStringContainsString('cannot be checked', $notices[1]);
        static::assertSame(['refused', []], self::outcome(
            static fn (): PathValidationResult => $atTheBound->validate(self::config($root)->withSubjectEmailAddressesConstrained(true))
        ));

        $pastTheBound = $path(
            'alice0@other0.example',
            [self::cn('Leaf')],
            GeneralNames::create(RFC822Name::create('bob@other.example'))
        );
        [$outcome, $notices] = self::outcome(static fn (): PathValidationResult => $pastTheBound->validate(self::config($root)));
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);
        static::assertStringContainsString('too many comparisons', $notices[0]);
        static::assertSame(['refused', []], self::outcome(
            static fn (): PathValidationResult => $pastTheBound->validate(self::config($root)->withSubjectEmailAddressesConstrained(true))
        ));
    }

    /**
     * When the trust anchor carries name constraints and the path does not start with it, the anchor's constraints
     * are tried in a second run. The subject identities that this run notices are raised once, as the three options
     * at true refuse the path.
     *
     * @return iterable<string, array{NameConstraintsExtension, null|NameConstraintsExtension, list<RDN>, null|GeneralNames, string}>
     */
    public static function trustAnchorConstraints(): iterable
    {
        $victimHost = self::constraint(excluded: DNSName::create('victim.example'));
        $otherHost = self::constraint(excluded: DNSName::create('other.example'));

        yield 'common name excluded by the anchor' => [$victimHost, null, [self::cn('www.victim.example')], null,
            self::HOST_OPTION,
        ];
        yield 'emailAddress excluded by the anchor' => [
            self::constraint(excluded: RFC822Name::create('victim.example')),
            null,
            [self::cn('Leaf'), self::email('alice@victim.example')],
            GeneralNames::create(DNSName::create('www.good.example')),
            self::EMAIL_OPTION,
        ];
        yield 'common name not permitted by the anchor' => [
            self::constraint(permitted: DNSName::create('good.example')),
            null,
            [self::cn('www.evil.example')],
            null,
            self::HOST_OPTION,
        ];
        yield 'common name excluded by the anchor, the sub-CA excluding another' => [
            $otherHost, $victimHost, [self::cn('www.other.example')], null, self::HOST_OPTION,
        ];
        yield 'common name excluded by the sub-CA, the anchor excluding another' => [
            $otherHost, $victimHost, [self::cn('www.victim.example')], null, self::HOST_OPTION,
        ];
    }

    /**
     * @param list<RDN> $subject
     */
    #[Test]
    #[DataProvider('trustAnchorConstraints')]
    public function theNoticesOfTheTrustAnchorRunAreRaisedOnce(
        NameConstraintsExtension $anchorConstraint,
        ?NameConstraintsExtension $constraint,
        array $subject,
        ?GeneralNames $altNames,
        string $option
    ): void {
        $root = self::root($anchorConstraint);
        $ca = self::certificate([self::cn('Sub CA')], self::$caKey, 'cn=Root', self::$rootKey, self::caExtensions(
            $constraint,
            0
        ));
        $extensions = [BasicConstraintsExtension::create(true, false)];
        if ($altNames !== null) {
            $extensions[] = SubjectAlternativeNameExtension::create(false, $altNames);
        }
        $leaf = self::certificate($subject, self::$leafKey, 'cn=Sub CA', self::$caKey, Extensions::create(
            ...$extensions
        ));
        $path = CertificationPath::create($ca, $leaf);

        [$outcome, $notices] = self::outcome(static fn () => $path->validate(self::config($root)));
        static::assertSame('valid', $outcome);
        static::assertCount(1, $notices);
        static::assertStringContainsString($option . '(true)', $notices[0]);
        static::assertSame(['refused', []], self::outcome(static fn () => $path->validate(
            self::config($root)
                ->withSubjectEmailAddressesConstrained(true)
                ->withCommonNameHostsConstrained(true)
                ->withTrustAnchorConstraintsEnforced(true)
        )));
    }

    #[Test]
    public function aCommonNameLongerThanADNSNameIsNamedInTheRefusal(): void
    {
        $root = self::root();
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions(self::constraint(excluded: DNSName::create('victim.example')), 0)
        );
        $leaf = self::certificate(
            [self::cn(self::longHost(290, 'victim.example'))],
            self::$leafKey,
            'cn=Sub CA',
            self::$caKey,
            Extensions::create(BasicConstraintsExtension::create(true, false))
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage(
            'A host name in the common name of the subject is longer than 255 octets and cannot be checked against '
            . 'the name constraints.'
        );
        CertificationPath::create($ca, $leaf)
            ->validate(self::config($root)->withCommonNameHostsConstrained(true));
    }

    #[Test]
    public function theOptionsAreUnsetUntilChosen(): void
    {
        $config = PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3);
        $chosen = $config->withSubjectEmailAddressesConstrained(true)
            ->withCommonNameHostsConstrained(false);
        $config->withCommonNameHostsConstrained(true);

        static::assertNull($config->subjectEmailAddressesConstrained());
        static::assertNull($config->commonNameHostsConstrained());
        static::assertTrue($chosen->subjectEmailAddressesConstrained());
        static::assertFalse($chosen->commonNameHostsConstrained());
    }

    /**
     * @param list<RDN> $subject
     *
     * @return array{string, list<string>}
     */
    private static function validate(
        ?NameConstraintsExtension $constraint,
        array $subject,
        ?GeneralNames $altNames,
        PathValidationConfig $config
    ): array {
        $ca = self::certificate(
            [self::cn('Sub CA')],
            self::$caKey,
            'cn=Root',
            self::$rootKey,
            self::caExtensions($constraint, 0)
        );
        $extensions = [BasicConstraintsExtension::create(true, false)];
        if ($altNames !== null) {
            $extensions[] = SubjectAlternativeNameExtension::create(false, $altNames);
        }
        $leaf = self::certificate($subject, self::$leafKey, 'cn=Sub CA', self::$caKey, Extensions::create(
            ...$extensions
        ));
        $path = CertificationPath::create($ca, $leaf);

        return self::outcome(static fn () => $path->validate($config));
    }

    /**
     * @return array{string, list<string>}
     */
    private static function outcome(callable $validate): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);
        try {
            $validate();
            $outcome = 'valid';
        } catch (PathValidationException) {
            $outcome = 'refused';
        } finally {
            restore_error_handler();
        }

        return [$outcome, $notices];
    }

    private static function config(?Certificate $root = null): PathValidationConfig
    {
        return PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 3)
            ->withTrustAnchor($root ?? self::root());
    }

    private static function constraint(?GeneralName $permitted = null, ?GeneralName $excluded = null): NameConstraintsExtension
    {
        return NameConstraintsExtension::create(
            true,
            $permitted === null ? null : GeneralSubtrees::create(GeneralSubtree::create($permitted)),
            $excluded === null ? null : GeneralSubtrees::create(GeneralSubtree::create($excluded))
        );
    }

    private static function caExtensions(
        ?NameConstraintsExtension $constraint,
        int $pathLength,
        ?GeneralNames $altNames = null
    ): Extensions {
        $extensions = [
            BasicConstraintsExtension::create(true, true, $pathLength),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
        ];
        if ($constraint !== null) {
            $extensions[] = $constraint;
        }
        if ($altNames !== null) {
            $extensions[] = SubjectAlternativeNameExtension::create(false, $altNames);
        }

        return Extensions::create(...$extensions);
    }

    /**
     * Name constraints permitting the rfc822Name domains good0.example to good<n-1>.example.
     */
    private static function manyEmailSubtrees(int $count): NameConstraintsExtension
    {
        $subtrees = [];
        for ($i = 0; $i < $count; ++$i) {
            $subtrees[] = GeneralSubtree::create(RFC822Name::create("good{$i}.example"));
        }

        return NameConstraintsExtension::create(true, GeneralSubtrees::create(...$subtrees));
    }

    /**
     * A subject with the common name and that many emailAddress attributes in good0.example.
     *
     * @return list<RDN>
     */
    private static function manyEmails(int $count, string $commonName = 'Leaf'): array
    {
        $subject = [self::cn($commonName)];
        for ($i = 0; $i < $count; ++$i) {
            $subject[] = self::email("alice{$i}@good0.example");
        }

        return $subject;
    }

    private static function cn(string $value): RDN
    {
        return RDN::fromAttributeValues(CommonNameValue::create($value));
    }

    private static function email(string $address): RDN
    {
        return self::emailAs(IA5String::create($address));
    }

    private static function emailAs(Element $value): RDN
    {
        return RDN::create(AttributeTypeAndValue::create(
            AttributeType::create(self::EMAIL_ADDRESS),
            UnknownAttributeValue::create(self::EMAIL_ADDRESS, $value)
        ));
    }

    /**
     * A host name of the given length below www. in the domain.
     */
    private static function longHost(int $length, string $domain): string
    {
        $suffix = '.www.' . $domain;

        return str_repeat('a', $length - mb_strlen($suffix, '8bit')) . $suffix;
    }

    private static function utf16(string $value): string
    {
        return mb_convert_encoding($value, 'UTF-16BE', 'UTF-8');
    }

    private static function root(?NameConstraintsExtension $constraint = null): Certificate
    {
        $extensions = [
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
        ];
        if ($constraint !== null) {
            $extensions[] = $constraint;
        }

        return self::certificate([self::cn('Root')], self::$rootKey, 'cn=Root', self::$rootKey, Extensions::create(
            ...$extensions
        ));
    }

    /**
     * @param list<RDN> $subject
     */
    private static function certificate(
        array $subject,
        PrivateKeyInfo $subjectKey,
        Name|string $issuer,
        PrivateKeyInfo $issuerKey,
        Extensions $extensions
    ): Certificate {
        $certificate = TBSCertificate::create(
            Name::create(...$subject),
            $subjectKey->publicKeyInfo(),
            $issuer instanceof Name ? $issuer : Name::fromString($issuer),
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
