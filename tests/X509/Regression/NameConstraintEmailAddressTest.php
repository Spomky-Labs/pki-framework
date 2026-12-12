<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use DateTimeImmutable;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UniversalString;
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
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\IPv4Address;
use SpomkyLabs\Pki\X509\GeneralName\RFC822Name;
use function sprintf;
use Throwable;
use UnexpectedValueException;

/**
 * A subject emailAddress that is not a valid rfc822Name made the check throw UnexpectedValueException, which a
 * caller catching PathValidationException does not catch.
 *
 * A certificate without subjectAltName has the emailAddress attributes of its subject checked against the name
 * constraints, so each one is read as an rfc822Name as soon as a constraint of any form is in force. An address
 * holding a control character, or held in a BMPString or a UniversalString whose octets hold NUL characters, cannot
 * be one. The path was refused either way; only the class of the exception changes.
 *
 * @internal
 */
final class NameConstraintEmailAddressTest extends TestCase
{
    private const EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

    private const NO_RFC822_NAME = 'An emailAddress of the subject cannot be checked against the name constraints: '
        . 'rfc822Name must not contain control characters.';

    private static ?PrivateKeyInfo $rootKey = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?PrivateKeyInfo $leafKey = null;

    private static ?Certificate $root = null;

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
        self::$root = null;
    }

    /**
     * @return Iterator<string, array{Element}>
     */
    public static function emailAddressProvider(): Iterator
    {
        yield 'BMPString' => [BMPString::create(mb_convert_encoding('a@example.com', 'UCS-2BE', 'UTF-8'))];
        yield 'IA5String with a TAB' => [IA5String::create("a\t@example.com")];
    }

    #[Test]
    #[DataProvider('emailAddressProvider')]
    public function anInvalidEmailAddressFailsTheValidation(Element $value): void
    {
        $subject = Name::create(RDN::create(self::emailAddress($value)));
        $path = self::path(
            NameConstraintsExtension::create(true, GeneralSubtrees::create(
                GeneralSubtree::create(DNSName::create('example.com'))
            )),
            $subject
        );
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('emailAddress');
        self::validate($path);
    }

    /**
     * Every address that cannot be an rfc822Name, under every form of constraint: the address is read as soon as a
     * constraint is in force, whatever its form.
     *
     * @return Iterator<string, array{NameConstraintsExtension, Element}>
     */
    public static function addressesThatAreNoRFC822Name(): Iterator
    {
        $addresses = [
            'an IA5String ending with NUL' => IA5String::create("alice@good.example\0"),
            'an IA5String with a line feed' => IA5String::create("alice\n@good.example"),
            'an IA5String with 0x1F' => IA5String::create("alice\x1F@good.example"),
            'an IA5String with DEL' => IA5String::create("alice\x7F@good.example"),
            'a UTF8String with a line feed' => UTF8String::create("alice\n@good.example"),
            'a BMPString' => BMPString::create(mb_convert_encoding('alice@good.example', 'UTF-16BE', 'UTF-8')),
            'a UniversalString' => UniversalString::create(
                mb_convert_encoding('alice@good.example', 'UTF-32BE', 'UTF-8')
            ),
        ];
        foreach (self::constraints() as $constraintLabel => $constraint) {
            foreach ($addresses as $addressLabel => $address) {
                yield "{$addressLabel}, {$constraintLabel}" => [$constraint, $address];
            }
        }
    }

    #[Test]
    #[DataProvider('addressesThatAreNoRFC822Name')]
    public function aSubjectEmailAddressThatIsNoRFC822NameFailsAsAPathValidationException(
        NameConstraintsExtension $constraint,
        Element $address
    ): void {
        $e = self::failure(self::path($constraint, self::leafSubject($address)));
        static::assertSame(self::NO_RFC822_NAME, $e->getMessage());
        static::assertInstanceOf(UnexpectedValueException::class, $e->getPrevious());
    }

    #[Test]
    public function anAddressAfterAValidOneIsChecked(): void
    {
        $subject = Name::create(
            RDN::create(self::commonName('Leaf')),
            RDN::create(self::emailAddress(IA5String::create('alice@good.example'))),
            RDN::create(self::emailAddress(IA5String::create("bob\n@good.example")))
        );
        $e = self::failure(self::path(self::permitted(RFC822Name::create('good.example')), $subject));
        static::assertSame(self::NO_RFC822_NAME, $e->getMessage());
    }

    #[Test]
    public function anAddressInAMultiValuedRDNIsChecked(): void
    {
        $subject = Name::create(
            RDN::create(self::commonName('Leaf'), self::emailAddress(IA5String::create("bob\n@good.example")))
        );
        $e = self::failure(self::path(self::permitted(DNSName::create('good.example')), $subject));
        static::assertSame(self::NO_RFC822_NAME, $e->getMessage());
    }

    #[Test]
    public function theAddressOfAnIntermediateCAIsChecked(): void
    {
        $alg = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $validity = Validity::fromStrings('2024-01-01', '2034-01-01');
        $ca = TBSCertificate::create(
            Name::fromString('cn=CA'),
            self::$caKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            $validity
        )->withExtensions(Extensions::create(
            BasicConstraintsExtension::create(true, true),
            self::permitted(DNSName::create('good.example'))
        ))->sign($alg, self::$rootKey);
        $subCASubject = Name::create(
            RDN::create(self::commonName('Sub-CA')),
            RDN::create(self::emailAddress(IA5String::create("ca\n@good.example")))
        );
        $subCA = TBSCertificate::create($subCASubject, self::$leafKey->publicKeyInfo(), Name::fromString('cn=CA'), $validity)
            ->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, true)))
            ->sign($alg, self::$caKey);
        $leaf = TBSCertificate::create(
            Name::fromString('cn=Leaf'),
            self::$rootKey->publicKeyInfo(),
            $subCASubject,
            $validity
        )->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, false)))
            ->sign($alg, self::$leafKey);
        $path = CertificationPath::create(
            self::root(),
            Certificate::fromDER($ca->toDER()),
            Certificate::fromDER($subCA->toDER()),
            Certificate::fromDER($leaf->toDER())
        );
        $e = self::failure($path);
        static::assertSame(self::NO_RFC822_NAME, $e->getMessage());
    }

    /**
     * The addresses next to the refused ones: the octets just outside the control range, the other string types,
     * a local part that is not ASCII, and the configurations in which the address is not read at all.
     *
     * @return Iterator<string, array{null|NameConstraintsExtension, Element, list<Extension>}>
     */
    public static function addressesThatStillValidate(): Iterator
    {
        $permitted = self::permitted(RFC822Name::create('good.example'));
        yield 'an IA5String within the constraint' => [
            $permitted,
            IA5String::create('alice@good.example'),
            [],
        ];
        yield 'an IA5String with a space, the octet after the control characters' => [
            $permitted,
            IA5String::create('alice @good.example'),
            [],
        ];
        yield 'an IA5String with a tilde, the octet before DEL' => [
            $permitted,
            IA5String::create('alice~@good.example'),
            [],
        ];
        yield 'a UTF8String within the constraint' => [$permitted, UTF8String::create('alice@good.example'), []];
        yield 'a UTF8String with a local part that is not ASCII' => [
            $permitted,
            UTF8String::create('josé.garcía@good.example'),
            [],
        ];
        yield 'an IA5String outside an excluded subtree' => [
            self::excluded(RFC822Name::create('victim.example')),
            IA5String::create('alice@good.example'),
            [],
        ];
        yield 'any address under a dNSName constraint only' => [
            self::permitted(DNSName::create('good.example')),
            IA5String::create('alice@evil.example'),
            [],
        ];
        yield 'a line feed without name constraints' => [null, IA5String::create("alice\n@good.example"), []];
        yield 'a BMPString without name constraints' => [
            null,
            BMPString::create(mb_convert_encoding('alice@good.example', 'UTF-16BE', 'UTF-8')),
            [],
        ];
        yield 'a line feed in a certificate with a subjectAltName' => [
            self::permitted(DNSName::create('good.example')),
            IA5String::create("alice\n@good.example"),
            [SubjectAlternativeNameExtension::create(false, GeneralNames::create(
                DNSName::create('www.good.example')
            ))],
        ];
    }

    /**
     * @param list<Extension> $leafExtensions
     */
    #[Test]
    #[DataProvider('addressesThatStillValidate')]
    public function aSubjectEmailAddressStillValidates(
        ?NameConstraintsExtension $constraint,
        Element $address,
        array $leafExtensions
    ): void {
        static::assertInstanceOf(
            PathValidationResult::class,
            self::validate(self::path($constraint, self::leafSubject($address), ...$leafExtensions))
        );
    }

    /**
     * @return Iterator<string, array{NameConstraintsExtension, Element, string}>
     */
    public static function addressesStillRefusedByTheConstraints(): Iterator
    {
        yield 'outside a permitted subtree' => [
            self::permitted(RFC822Name::create('good.example')),
            IA5String::create('alice@evil.example'),
            "Name 'alice@evil.example' is not within the permitted subtrees.",
        ];
        yield 'within an excluded subtree' => [
            self::excluded(RFC822Name::create('victim.example')),
            IA5String::create('alice@victim.example'),
            "Name 'alice@victim.example' is within an excluded subtree.",
        ];
        yield 'a UTF8String within an excluded subtree' => [
            self::excluded(RFC822Name::create('victim.example')),
            UTF8String::create('alice@victim.example'),
            "Name 'alice@victim.example' is within an excluded subtree.",
        ];
        yield 'a host that is not ASCII' => [
            self::permitted(RFC822Name::create('good.example')),
            UTF8String::create('alice@exämple.good.example'),
            'is not a host name that can be matched against a name constraint.',
        ];
    }

    #[Test]
    #[DataProvider('addressesStillRefusedByTheConstraints')]
    public function aSubjectEmailAddressIsStillRefusedByTheConstraints(
        NameConstraintsExtension $constraint,
        Element $address,
        string $message
    ): void {
        $e = self::failure(self::path($constraint, self::leafSubject($address)));
        static::assertStringContainsString($message, $e->getMessage());
        static::assertNull($e->getPrevious());
    }

    /**
     * @return array<string, NameConstraintsExtension>
     */
    private static function constraints(): array
    {
        return [
            'under a permitted rfc822Name' => self::permitted(RFC822Name::create('good.example')),
            'under an excluded rfc822Name' => self::excluded(RFC822Name::create('victim.example')),
            'under a permitted dNSName' => self::permitted(DNSName::create('good.example')),
            'under a permitted directoryName' => self::permitted(DirectoryName::fromDNString('cn=Leaf')),
            'under an excluded iPAddress' => self::excluded(IPv4Address::create('10.0.0.0', '255.0.0.0')),
        ];
    }

    private static function permitted(GeneralName $base): NameConstraintsExtension
    {
        return NameConstraintsExtension::create(true, GeneralSubtrees::create(GeneralSubtree::create($base)));
    }

    private static function excluded(GeneralName $base): NameConstraintsExtension
    {
        return NameConstraintsExtension::create(true, null, GeneralSubtrees::create(GeneralSubtree::create($base)));
    }

    private static function leafSubject(Element $address): Name
    {
        return Name::create(RDN::create(self::commonName('Leaf')), RDN::create(self::emailAddress($address)));
    }

    private static function commonName(string $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::fromName('cn'),
            AttributeValue::fromASN1ByOID(AttributeType::OID_COMMON_NAME, UTF8String::create($value)->asUnspecified())
        );
    }

    private static function emailAddress(Element $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::fromName('emailAddress'),
            AttributeValue::fromASN1ByOID(self::EMAIL_ADDRESS, $value->asUnspecified())
        );
    }

    private static function failure(CertificationPath $path): PathValidationException
    {
        try {
            self::validate($path);
        } catch (PathValidationException $e) {
            return $e;
        } catch (Throwable $e) {
            static::fail(sprintf(
                'The validation was expected to fail with a PathValidationException, it threw %s: %s',
                $e::class,
                $e->getMessage()
            ));
        }
        static::fail('The validation was expected to fail.');
    }

    private static function validate(CertificationPath $path): PathValidationResult
    {
        return $path->validate(
            PathValidationConfig::create(new DateTimeImmutable('2026-01-01'), 5)->withTrustAnchor(self::root())
        );
    }

    private static function path(
        ?NameConstraintsExtension $nc,
        Name $subject,
        Extension ...$leafExtensions
    ): CertificationPath {
        $alg = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $validity = Validity::fromStrings('2024-01-01', '2034-01-01');
        $caExtensions = $nc === null
            ? Extensions::create(BasicConstraintsExtension::create(true, true))
            : Extensions::create(BasicConstraintsExtension::create(true, true), $nc);
        $ca = TBSCertificate::create(
            Name::fromString('cn=CA'),
            self::$caKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            $validity
        )->withExtensions($caExtensions)
            ->sign($alg, self::$rootKey);
        $leaf = TBSCertificate::create($subject, self::$leafKey->publicKeyInfo(), Name::fromString('cn=CA'), $validity)
            ->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, false), ...$leafExtensions))
            ->sign($alg, self::$caKey);
        return CertificationPath::create(
            self::root(),
            Certificate::fromDER($ca->toDER()),
            Certificate::fromDER($leaf->toDER())
        );
    }

    private static function root(): Certificate
    {
        self::$root ??= Certificate::fromDER(TBSCertificate::create(
            Name::fromString('cn=Root'),
            self::$rootKey->publicKeyInfo(),
            Name::fromString('cn=Root'),
            Validity::fromStrings('2024-01-01', '2034-01-01')
        )->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, true)))
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey)
            ->toDER());
        return self::$root;
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }
}
