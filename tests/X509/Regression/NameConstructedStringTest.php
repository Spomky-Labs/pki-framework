<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use const E_USER_DEPRECATED;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CRLDistributionPointsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtree;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraints\GeneralSubtrees;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use function sprintf;
use UnexpectedValueException;

/**
 * A name attribute value encoded as a constructed string, with a definite or an indefinite length or with no segment
 * at all, was read as the concatenation of its segments and encoded back as a primitive string. DER only allows the
 * primitive form. Such a value is still read, with a deprecation notice naming the attribute, and will be refused in
 * 2.0.0. The names compare by value, so no validation decision changes.
 *
 * @internal
 */
final class NameConstructedStringTest extends TestCase
{
    private const CN = '2.5.4.3';

    private const O = '2.5.4.10';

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

    /**
     * @return Iterator<string, array{string, string, string, list<string>}>
     */
    public static function constructedNames(): Iterator
    {
        yield 'UTF8String {"Le", "af"}' => [
            '30133111300f06035504032c080c024c650c026166',
            'cn=Leaf',
            '300f310d300b06035504030c044c656166',
            [self::CN],
        ];
        yield 'UTF8String with an indefinite length' => [
            '30153113301106035504032c800c024c650c0261660000',
            'cn=Leaf',
            '300f310d300b06035504030c044c656166',
            [self::CN],
        ];
        yield 'PrintableString {"AC", "ME"}' => [
            '3022310d300b06035504030c044c6561663111300f060355040a33081302414313024d45',
            'o=ACME,cn=Leaf',
            '301e310d300b06035504030c044c656166310d300b060355040a130441434d45',
            [self::O],
        ];
        yield 'UTF8String with no segment' => [
            '300b3109300706035504032c00',
            'cn=',
            '300b3109300706035504030c00',
            [self::CN],
        ];
        yield 'UTF8String {"PoC Sub", " CA"}' => [
            '30193117301506035504032c0e0c07506f43205375620c03204341',
            'cn=PoC Sub CA',
            '30153113301106035504030c0a506f4320537562204341',
            [self::CN],
        ];
        yield 'UTF8String {"Vic", "tim"} next to a primitive' => [
            '302431133011060355040a2c0a0c035669630c0374696d310d300b06035504030c044c656166',
            'cn=Leaf,o=Victim',
            '3020310f300d060355040a0c0656696374696d310d300b06035504030c044c656166',
            [self::O],
        ];
        yield 'UTF8String nested in a constructed UTF8String' => [
            '30153113301106035504032c0a2c040c024c650c026166',
            'cn=Leaf',
            '300f310d300b06035504030c044c656166',
            [self::CN],
        ];
        yield 'domainComponent, kept as it is' => [
            '301d311b3019060a0992268993f22c640119360b160365786116046d706c65',
            'dc=example',
            '301d311b3019060a0992268993f22c640119360b160365786116046d706c65',
            ['0.9.2342.19200300.100.1.25'],
        ];
        yield 'two constructed values in one RDN' => [
            '301a3118300a06035504032c030c0161300a060355040a2c030c0162',
            'cn=a+o=b',
            '30163114300806035504030c01613008060355040a0c0162',
            [self::CN, self::O],
        ];
    }

    /**
     * @param list<string> $oids
     */
    #[Test]
    #[DataProvider('constructedNames')]
    public function aConstructedStringInANameIsDeprecated(
        string $der,
        string $string,
        string $reencoded,
        array $oids
    ): void {
        [$name, $notices] = self::decode(static fn (): Name => Name::fromASN1(Sequence::fromDER(hex2bin($der))));

        static::assertSame($string, $name->toString());
        static::assertSame($reencoded, bin2hex($name->toASN1()->toDER()));
        static::assertSame(array_map(self::notice(...), $oids), $notices);
    }

    #[Test]
    public function aPrimitiveStringIsSilent(): void
    {
        $der = hex2bin('300f310d300b06035504030c044c656166');

        [$name, $notices] = self::decode(static fn (): Name => Name::fromASN1(Sequence::fromDER($der)));

        static::assertSame('cn=Leaf', $name->toString());
        static::assertSame([], $notices);
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function refusedConstructedNames(): Iterator
    {
        yield 'countryName' => ['3011310f300d06035504063306130146130152'];
        yield 'serialNumber' => ['3011310f300d06035504053306130131130132'];
    }

    #[Test]
    #[DataProvider('refusedConstructedNames')]
    public function aConstructedPrintableStringValueIsStillRefusedWithoutNotice(string $der): void
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            Name::fromASN1(Sequence::fromDER(hex2bin($der)));
            static::fail('The name was accepted.');
        } catch (UnexpectedValueException $e) {
            static::assertSame('PrintableString expected, got constructed PrintableString.', $e->getMessage());
            static::assertSame([], $notices);
        } finally {
            restore_error_handler();
        }
    }

    #[Test]
    public function aBERValueInTheStringFormOfANameIsSilent(): void
    {
        [$name, $notices] = self::decode(static fn (): Name => Name::fromString('cn=#2c080c024c650c026166'));

        static::assertSame('cn=Leaf', $name->toString());
        static::assertSame([], $notices);
    }

    #[Test]
    public function aSignedCertificateWithAConstructedSubjectIsDeprecated(): void
    {
        $subject = Sequence::fromDER(hex2bin('30133111300f06035504032c080c024c650c026166'));
        $der = self::certificate($subject, Name::fromString('cn=Root')->toASN1(), self::$rootKey);

        [$cert, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER($der));

        static::assertSame($der, $cert->toDER());
        static::assertSame('cn=Leaf', $cert->tbsCertificate()->subject()->toString());
        static::assertSame(
            '300f310d300b06035504030c044c656166',
            bin2hex($cert->tbsCertificate()->subject()->toASN1()->toDER())
        );
        static::assertSame([self::notice(self::CN)], $notices);
    }

    #[Test]
    public function aSignedCertificationRequestWithAConstructedSubjectIsDeprecated(): void
    {
        $info = Sequence::create(
            Integer::create(0),
            Sequence::fromDER(hex2bin('30153113301106035504032c800c024c650c0261660000')),
            self::$leafKey->publicKeyInfo()
                ->toASN1()
        );

        [$csr, $notices] = self::decode(
            static fn (): CertificationRequest => CertificationRequest::fromDER(self::signed($info, self::$leafKey))
        );

        static::assertSame('cn=Leaf', $csr->certificationRequestInfo()->subject()->toString());
        static::assertSame([self::notice(self::CN)], $notices);
    }

    #[Test]
    public function aConstructedStringInADirectoryNameIsDeprecated(): void
    {
        $value = Sequence::create(ExplicitlyTaggedType::create(
            4,
            Sequence::fromDER(hex2bin('30133111300f06035504032c080c024c650c026166'))
        ));

        [$ext, $notices] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.17', $value)));

        static::assertInstanceOf(SubjectAlternativeNameExtension::class, $ext);
        static::assertSame('cn=Leaf', $ext->names()->firstDN()->toString());
        static::assertSame([self::notice(self::CN)], $notices);
    }

    #[Test]
    public function aConstructedStringInADistributionPointNameIsDeprecated(): void
    {
        $value = Sequence::create(Sequence::create(ExplicitlyTaggedType::create(0, ImplicitlyTaggedType::create(
            1,
            Set::fromDER(hex2bin('3111300f06035504032c080c024c650c026166'))
        ))));

        [$ext, $notices] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.31', $value)));

        static::assertInstanceOf(CRLDistributionPointsExtension::class, $ext);
        static::assertSame('cn=Leaf', $ext->distributionPoints()[0]->relativeName()->rdn()->toString());
        static::assertSame([self::notice(self::CN)], $notices);
    }

    #[Test]
    public function aConstructedIssuerStillChainsToItsCA(): void
    {
        $issuer = Sequence::fromDER(hex2bin('30193117301506035504032c0e0c07506f43205375620c03204341'));

        [$result, $notices] = self::decode(fn (): PathValidationResult => $this->validate(
            Name::fromString('cn=PoC Sub CA'),
            null,
            $issuer,
            Name::fromString('cn=Leaf')->toASN1()
        ));

        static::assertInstanceOf(PathValidationResult::class, $result);
        static::assertSame([self::notice(self::CN)], $notices);
    }

    #[Test]
    public function aConstructedSubjectIsStillWithinAnExcludedSubtree(): void
    {
        $subject = Sequence::fromDER(
            hex2bin('302431133011060355040a2c0a0c035669630c0374696d310d300b06035504030c044c656166')
        );
        $excluded = NameConstraintsExtension::create(
            true,
            null,
            GeneralSubtrees::create(GeneralSubtree::create(DirectoryName::fromDNString('o=Victim')))
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage("Name 'cn=Leaf,o=Victim' is within an excluded subtree.");

        self::decode(fn (): PathValidationResult => $this->validate(
            Name::fromString('cn=Sub CA'),
            $excluded,
            Name::fromString('cn=Sub CA')->toASN1(),
            $subject
        ));
    }

    /**
     * Validate root -> sub-CA -> leaf, the leaf carrying the given issuer and subject fields as they are.
     */
    private function validate(
        Name $subName,
        ?NameConstraintsExtension $constraints,
        Sequence $leafIssuer,
        Sequence $leafSubject
    ): PathValidationResult {
        $validity = Validity::fromStrings('now - 1 hour', 'now + 1 hour');
        $rootName = Name::fromString('cn=Root');
        $root = TBSCertificate::create($rootName, self::$rootKey->publicKeyInfo(), $rootName, $validity)
            ->withSerialNumber(1)
            ->withAdditionalExtensions(
                BasicConstraintsExtension::create(true, true),
                KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN)
            )
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);
        $extensions = [
            BasicConstraintsExtension::create(true, true),
            KeyUsageExtension::create(true, KeyUsageExtension::KEY_CERT_SIGN),
        ];
        if ($constraints !== null) {
            $extensions[] = $constraints;
        }
        $sub = TBSCertificate::create($subName, self::$subKey->publicKeyInfo(), $rootName, $validity)
            ->withSerialNumber(2)
            ->withAdditionalExtensions(...$extensions)
            ->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::$rootKey);
        $leaf = Certificate::fromDER(self::certificate($leafSubject, $leafIssuer, self::$subKey, 3));

        return CertificationPath::create($root, $sub, $leaf)
            ->validate(PathValidationConfig::defaultConfig()->withTrustAnchor($root));
    }

    /**
     * Run the decoding, collecting the deprecation notices it raises.
     *
     * @template T
     *
     * @param callable(): T $decode
     *
     * @return array{T, list<string>}
     */
    private static function decode(callable $decode): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $decode();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function notice(string $oid): string
    {
        return sprintf(
            'A constructed string as the value of attribute %s in a name is deprecated and will be refused in '
            . '2.0.0. Names must be encoded with primitive strings.',
            $oid
        );
    }

    private static function extension(string $oid, Element $value): Sequence
    {
        return Sequence::create(ObjectIdentifier::create($oid), OctetString::create($value->toDER()));
    }

    private static function key(string $name): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/' . $name . '.pem'))
            ->privateKeyInfo();
    }

    /**
     * An end-entity certificate carrying the given subject and issuer fields as they are, signed over exactly the
     * bytes produced.
     */
    private static function certificate(
        Sequence $subject,
        Sequence $issuer,
        PrivateKeyInfo $issuerKey,
        int $serial = 1
    ): string {
        $tbs = TBSCertificate::create(
            Name::fromString('cn=placeholder'),
            self::$leafKey->publicKeyInfo(),
            Name::fromString('cn=placeholder'),
            Validity::fromStrings('now - 1 hour', 'now + 1 hour')
        )
            ->withSerialNumber($serial)
            ->withSignature(SHA256WithRSAEncryptionAlgorithmIdentifier::create())
            ->withVersion(TBSCertificate::VERSION_3)
            ->toASN1();

        return self::signed($tbs->withReplaced(3, $issuer)->withReplaced(5, $subject), $issuerKey);
    }

    private static function signed(Element $content, PrivateKeyInfo $key): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $signature = Crypto::getDefault()->sign($content->toDER(), $key, $algorithm);

        return Sequence::create($content, $algorithm->toASN1(), $signature->bitString())->toDER();
    }
}
