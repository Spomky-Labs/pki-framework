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
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;

/**
 * A subject emailAddress that is not a valid rfc822Name made the check throw UnexpectedValueException, which a
 * caller catching PathValidationException does not catch.
 *
 * @internal
 */
final class NameConstraintEmailAddressTest extends TestCase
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
        $subject = Name::create(
            RDN::create(AttributeTypeAndValue::create(
                AttributeType::fromName('emailAddress'),
                AttributeValue::fromASN1ByOID('1.2.840.113549.1.9.1', $value->asUnspecified())
            ))
        );
        $path = self::path(
            NameConstraintsExtension::create(true, GeneralSubtrees::create(
                GeneralSubtree::create(DNSName::create('example.com'))
            )),
            $subject
        );
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('emailAddress');
        $path->validate(self::config());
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
