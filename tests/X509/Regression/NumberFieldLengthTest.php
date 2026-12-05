<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use Brick\Math\BigInteger;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Signature\ECSignature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\AuthorityKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\GeneralName\DirectoryName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;
use function strlen;
use UnexpectedValueException;

/**
 * A certificate's serial number and the r and s of an ECDSA signature value are converted to base 10 strings while
 * the certificate is decoded, before any signature is checked. brick/math keeps numbers in base 10, so that costs
 * more than linear time in their length: without gmp or bcmath, a two kilobyte serial number took two minutes.
 *
 * Each is now bounded by what it can legitimately hold.
 *
 * @internal
 */
final class NumberFieldLengthTest extends TestCase
{
    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function serialNumbers(): iterable
    {
        yield 'twenty octets' => ["\x7f" . str_repeat("\xff", 19), true];
        yield 'sixty-four octets' => ["\x7f" . str_repeat("\xff", 63), true];
        yield 'sixty-four octets, negative' => ["\x80" . str_repeat("\x00", 63), true];
        yield 'sixty-five octets' => ["\x01" . str_repeat("\x00", 64), false];
        yield 'two kilobytes' => ["\x01" . str_repeat("\x00", 2047), false];
    }

    #[Test]
    #[DataProvider('serialNumbers')]
    public function aCertificateSerialNumberIsBounded(string $octets, bool $accepted): void
    {
        $serial = BigInteger::fromBytes($octets)->toBase(10);
        $cert = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'));
        $seq = Element::fromDER($cert->toDER())->asUnspecified()->asSequence();
        $tbs = $seq->at(0)->asSequence();
        $der = $seq->withReplaced(0, $tbs->withReplaced(1, Integer::create($serial)))->toDER();

        if (! $accepted) {
            $this->expectException(DecodeException::class);
            $this->expectExceptionMessage('Serial number must not be longer than 64 octets.');
        }
        static::assertSame($serial, Certificate::fromDER($der)->tbsCertificate()->serialNumber());
    }

    #[Test]
    #[DataProvider('serialNumbers')]
    public function anAttributeCertificateSerialNumberIsBounded(string $octets, bool $accepted): void
    {
        $serial = BigInteger::fromBytes($octets)->toBase(10);
        $der = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::create(GeneralNames::create(DirectoryName::fromDNString('cn=issuer')), '42')),
            AttCertIssuer::fromName(Name::fromString('cn=issuer')),
            AttCertValidityPeriod::fromStrings('now - 1 hour', 'now + 1 hour'),
            Attributes::fromAttributeValues(RoleAttributeValue::create(UniformResourceIdentifier::create('urn:admin')))
        )
            ->withSignature(SHA256WithRSAEncryptionAlgorithmIdentifier::create())
            ->withSerialNumber($serial)
            ->toASN1()
            ->toDER();

        if (! $accepted) {
            $this->expectException(DecodeException::class);
            $this->expectExceptionMessage('Serial number must not be longer than 64 octets.');
        }
        $acinfo = AttributeCertificateInfo::fromASN1(Element::fromDER($der)->asUnspecified()->asSequence());
        static::assertSame($serial, $acinfo->serialNumber());
    }

    #[Test]
    #[DataProvider('serialNumbers')]
    public function anIssuerSerialIsBounded(string $octets, bool $accepted): void
    {
        $serial = BigInteger::fromBytes($octets)->toBase(10);
        $der = IssuerSerial::create(GeneralNames::create(DirectoryName::fromDNString('cn=issuer')), $serial)
            ->toASN1()
            ->toDER();

        if (! $accepted) {
            $this->expectException(DecodeException::class);
            $this->expectExceptionMessage('Serial number must not be longer than 64 octets.');
        }
        $issuerSerial = IssuerSerial::fromASN1(Element::fromDER($der)->asUnspecified()->asSequence());
        static::assertSame($serial, $issuerSerial->serial());
    }

    #[Test]
    #[DataProvider('serialNumbers')]
    public function anAuthorityCertSerialNumberIsBounded(string $octets, bool $accepted): void
    {
        $serial = BigInteger::fromBytes($octets)->toBase(10);
        $der = AuthorityKeyIdentifierExtension::create(
            false,
            "\x01\x02\x03",
            GeneralNames::create(DirectoryName::fromDNString('cn=issuer')),
            $serial
        )->toASN1()
            ->toDER();

        if (! $accepted) {
            $this->expectException(DecodeException::class);
            $this->expectExceptionMessage('Serial number must not be longer than 64 octets.');
        }
        $extension = Extension::fromASN1(Element::fromDER($der)->asUnspecified()->asSequence());
        static::assertInstanceOf(AuthorityKeyIdentifierExtension::class, $extension);
        static::assertSame($serial, $extension->serial());
    }

    #[Test]
    public function aVersionBeyondAnIntIsRefusedWithoutConvertingIt(): void
    {
        $version = "\x02\x82\x10\x00\x01" . str_repeat("\x00", 4095);
        $tbs = Sequence::create(
            ExplicitlyTaggedType::create(0, Integer::fromDER($version)),
            Integer::create(1)
        );

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Unsupported certificate version: Integer of 4096 octets is too large.');
        TBSCertificate::fromASN1(Element::fromDER($tbs->toDER())->asUnspecified()->asSequence());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function ecdsaSignatureValues(): iterable
    {
        // r and s of 83 content octets each, the most a curve over a field of 661 bits needs
        $longest = "\x02\x53\x7f" . str_repeat("\xff", 82);
        yield 'the longest value' => ["\x30\x81\xaa" . $longest . $longest, '173'];
        // r and s of 66 content octets, as P-521 writes them at most
        $p521 = "\x02\x42\x01" . str_repeat("\xff", 65);
        yield 'P-521' => ["\x30\x81\x88" . $p521 . $p521, '139'];
    }

    #[Test]
    #[DataProvider('ecdsaSignatureValues')]
    public function anECDSASignatureValueUpToTheLongestCurveIsAccepted(string $der, string $length): void
    {
        static::assertSame((int) $length, strlen($der));
        static::assertSame($der, ECSignature::fromDER($der)->toDER());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function overlongECDSASignatureValues(): iterable
    {
        $longest = "\x02\x53\x7f" . str_repeat("\xff", 82);
        $longer = "\x02\x54\x7f" . str_repeat("\xff", 83);
        yield 'one octet more than the longest value' => ["\x30\x81\xab" . $longer . $longest];
        $kilobyte = "\x02\x82\x04\x00\x7f" . str_repeat("\xff", 1023);
        yield 'a kilobyte r' => ["\x30\x82\x04\x07" . $kilobyte . "\x02\x01\x01"];
    }

    #[Test]
    #[DataProvider('overlongECDSASignatureValues')]
    public function aLongerECDSASignatureValueIsRefused(string $der): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('ECDSA-Sig-Value is too long.');
        ECSignature::fromDER($der);
    }
}
