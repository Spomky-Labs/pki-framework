<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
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
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationRequest\Attribute\ExtensionRequestValue;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use function sprintf;

/**
 * extnValue holds the DER encoding of exactly one value, but the decoder of a known extension read the first value
 * and ignored whatever followed, so basicConstraints SEQUENCE {} || SEQUENCE { TRUE } decoded as cA FALSE.
 *
 * @internal
 */
final class ExtensionTrailingDataTest extends TestCase
{
    /**
     * @return Iterator<string, array{string, string, bool}>
     */
    public static function trailingProvider(): Iterator
    {
        $bcFalse = Sequence::create()->toDER();
        $bcTrue = Sequence::create(Boolean::create(true))->toDER();
        yield 'second value' => ['2.5.29.19', $bcFalse . $bcTrue, true];
        yield 'garbage' => ['2.5.29.19', $bcTrue . "\xDE\xAD\xBE\xEF", true];
        yield 'keyUsage' => [
            '2.5.29.15',
            BitString::create("\x80", 7)->toDER() . BitString::create("\x04", 2)->toDER(),
            true,
        ];
        yield 'non-critical subjectAltName' => ['2.5.29.17', self::twoSubjectAltNames(), false];
    }

    #[Test]
    #[DataProvider('trailingProvider')]
    public function aKnownExtensionWithTrailingDataIsRefused(string $oid, string $value, bool $critical): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage(sprintf('Extension %s has trailing data after its value.', $oid));
        Extension::fromASN1(self::extension($oid, $value, $critical));
    }

    #[Test]
    public function aKnownExtensionWithoutTrailingDataStillDecodes(): void
    {
        $ext = Extension::fromASN1(
            self::extension('2.5.29.19', Sequence::create(Boolean::create(true))->toDER(), true)
        );
        static::assertInstanceOf(BasicConstraintsExtension::class, $ext);
        static::assertTrue($ext->isCA());
    }

    #[Test]
    public function anUnknownExtensionKeepsItsRawValue(): void
    {
        $ext = Extension::fromASN1(self::extension('1.2.3.4', "\x05\x00\xAA", true));
        static::assertInstanceOf(UnknownExtension::class, $ext);
        static::assertSame("\x05\x00\xAA", $ext->extensionValue());
    }

    #[Test]
    public function aSignedCertificateWithTrailingDataInAnExtensionIsRefused(): void
    {
        $der = self::certificate(self::extension('2.5.29.17', self::twoSubjectAltNames(), false));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Extension 2.5.29.17 has trailing data after its value.');
        Certificate::fromDER($der);
    }

    #[Test]
    public function aSignedCertificateWithoutTrailingDataStillDecodes(): void
    {
        $der = self::certificate(self::extension('2.5.29.17', self::subjectAltName('a.example'), false));

        $names = Certificate::fromDER($der)->tbsCertificate()->extensions()->subjectAlternativeName()->names();
        static::assertSame('a.example', $names->firstDNS());
    }

    #[Test]
    public function aCertificationRequestWithTrailingDataInARequestedExtensionIsRefused(): void
    {
        $der = self::certificationRequest(self::extension('2.5.29.17', self::twoSubjectAltNames(), false));

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Extension 2.5.29.17 has trailing data after its value.');
        CertificationRequest::fromDER($der);
    }

    #[Test]
    public function aCertificationRequestWithoutTrailingDataStillDecodes(): void
    {
        $der = self::certificationRequest(self::extension('2.5.29.17', self::subjectAltName('a.example'), false));

        $names = CertificationRequest::fromDER($der)->certificationRequestInfo()
            ->attributes()
            ->extensionRequest()
            ->extensions()
            ->subjectAlternativeName()
            ->names();
        static::assertSame('a.example', $names->firstDNS());
    }

    private static function subjectAltName(string $name): string
    {
        return GeneralNames::create(DNSName::create($name))->toASN1()->toDER();
    }

    private static function twoSubjectAltNames(): string
    {
        return self::subjectAltName('a.example') . self::subjectAltName('b.example');
    }

    private static function extension(string $oid, string $value, bool $critical): Sequence
    {
        $elements = [ObjectIdentifier::create($oid)];
        if ($critical) {
            $elements[] = Boolean::create(true);
        }
        $elements[] = OctetString::create($value);

        return Sequence::create(...$elements);
    }

    private static function key(): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem'))->privateKeyInfo();
    }

    /**
     * A self-signed certificate carrying the given Extension as it is, signed over exactly the bytes produced, so
     * that only the encoding of the extension is at fault.
     */
    private static function certificate(Sequence $extension): string
    {
        $key = self::key();
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $tbs = TBSCertificate::create(
            Name::fromString('cn=a.example'),
            $key->publicKeyInfo(),
            Name::fromString('cn=a.example'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->withSignature($algorithm)
            ->withVersion(TBSCertificate::VERSION_3);
        $elements = [];
        foreach ($tbs->toASN1()->elements() as $element) {
            $elements[] = $element->asElement();
        }
        $elements[] = ExplicitlyTaggedType::create(3, Sequence::create($extension));

        return self::signed(Sequence::create(...$elements), $key);
    }

    /**
     * A certification request whose extensionRequest attribute carries the given Extension as it is, signed by the
     * requester's own key, as any requester can do.
     */
    private static function certificationRequest(Sequence $extension): string
    {
        $key = self::key();
        $info = Sequence::create(
            Integer::create(0),
            Name::fromString('cn=a.example')->toASN1(),
            $key->publicKeyInfo()->toASN1(),
            ImplicitlyTaggedType::create(
                0,
                Set::create(Sequence::create(
                    ObjectIdentifier::create(ExtensionRequestValue::OID),
                    Set::create(Sequence::create($extension))
                ))
            )
        );

        return self::signed($info, $key);
    }

    private static function signed(Element $content, PrivateKeyInfo $key): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $signature = Crypto::getDefault()->sign($content->toDER(), $key, $algorithm);

        return Sequence::create($content, $algorithm->toASN1(), $signature->bitString())->toDER();
    }
}
