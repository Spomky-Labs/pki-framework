<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use const E_USER_DEPRECATED;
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
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationRequest\Attribute\ExtensionRequestValue;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use function sprintf;

/**
 * extnValue holds the DER encoding of exactly one value, but the decoder of a known extension reads the first value
 * and ignores whatever follows, so basicConstraints SEQUENCE {} || SEQUENCE { TRUE } decodes as cA FALSE. Such a
 * value is still read that way, with a deprecation notice naming the extension, and will be refused in 2.0.0.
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
    public function aKnownExtensionWithTrailingDataIsDeprecated(string $oid, string $value, bool $critical): void
    {
        [$ext, $notices] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension($oid, $value, $critical)));

        static::assertSame($oid, $ext->oid());
        static::assertSame($critical, $ext->isCritical());
        static::assertSame([self::notice($oid)], $notices);
    }

    #[Test]
    public function theFirstBasicConstraintsValueIsRead(): void
    {
        $value = Sequence::create()->toDER() . Sequence::create(Boolean::create(true))->toDER();

        [$ext] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.19', $value, true)));

        static::assertInstanceOf(BasicConstraintsExtension::class, $ext);
        static::assertFalse($ext->isCA());
    }

    #[Test]
    public function theFirstKeyUsageValueIsRead(): void
    {
        $value = BitString::create("\x80", 7)->toDER() . BitString::create("\x04", 2)->toDER();

        [$ext] = self::decode(static fn (): Extension => Extension::fromASN1(self::extension('2.5.29.15', $value, true)));

        static::assertInstanceOf(KeyUsageExtension::class, $ext);
        static::assertTrue($ext->isDigitalSignature());
        static::assertFalse($ext->isKeyCertSign());
    }

    #[Test]
    public function aKnownExtensionWithoutTrailingDataIsSilent(): void
    {
        [$ext, $notices] = self::decode(
            static fn (): Extension => Extension::fromASN1(
                self::extension('2.5.29.19', Sequence::create(Boolean::create(true))->toDER(), true)
            )
        );

        static::assertInstanceOf(BasicConstraintsExtension::class, $ext);
        static::assertTrue($ext->isCA());
        static::assertSame([], $notices);
    }

    #[Test]
    public function anUnknownExtensionKeepsItsRawValueSilently(): void
    {
        [$ext, $notices] = self::decode(
            static fn (): Extension => Extension::fromASN1(self::extension('1.2.3.4', "\x05\x00\xAA", true))
        );

        static::assertInstanceOf(UnknownExtension::class, $ext);
        static::assertSame("\x05\x00\xAA", $ext->extensionValue());
        static::assertSame([], $notices);
    }

    #[Test]
    public function anUnreadableValueIsStillRefused(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Length 5 overflows data, 3 bytes left.');
        Extension::fromASN1(self::extension('2.5.29.19', "\x30\x05\x01\x01\xFF", true));
    }

    #[Test]
    public function aSignedCertificateWithTrailingDataInAnExtensionIsDeprecated(): void
    {
        $der = self::certificate(self::extension('2.5.29.17', self::twoSubjectAltNames(), false));

        [$cert, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER($der));

        $names = $cert->tbsCertificate()->extensions()->subjectAlternativeName()->names();
        static::assertCount(1, $names);
        static::assertSame('a.example', $names->firstDNS());
        static::assertSame([self::notice('2.5.29.17')], $notices);
    }

    #[Test]
    public function aSignedCertificateWithoutTrailingDataIsSilent(): void
    {
        $der = self::certificate(self::extension('2.5.29.17', self::subjectAltName('a.example'), false));

        [$cert, $notices] = self::decode(static fn (): Certificate => Certificate::fromDER($der));

        static::assertSame(
            'a.example',
            $cert->tbsCertificate()
                ->extensions()
                ->subjectAlternativeName()
                ->names()
                ->firstDNS()
        );
        static::assertSame([], $notices);
    }

    #[Test]
    public function aCertificationRequestWithTrailingDataInARequestedExtensionIsDeprecated(): void
    {
        $der = self::certificationRequest(self::extension('2.5.29.17', self::twoSubjectAltNames(), false));

        [$csr, $notices] = self::decode(static fn (): CertificationRequest => CertificationRequest::fromDER($der));

        $names = self::requestedSubjectAltNames($csr);
        static::assertCount(1, $names);
        static::assertSame('a.example', $names->firstDNS());
        static::assertSame([self::notice('2.5.29.17')], $notices);
    }

    #[Test]
    public function aCertificationRequestWithoutTrailingDataIsSilent(): void
    {
        $der = self::certificationRequest(self::extension('2.5.29.17', self::subjectAltName('a.example'), false));

        [$csr, $notices] = self::decode(static fn (): CertificationRequest => CertificationRequest::fromDER($der));

        static::assertSame('a.example', self::requestedSubjectAltNames($csr)->firstDNS());
        static::assertSame([], $notices);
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
            'Data after the value of extension %s is deprecated and will be refused in 2.0.0. Only the '
            . 'first value is read.',
            $oid
        );
    }

    private static function requestedSubjectAltNames(CertificationRequest $csr): GeneralNames
    {
        return $csr->certificationRequestInfo()
            ->attributes()
            ->extensionRequest()
            ->extensions()
            ->subjectAlternativeName()
            ->names();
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
