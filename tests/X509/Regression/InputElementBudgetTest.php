<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use function array_fill;
use function array_filter;
use function array_keys;
use function array_values;
use function base64_encode;
use function bin2hex;
use function chr;
use function chunk_split;
use function count;
use const E_USER_DEPRECATED;
use function implode;
use function mb_strlen;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use function restore_error_handler;
use function set_error_handler;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Exception\TooManyElementsException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Util\ElementBudget;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoEncoding\PEMBundle;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\RSASSAPSSAlgorithmIdentifier;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\GeneralName\OtherName;
use function sprintf;
use function str_contains;
use function str_repeat;

/**
 * The content of a tagged element is decoded when the template asks for it, and the value of an extension is
 * decoded out of its OCTET STRING. Both are charged to the budget of the certificate, request or attribute
 * certificate they come from: spread over many other names, many extensions or many extension requests, the
 * elements of one input cannot go beyond the limit, while each of these decodings is under it.
 *
 * @internal
 */
final class InputElementBudgetTest extends TestCase
{
    protected function tearDown(): void
    {
        parent::tearDown();
        Element::setMaxElements(null);
    }

    /**
     * @return iterable<string, array{int, int, int}>
     */
    public static function otherNames(): iterable
    {
        yield '30 other names of 100 elements, limit 1000' => [30, 99, 1000];
        yield '12 other names of 1000 elements, limit 10000' => [12, 999, 10000];
        yield '3 other names of 400 elements, limit 1000' => [3, 399, 1000];
    }

    /**
     * The shape of the review: a subjectAltName of other names, each `[0] EXPLICIT SEQUENCE { 80 00, ... }`.
     */
    #[Test]
    #[DataProvider('otherNames')]
    public function theOtherNamesOfACertificateAreChargedToIt(int $count, int $size, int $limit): void
    {
        $der = self::certificate(self::subjectAltName(str_repeat(self::otherName($size), $count)));
        Element::setMaxElements($limit);

        foreach ([Certificate::fromDER(...), self::fromPEM(...)] as $decode) {
            try {
                $decode($der);
                static::fail('The certificate should have been refused.');
            } catch (DecodeException $e) {
                static::assertSame(
                    sprintf('Maximum allowed number of %d elements exceeded while decoding.', $limit),
                    $e->getMessage()
                );
            }
            static::assertNull(ElementBudget::current());
        }
    }

    #[Test]
    public function aCertificateWithinTheLimitIsDecoded(): void
    {
        Element::setMaxElements(1000);
        $cert = Certificate::fromDER(self::certificate(self::subjectAltName(str_repeat(self::otherName(99), 3))));

        static::assertCount(3, $cert->tbsCertificate()->extensions()->subjectAlternativeName()->names());
    }

    /**
     * Without a limit, nothing is refused: one notice for the certificate, whose other names hold 110,000
     * elements together and 10,000 each.
     */
    #[Test]
    public function theOtherNamesOfACertificateTriggerOneNotice(): void
    {
        $der = self::certificate(self::subjectAltName(str_repeat(self::otherName(9999), 11)));
        [$cert, $notices] = self::collectNotices(static fn (): Certificate => Certificate::fromDER($der));

        static::assertCount(11, $cert->tbsCertificate()->extensions()->subjectAlternativeName()->names());
        static::assertCount(1, $notices);
    }

    /**
     * A repeated extension is refused once all of them are decoded: until then, the values of all the copies are
     * held.
     */
    #[Test]
    public function repeatedExtensionsAreChargedToTheCertificate(): void
    {
        $der = self::certificate(str_repeat(self::subjectAltName(self::otherName(99)), 30));
        Element::setMaxElements(1000);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 1000 elements exceeded while decoding.');
        Certificate::fromDER($der);
    }

    /**
     * A request may hold any number of extension requests, each with its own extensions.
     */
    #[Test]
    public function theExtensionRequestsOfARequestAreChargedToIt(): void
    {
        $extensions = self::tlv(0x30, self::subjectAltName(self::otherName(99)));
        $attribute = self::tlv(
            0x30,
            "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e" . self::tlv(0x31, str_repeat($extensions, 30))
        );
        $info = self::tlv(
            0x30,
            "\x02\x01\x00" . self::distinguishedName() . self::publicKeyInfo() . self::tlv(0xA0, $attribute)
        );
        $der = self::tlv(0x30, $info . self::algorithm() . self::tlv(0x03, "\x00" . str_repeat("\x01", 256)));
        Element::setMaxElements(1000);

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 1000 elements exceeded while decoding.');
        CertificationRequest::fromDER($der);
    }

    /**
     * @return iterable<string, array{callable(string): mixed}>
     */
    public static function treesOfACertificate(): iterable
    {
        yield 'Extensions::fromASN1()' => [
            static fn (string $der): Extensions => Extensions::fromASN1(
                Sequence::fromDER($der)->at(0)->asSequence()->getTagged(3)->asExplicit()->asSequence()
            ),
        ];
        yield 'TBSCertificate::fromASN1()' => [
            static fn (string $der): TBSCertificate => TBSCertificate::fromASN1(Sequence::fromDER($der)->at(0)->asSequence()),
        ];
        yield 'Certificate::fromASN1()' => [
            static fn (string $der): Certificate => Certificate::fromASN1(Sequence::fromDER($der)),
        ];
    }

    /**
     * Given a tree decoded beforehand, the values of the extensions are charged to one budget: all the copies of a
     * repeated extension are decoded before it is refused.
     */
    #[Test]
    #[DataProvider('treesOfACertificate')]
    public function theExtensionValuesOfATreeShareABudget(callable $decode): void
    {
        $der = self::certificate(str_repeat(self::subjectAltName(self::otherName(99)), 30));
        Element::setMaxElements(1000);

        $this->expectException(TooManyElementsException::class);
        $decode($der);
    }

    /**
     * Thirty copies of an extension in an attribute certificate, read from DER or from a tree decoded beforehand.
     */
    #[Test]
    public function theExtensionValuesOfAnAttributeCertificateAreChargedToIt(): void
    {
        $der = self::attributeCertificate(0, str_repeat(self::subjectAltName(self::otherName(99)), 30));
        Element::setMaxElements(1000);

        foreach ([
            AttributeCertificate::fromDER(...),
            static fn (string $der): AttributeCertificate => AttributeCertificate::fromASN1(Sequence::fromDER($der)),
        ] as $decode) {
            try {
                $decode($der);
                static::fail('The attribute certificate should have been refused.');
            } catch (TooManyElementsException $e) {
                static::assertSame(
                    'Maximum allowed number of 1000 elements exceeded while decoding.',
                    $e->getMessage()
                );
            }
        }
    }

    /**
     * Thirty extension requests in a request read from a tree decoded beforehand: their extension values are charged
     * to one budget.
     */
    #[Test]
    public function theExtensionRequestsOfARequestTreeShareABudget(): void
    {
        $der = self::request(self::distinguishedName(), self::subjectAltName(self::otherName(99)), 30);
        Element::setMaxElements(1000);

        $this->expectException(TooManyElementsException::class);
        CertificationRequest::fromASN1(Sequence::fromDER($der));
    }

    /**
     * Read from DER, the tree of a certificate, request or attribute certificate and its extension values are charged
     * to one budget. A tree decoded beforehand is an input of its own: given to fromASN1(), the extension values it
     * holds have a budget of their own, so that each of the two is within the limit.
     */
    #[Test]
    public function theTreeAndTheExtensionValuesOfAnInputShareItsBudget(): void
    {
        $values = self::subjectAltName(self::otherName(300));
        $inputs = [
            'certificate' => [
                Certificate::fromDER(...),
                Certificate::fromASN1(...),
                self::certificate($values, self::largeName(150)),
            ],
            'request' => [
                CertificationRequest::fromDER(...),
                CertificationRequest::fromASN1(...),
                self::request(self::largeName(150), $values, 1),
            ],
            'attribute certificate' => [
                AttributeCertificate::fromDER(...),
                AttributeCertificate::fromASN1(...),
                self::attributeCertificate(600, $values),
            ],
        ];
        Element::setMaxElements(800);

        foreach ($inputs as $name => [$fromDER, $fromASN1, $der]) {
            $fromASN1(Sequence::fromDER($der));
            try {
                $fromDER($der);
                static::fail(sprintf('The %s should have been refused.', $name));
            } catch (TooManyElementsException) {
            }
            static::assertNull(ElementBudget::current());
        }
    }

    /**
     * An other name keeps its value: its tagged elements can be read again and again, each time against a budget of
     * its own.
     */
    #[Test]
    public function theElementsACertificateKeepsCanBeReadAgain(): void
    {
        $value = self::tlv(0x30, self::tlv(0xA0, self::tlv(0x30, str_repeat("\x05\x00", 50))));
        $otherName = self::tlv(0xA0, "\x06\x03\x2a\x03\x04" . self::tlv(0xA0, $value));
        Element::setMaxElements(500);
        $cert = Certificate::fromDER(self::certificate(self::subjectAltName($otherName)));
        $name = $cert->tbsCertificate()
            ->extensions()
            ->subjectAlternativeName()
            ->names()
            ->firstOf(0);
        static::assertInstanceOf(OtherName::class, $name);
        $value = $name->value();
        static::assertInstanceOf(Sequence::class, $value);
        $tagged = $value->getTagged(0);

        $decoded = 0;
        for ($i = 0; $i < 1000; ++$i) {
            $decoded += count($tagged->asExplicit()->asSequence());
        }
        static::assertSame(50000, $decoded);

        Element::setMaxElements(50);
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Maximum allowed number of 50 elements exceeded while decoding.');
        $tagged->asExplicit();
    }

    /**
     * A tree decoded once can be given to fromASN1() any number of times: what it decodes again is not charged to the
     * input the tree came from.
     */
    #[Test]
    public function aDecodedTreeCanBeGivenToFromASN1AgainAndAgain(): void
    {
        Element::setMaxElements(1000);
        $certificate = Sequence::fromDER(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem')->data());
        $request = Sequence::fromDER(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.csr')->data());
        $attributeCertificate = Sequence::fromDER(PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem')->data());
        for ($i = 0; $i < 100; ++$i) {
            Certificate::fromASN1($certificate);
            CertificationRequest::fromASN1($request);
            AttributeCertificate::fromASN1($attributeCertificate);
        }

        static::assertNull(ElementBudget::current());
    }

    /**
     * The refusal of a hexstring is not reported as a malformed one.
     */
    #[Test]
    public function theHexadecimalValuesOfANameStringAreChargedToIt(): void
    {
        $value = '1.2.3.4=#' . bin2hex(self::tlv(0x30, str_repeat("\x05\x00", 99)));
        Element::setMaxElements(1000);
        static::assertCount(3, Name::fromString(implode(',', array_fill(0, 3, $value))));

        try {
            Name::fromString(implode(',', array_fill(0, 30, $value)));
            static::fail('The name should have been refused.');
        } catch (TooManyElementsException $e) {
            static::assertSame('Maximum allowed number of 1000 elements exceeded while decoding.', $e->getMessage());
        }
        static::assertNull(ElementBudget::current());
    }

    /**
     * RSASSA-PSS parameters that do not decode are kept in a GenericAlgorithmIdentifier: a refused input is not taken
     * for them. Whatever the limit, the key of this certificate is either refused or read as RSASSA-PSS.
     */
    #[Test]
    public function aRefusedInputIsNotTakenForUndecodableRSASSAPSSParameters(): void
    {
        $sha256 = self::tlv(0x30, "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00");
        $mgf1 = self::tlv(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08" . $sha256);
        $parameters = self::tlv(
            0x30,
            self::tlv(0xA0, $sha256) . self::tlv(0xA1, $mgf1) . self::tlv(0xA2, "\x02\x01\x20")
        );
        $algorithm = self::tlv(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a" . $parameters);
        $key = Sequence::fromDER(self::publicKeyInfo())->at(1)->asElement()->toDER();
        $validity = self::tlv(0x30, self::tlv(0x17, '250101000000Z') . self::tlv(0x17, '350101000000Z'));
        $tbs = self::tlv(
            0x30,
            "\xa0\x03\x02\x01\x02\x02\x01\x01" . self::algorithm() . self::distinguishedName() . $validity
            . self::distinguishedName() . self::tlv(0x30, $algorithm . $key)
        );
        $der = self::tlv(0x30, $tbs . self::algorithm() . self::tlv(0x03, "\x00" . str_repeat("\x01", 256)));

        $outcomes = [];
        for ($limit = 1; $limit <= 60; ++$limit) {
            Element::setMaxElements($limit);
            [$outcome, $notices] = self::collectAllNotices(static function () use ($der): string {
                try {
                    return Certificate::fromDER($der)
                        ->tbsCertificate()
                        ->subjectPublicKeyInfo()
                        ->algorithmIdentifier()::class;
                } catch (TooManyElementsException) {
                    return TooManyElementsException::class;
                }
            });
            static::assertSame([], $notices);
            $outcomes[$outcome] = true;
        }

        static::assertSame(
            [TooManyElementsException::class, RSASSAPSSAlgorithmIdentifier::class],
            array_keys($outcomes)
        );
    }

    /**
     * The certificates, requests and attribute certificates of the tests decode within a few hundred elements each.
     */
    #[Test]
    public function ordinaryInputsAreWellWithinAFewHundredElements(): void
    {
        Element::setMaxElements(1000);
        $decoded = 0;
        foreach (['cacert.pem', 'certs/acme-rsa.pem', 'certs/acme-ecdsa.pem', 'certs/acme-interm-rsa.pem'] as $file) {
            foreach (PEMBundle::fromFile(TEST_ASSETS_DIR . '/' . $file)->all() as $pem) {
                Certificate::fromPEM($pem);
                ++$decoded;
            }
        }
        CertificationRequest::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.csr'));
        AttributeCertificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem'));

        static::assertGreaterThan(100, $decoded);
    }

    /**
     * @template T
     *
     * @param callable(): T $decode
     *
     * @return array{T, list<string>}
     */
    private static function collectNotices(callable $decode): array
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

        return [
            $result,
            array_values(array_filter($notices, static fn (string $notice): bool => str_contains($notice, 'elements'))),
        ];
    }

    /**
     * @param callable(): string $decode
     *
     * @return array{string, list<string>}
     */
    private static function collectAllNotices(callable $decode): array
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

    private static function fromPEM(string $der): Certificate
    {
        return Certificate::fromPEM(PEM::fromString(
            "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n"
        ));
    }

    /**
     * `otherName [0] { 1.2.3.4, [0] EXPLICIT SEQUENCE { 80 00, ... } }`, as a GeneralName.
     */
    private static function otherName(int $size): string
    {
        $value = self::tlv(0xA0, self::tlv(0x30, str_repeat("\x80\x00", $size)));
        return self::tlv(0xA0, "\x06\x03\x2a\x03\x04" . $value);
    }

    private static function subjectAltName(string $generalNames): string
    {
        return self::tlv(0x30, "\x06\x03\x55\x1d\x11" . self::tlv(0x04, self::tlv(0x30, $generalNames)));
    }

    /**
     * A version 3 certificate with the given extensions, signed by no one: decoding does not check the signature.
     */
    private static function certificate(string $extensions, ?string $subject = null): string
    {
        $validity = self::tlv(0x30, self::tlv(0x17, '250101000000Z') . self::tlv(0x17, '350101000000Z'));
        $tbs = self::tlv(
            0x30,
            "\xa0\x03\x02\x01\x02\x02\x01\x01" . self::algorithm() . self::distinguishedName() . $validity
            . ($subject ?? self::distinguishedName()) . self::publicKeyInfo()
            . self::tlv(0xA3, self::tlv(0x30, $extensions))
        );
        return self::tlv(0x30, $tbs . self::algorithm() . self::tlv(0x03, "\x00" . str_repeat("\x01", 256)));
    }

    /**
     * A request whose attributes hold one extension request with the given number of values, each of the given
     * extensions.
     */
    private static function request(string $subject, string $extensions, int $values): string
    {
        $attribute = self::tlv(
            0x30,
            "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e"
            . self::tlv(0x31, str_repeat(self::tlv(0x30, $extensions), $values))
        );
        $info = self::tlv(0x30, "\x02\x01\x00" . $subject . self::publicKeyInfo() . self::tlv(0xA0, $attribute));
        return self::tlv(0x30, $info . self::algorithm() . self::tlv(0x03, "\x00" . str_repeat("\x01", 256)));
    }

    /**
     * The attribute certificate of the tests with the given extensions, and one more attribute holding a SEQUENCE of
     * the given number of NULL.
     */
    private static function attributeCertificate(int $nulls, string $extensions): string
    {
        $ac = Sequence::fromDER(PEM::fromFile(TEST_ASSETS_DIR . '/ac/acme-ac.pem')->data());
        $info = $ac->at(0)
            ->asSequence();
        $attribute = Sequence::fromDER(self::tlv(
            0x30,
            "\x06\x03\x2a\x03\x04" . self::tlv(0x31, self::tlv(0x30, str_repeat("\x05\x00", $nulls)))
        ));
        $info = $info->withReplaced(6, $info->at(6)->asSequence()->withAppended($attribute));
        $extensions = Sequence::fromDER(self::tlv(0x30, $extensions));
        $info = count($info) > 7 ? $info->withReplaced(count($info) - 1, $extensions) : $info->withAppended(
            $extensions
        );
        return $ac->withReplaced(0, $info)
            ->toDER();
    }

    /**
     * A name of the given number of organizational units.
     */
    private static function largeName(int $units): string
    {
        return self::tlv(
            0x30,
            str_repeat(self::tlv(0x31, self::tlv(0x30, "\x06\x03\x55\x04\x0b" . self::tlv(0x0C, 'x'))), $units)
        );
    }

    private static function algorithm(): string
    {
        return "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
    }

    private static function distinguishedName(): string
    {
        return self::tlv(0x30, self::tlv(0x31, self::tlv(0x30, "\x06\x03\x55\x04\x03" . self::tlv(0x0C, 'x'))));
    }

    private static function publicKeyInfo(): string
    {
        return Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'))
            ->tbsCertificate()
            ->subjectPublicKeyInfo()
            ->toASN1()
            ->toDER();
    }

    private static function tlv(int $tag, string $content): string
    {
        $length = mb_strlen($content, '8bit');
        if ($length < 0x80) {
            return chr($tag) . chr($length) . $content;
        }
        $octets = '';
        for (; $length > 0; $length >>= 8) {
            $octets = chr($length & 0xFF) . $octets;
        }
        return chr($tag) . chr(0x80 | mb_strlen($octets, '8bit')) . $octets . $content;
    }
}
