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
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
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
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\UniqueIdentifier;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use function sprintf;
use UnexpectedValueException;

/**
 * The version field of a certificate takes the values 0, 1 and 2 only, it is left out for version 1, extensions
 * appear in version 3 only and unique identifiers in version 2 and 3 only. Any version that fits in an int was
 * accepted, along with an explicitly encoded version 1, extensions in version 1 and 2 and unique identifiers in
 * version 1. Such a certificate is still read as it is, with a deprecation notice naming what is wrong, and will be
 * refused in 2.0.0. Building one through withVersion() or sign() raises the same notices.
 *
 * @internal
 */
final class CertificateVersionFieldTest extends TestCase
{
    private const EXPLICIT_VERSION_1 = 'A version 1 certificate that encodes its version field is deprecated and will '
        . 'be refused in 2.0.0. The field must be left out for version 1.';

    private const UNIQUE_IDENTIFIERS = 'Unique identifiers in a version 1 certificate are deprecated and will be '
        . 'refused in 2.0.0. Only version 2 and 3 certificates may carry them.';

    /**
     * @return Iterator<string, array{null|int, bool, bool, bool, int, list<string>}>
     */
    public static function deprecatedProvider(): Iterator
    {
        yield 'version field 3, with extensions' => [3, false, false, true, 3, [self::versionNotice(3)]];
        yield 'version field 3, without extensions' => [3, false, false, false, 3, [self::versionNotice(3)]];
        yield 'version field -1, with extensions' => [-1, false, false, true, -1, [self::versionNotice(-1)]];
        yield 'version field -1, with a unique identifier' => [
            -1,
            false,
            true,
            false,
            -1,
            [self::versionNotice(-1)],
        ];
        yield 'version field 2^40' => [1 << 40, false, false, false, 1 << 40, [self::versionNotice(1 << 40)]];
        yield 'version 1 encoded explicitly' => [0, false, false, false, 0, [self::EXPLICIT_VERSION_1]];
        yield 'version 1 encoded explicitly, with extensions' => [
            0,
            false,
            false,
            true,
            0,
            [self::EXPLICIT_VERSION_1, self::extensionsNotice(1)],
        ];
        yield 'version 1 with extensions' => [null, false, false, true, 0, [self::extensionsNotice(1)]];
        yield 'version 2 with extensions' => [1, false, false, true, 1, [self::extensionsNotice(2)]];
        yield 'version 1 with an issuer unique identifier' => [null, true, false, false, 0, [self::UNIQUE_IDENTIFIERS]];
        yield 'version 1 with a subject unique identifier' => [
            null,
            false,
            true,
            false,
            0,
            [self::UNIQUE_IDENTIFIERS],
        ];
        yield 'version 1 with both unique identifiers and extensions' => [
            null,
            true,
            true,
            true,
            0,
            [self::extensionsNotice(1), self::UNIQUE_IDENTIFIERS],
        ];
    }

    #[Test]
    #[DataProvider('deprecatedProvider')]
    public function aCertificateOutsideItsVersionIsReadWithANotice(
        ?int $version,
        bool $issuerUniqueID,
        bool $subjectUniqueID,
        bool $extensions,
        int $readVersion,
        array $expectedNotices
    ): void {
        $der = self::certificate($version, $issuerUniqueID, $subjectUniqueID, $extensions);

        [$cert, $notices] = self::collect(static fn (): Certificate => Certificate::fromDER($der));

        $tbs = $cert->tbsCertificate();
        static::assertSame($readVersion, $tbs->version());
        static::assertSame($issuerUniqueID, $tbs->hasIssuerUniqueID());
        static::assertSame($subjectUniqueID, $tbs->hasSubjectUniqueID());
        static::assertSame($extensions, $tbs->extensions()->hasBasicConstraints());
        static::assertSame($expectedNotices, $notices);
    }

    #[Test]
    public function anEmptyExtensionsFieldInVersion1IsReadWithANotice(): void
    {
        $tbs = self::tbsCertificate(null, false, false, false);
        $der = self::signed($tbs->withAppended(ExplicitlyTaggedType::create(3, Sequence::create())));

        [$cert, $notices] = self::collect(static fn (): Certificate => Certificate::fromDER($der));

        static::assertSame(TBSCertificate::VERSION_1, $cert->tbsCertificate()->version());
        static::assertCount(0, $cert->tbsCertificate()->extensions());
        static::assertSame([self::extensionsNotice(1)], $notices);
    }

    /**
     * @return Iterator<string, array{null|int, bool, bool, bool, int}>
     */
    public static function conformingProvider(): Iterator
    {
        yield 'version 1' => [null, false, false, false, 0];
        yield 'version 2 with a subject unique identifier' => [1, false, true, false, 1];
        yield 'version 2 with both unique identifiers' => [1, true, true, false, 1];
        yield 'version 2 without unique identifiers' => [1, false, false, false, 1];
        yield 'version 3 without extensions' => [2, false, false, false, 2];
        yield 'version 3 with extensions' => [2, false, false, true, 2];
        yield 'version 3 with unique identifiers and extensions' => [2, true, true, true, 2];
    }

    #[Test]
    #[DataProvider('conformingProvider')]
    public function aConformingCertificateIsReadSilently(
        ?int $version,
        bool $issuerUniqueID,
        bool $subjectUniqueID,
        bool $extensions,
        int $readVersion
    ): void {
        $der = self::certificate($version, $issuerUniqueID, $subjectUniqueID, $extensions);

        [$cert, $notices] = self::collect(static fn (): Certificate => Certificate::fromDER($der));

        static::assertSame($readVersion, $cert->tbsCertificate()->version());
        static::assertSame([], $notices);
    }

    #[Test]
    public function aVersionBeyondAnIntIsStillRefused(): void
    {
        $tbs = self::tbsCertificate('1180591620717411303424', false, false, false);

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Unsupported certificate version');
        TBSCertificate::fromASN1($tbs);
    }

    /**
     * @return Iterator<string, array{int, list<string>}>
     */
    public static function withVersionProvider(): Iterator
    {
        yield 'version 1' => [TBSCertificate::VERSION_1, []];
        yield 'version 2' => [TBSCertificate::VERSION_2, []];
        yield 'version 3' => [TBSCertificate::VERSION_3, []];
        yield 'version field 3' => [3, [self::versionNotice(3)]];
        yield 'version field -1' => [-1, [self::versionNotice(-1)]];
    }

    #[Test]
    #[DataProvider('withVersionProvider')]
    public function settingAnUndefinedVersionRaisesANotice(int $version, array $expectedNotices): void
    {
        [$tbs, $notices] = self::collect(static fn (): TBSCertificate => self::base()->withVersion($version));

        static::assertSame($version, $tbs->version());
        static::assertSame($expectedNotices, $notices);
    }

    /**
     * @return Iterator<string, array{null|int, bool, bool, int, list<string>}>
     */
    public static function signProvider(): Iterator
    {
        yield 'version 1 with extensions' => [0, false, true, 0, [self::extensionsNotice(1)]];
        yield 'version 2 with extensions' => [1, false, true, 1, [self::extensionsNotice(2)]];
        yield 'version 1 with a unique identifier' => [0, true, false, 0, [self::UNIQUE_IDENTIFIERS]];
        yield 'version 1 with a unique identifier and extensions' => [
            0,
            true,
            true,
            0,
            [self::extensionsNotice(1), self::UNIQUE_IDENTIFIERS],
        ];
        yield 'version 1' => [0, false, false, 0, []];
        yield 'version 2 with a unique identifier' => [1, true, false, 1, []];
        yield 'version 3' => [2, false, false, 2, []];
        yield 'version left to sign(), with extensions' => [null, false, true, 2, []];
        yield 'version left to sign(), with a unique identifier' => [null, true, false, 1, []];
        yield 'version left to sign(), with both' => [null, true, true, 2, []];
    }

    #[Test]
    #[DataProvider('signProvider')]
    public function signingFieldsOutsideTheVersionSetRaisesANotice(
        ?int $version,
        bool $uniqueID,
        bool $extensions,
        int $signedVersion,
        array $expectedNotices
    ): void {
        $tbs = self::base();
        if ($version !== null) {
            $tbs = $tbs->withVersion($version);
        }
        if ($uniqueID) {
            $tbs = $tbs->withSubjectUniqueID(UniqueIdentifier::fromString('subject'));
        }
        if ($extensions) {
            $tbs = $tbs->withExtensions(Extensions::create(BasicConstraintsExtension::create(true, false)));
        }

        [$cert, $notices] = self::collect(
            static fn (): Certificate => $tbs->sign(SHA256WithRSAEncryptionAlgorithmIdentifier::create(), self::key())
        );

        static::assertSame($signedVersion, $cert->tbsCertificate()->version());
        static::assertSame($expectedNotices, $notices);
    }

    /**
     * Run the callable, collecting the deprecation notices it raises.
     *
     * @template T
     *
     * @param callable(): T $callable
     *
     * @return array{T, list<string>}
     */
    private static function collect(callable $callable): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $callable();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function versionNotice(int $version): string
    {
        return sprintf(
            'A certificate version field of %d is deprecated and will be refused in 2.0.0. Only 0, 1 and 2 are '
            . 'defined, for versions 1, 2 and 3.',
            $version
        );
    }

    private static function extensionsNotice(int $version): string
    {
        return sprintf(
            'Extensions in a version %d certificate are deprecated and will be refused in 2.0.0. Only version 3 '
            . 'certificates may carry extensions.',
            $version
        );
    }

    private static function key(): PrivateKeyInfo
    {
        return PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem'))->privateKeyInfo();
    }

    private static function base(): TBSCertificate
    {
        return TBSCertificate::create(
            Name::fromString('cn=a.example'),
            self::key()->publicKeyInfo(),
            Name::fromString('cn=a.example'),
            Validity::fromStrings('2024-01-01 12:00:00 UTC', '2034-01-01 12:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->withSignature(SHA256WithRSAEncryptionAlgorithmIdentifier::create());
    }

    /**
     * A tbsCertificate with the given fields, encoded as they are: a null version leaves the field out.
     */
    private static function tbsCertificate(
        null|int|string $version,
        bool $issuerUniqueID,
        bool $subjectUniqueID,
        bool $extensions
    ): Sequence {
        $elements = [];
        if ($version !== null) {
            $elements[] = ExplicitlyTaggedType::create(0, Integer::create($version));
        }
        foreach (self::base()->withVersion(TBSCertificate::VERSION_1)->toASN1()->elements() as $element) {
            $elements[] = $element->asElement();
        }
        if ($issuerUniqueID) {
            $elements[] = ImplicitlyTaggedType::create(1, UniqueIdentifier::fromString('issuer')->toASN1());
        }
        if ($subjectUniqueID) {
            $elements[] = ImplicitlyTaggedType::create(2, UniqueIdentifier::fromString('subject')->toASN1());
        }
        if ($extensions) {
            $elements[] = ExplicitlyTaggedType::create(
                3,
                Extensions::create(BasicConstraintsExtension::create(true, false))->toASN1()
            );
        }

        return Sequence::create(...$elements);
    }

    private static function certificate(
        ?int $version,
        bool $issuerUniqueID,
        bool $subjectUniqueID,
        bool $extensions
    ): string {
        return self::signed(self::tbsCertificate($version, $issuerUniqueID, $subjectUniqueID, $extensions));
    }

    /**
     * Sign over exactly the bytes given, so that only the fields chosen are at fault.
     */
    private static function signed(Element $tbs): string
    {
        $algorithm = SHA256WithRSAEncryptionAlgorithmIdentifier::create();
        $signature = Crypto::getDefault()->sign($tbs->toDER(), self::key(), $algorithm);

        return Sequence::create($tbs, $algorithm->toASN1(), $signature->bitString())->toDER();
    }
}
