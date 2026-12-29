<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use Brick\Math\BigInteger;
use Brick\Math\Exception\NegativeNumberException;
use Closure;
use const E_USER_DEPRECATED;
use function in_array;
use InvalidArgumentException;
use Iterator;
use const OPENSSL_KEYTYPE_EC;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RangeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\ECPublicKeyAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use function sprintf;
use function strlen;
use Throwable;
use UnexpectedValueException;

/**
 * A point on a curve whose field takes n bytes is 1 + 2n bytes uncompressed and 1 + n bytes compressed, but
 * ECPublicKey took any length, and curvePointOctets() split whatever followed 0x04 in two halves, dropping the last
 * byte of an odd rest. Several encodings gave the same coordinates, and coordinates were reported for keys OpenSSL
 * refuses. Such a point is still accepted as it is, with a deprecation notice, and will be refused in 2.0.0. A curve
 * whose size the library does not know is not checked.
 *
 * @internal
 */
final class ECPublicKeyPointLengthTest extends TestCase
{
    private const P256 = ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1;

    /**
     * The curves fromCoordinates() padded on before 1.7.0.
     */
    private const CURVES_SIZED_BEFORE_1_7_0 = [
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME192V1,
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME192V2,
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME192V3,
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME239V1,
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME239V2,
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME239V3,
        ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP112R1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP112R2,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP128R1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP128R2,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP160K1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP160R1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP160R2,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP192K1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP224K1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP224R1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP256K1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP384R1,
        ECPublicKeyAlgorithmIdentifier::CURVE_SECP521R1,
    ];

    /**
     * @return Iterator<string, array{string, string, int}>
     */
    public static function wrongLengthProvider(): Iterator
    {
        $point = self::genuinePoint();
        yield 'trailing byte' => [$point . "\x00", 'uncompressed', 65];
        yield 'missing byte' => [mb_substr($point, 0, -1, '8bit'), 'uncompressed', 65];
        yield 'P-384 sized point' => ["\x04" . str_repeat("\xAB", 96), 'uncompressed', 65];
        yield 'compressed length after 0x04' => [mb_substr($point, 0, 33, '8bit'), 'uncompressed', 65];
        yield '0x04 alone' => ["\x04", 'uncompressed', 65];
        yield 'compressed, one byte too many' => ["\x02" . mb_substr($point, 1, 33, '8bit'), 'compressed', 33];
        yield 'compressed, one byte short' => ["\x03" . mb_substr($point, 1, 31, '8bit'), 'compressed', 33];
    }

    #[Test]
    #[DataProvider('wrongLengthProvider')]
    public function aPointOfAnotherLengthOnAKnownCurveIsDeprecatedOnEveryPath(
        string $point,
        string $form,
        int $expected
    ): void {
        foreach (self::paths() as $path => $build) {
            [$key, $notices] = self::collect(static fn () => $build($point, self::P256));

            static::assertInstanceOf(ECPublicKey::class, $key, $path);
            static::assertSame($point, $key->ECPoint(), $path);
            static::assertSame(
                [self::lengthNotice(strlen($point), $form, self::P256, $expected)],
                $notices,
                $path
            );
        }
    }

    #[Test]
    public function aGenuinePointIsSilentOnEveryPath(): void
    {
        $point = self::genuinePoint();
        foreach ([$point, "\x02" . mb_substr($point, 1, 32, '8bit')] as $encoding) {
            foreach (self::paths() as $path => $build) {
                [$key, $notices] = self::collect(static fn () => $build($encoding, self::P256));

                static::assertSame($encoding, $key->ECPoint(), $path);
                static::assertSame([], $notices, $path);
            }
        }
    }

    #[Test]
    public function aTrailingByteStillGivesTheCoordinatesOfTheGenuineKey(): void
    {
        $genuine = ECPublicKey::create(self::genuinePoint(), self::P256);
        [$key] = self::collect(static fn (): ECPublicKey => ECPublicKey::create(self::genuinePoint() . "\x00", self::P256));

        [$octets, $octetNotices] = self::collect(static fn () => $key->curvePointOctets());
        [$numbers, $numberNotices] = self::collect(static fn () => $key->curvePoint());

        static::assertSame($genuine->curvePointOctets(), $octets);
        static::assertSame($genuine->curvePoint(), $numbers);
        static::assertSame([self::readingNotice(66)], $octetNotices);
        static::assertSame([self::readingNotice(66)], $numberNotices);
    }

    #[Test]
    public function aMissingByteStillGivesShorterCoordinates(): void
    {
        $point = mb_substr(self::genuinePoint(), 0, -1, '8bit');
        [$key] = self::collect(static fn (): ECPublicKey => ECPublicKey::create($point, self::P256));

        [$octets, $notices] = self::collect(static fn () => $key->curvePointOctets());

        static::assertSame([mb_substr($point, 1, 31, '8bit'), mb_substr($point, 32, 31, '8bit')], $octets);
        static::assertSame([self::readingNotice(64)], $notices);
    }

    #[Test]
    public function anEvenRestIsSplitInTwoSilently(): void
    {
        $point = "\x04" . str_repeat("\xAB", 48) . str_repeat("\xCD", 48);
        [$key] = self::collect(static fn (): ECPublicKey => ECPublicKey::create($point, self::P256));

        [$octets, $notices] = self::collect(static fn () => $key->curvePointOctets());

        static::assertSame([str_repeat("\xAB", 48), str_repeat("\xCD", 48)], $octets);
        static::assertSame([], $notices);
    }

    /**
     * Without a size to compare with, the point is not checked; an odd rest is still read with a notice.
     */
    #[Test]
    public function aCurveOfUnknownSizeIsNotChecked(): void
    {
        $point = self::genuinePoint() . "\x00";
        foreach (self::paths() as $path => $build) {
            [$key, $notices] = self::collect(static fn () => $build($point, '1.2.3.4'));

            static::assertSame($point, $key->ECPoint(), $path);
            static::assertSame([], $notices, $path);
        }
        [$key, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::create($point));
        static::assertSame([], $notices);

        [$octets, $notices] = self::collect(static fn () => $key->curvePointOctets());
        static::assertSame(ECPublicKey::create(self::genuinePoint())->curvePointOctets(), $octets);
        static::assertSame([self::readingNotice(66)], $notices);
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function refusedPrefixProvider(): Iterator
    {
        yield 'point at infinity' => ["\x00"];
        yield 'point at infinity with coordinates' => ["\x00" . str_repeat("\x01", 64)];
        yield 'hybrid form' => ["\x06" . str_repeat("\x01", 64)];
    }

    #[Test]
    #[DataProvider('refusedPrefixProvider')]
    public function aRefusedPrefixIsStillRefusedWithoutANotice(string $point): void
    {
        foreach (self::paths() as $path => $build) {
            [$outcome, $notices] = self::collect(static function () use ($build, $point): string {
                try {
                    $build($point, self::P256);
                    return 'accepted';
                } catch (InvalidArgumentException|UnexpectedValueException $e) {
                    return sprintf('%s: %s', $e::class, $e->getMessage());
                }
            });

            static::assertSame(
                sprintf(
                    '%s: Invalid ECPoint.',
                    $path === 'create' ? InvalidArgumentException::class : UnexpectedValueException::class
                ),
                $outcome,
                $path
            );
            static::assertSame([], $notices, $path);
        }
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function unnamedCurveProvider(): Iterator
    {
        $point = BitString::create(self::genuinePoint() . "\x00");
        $ecPublicKey = ObjectIdentifier::create(AlgorithmIdentifier::OID_EC_PUBLIC_KEY);
        yield 'specifiedCurve' => [
            Sequence::create(Sequence::create($ecPublicKey, Sequence::create(Integer::create(1))), $point)->toDER(),
        ];
        yield 'implicitCurve' => [Sequence::create(Sequence::create($ecPublicKey, NullType::create()), $point)->toDER()];
    }

    #[Test]
    #[DataProvider('unnamedCurveProvider')]
    public function curveParametersOtherThanANameAreStillRefusedWithoutANotice(string $der): void
    {
        $pem = PEM::create(PEM::TYPE_PUBLIC_KEY, $der);
        foreach ([
            static fn () => PublicKey::fromPEM($pem),
            static fn (): ECPublicKey => ECPublicKey::fromPEM($pem),
        ] as $decode) {
            [$outcome, $notices] = self::collect(static function () use ($decode): string {
                try {
                    $decode();
                    return 'accepted';
                } catch (UnexpectedValueException $e) {
                    return $e->getMessage();
                }
            });

            static::assertStringStartsWith('OBJECT IDENTIFIER expected', $outcome);
            static::assertSame([], $notices);
        }
        $privateKey = Sequence::create(
            Integer::create(1),
            OctetString::create(str_repeat("\x01", 32)),
            ExplicitlyTaggedType::create(0, Sequence::create(Integer::create(1))),
            ExplicitlyTaggedType::create(1, BitString::create(self::genuinePoint() . "\x00"))
        )->toDER();
        $this->expectException(UnexpectedValueException::class);
        ECPrivateKey::fromDER($privateKey)->publicKey();
    }

    /**
     * Every curve the library has a size for, with the size each coordinate takes and the name OpenSSL gives it.
     *
     * @return Iterator<string, array{string, string, int}>
     */
    public static function knownCurveProvider(): Iterator
    {
        foreach ([
            ['prime192v1', '1.2.840.10045.3.1.1', 24],
            ['prime192v2', '1.2.840.10045.3.1.2', 24],
            ['prime192v3', '1.2.840.10045.3.1.3', 24],
            ['prime239v1', '1.2.840.10045.3.1.4', 30],
            ['prime239v2', '1.2.840.10045.3.1.5', 30],
            ['prime239v3', '1.2.840.10045.3.1.6', 30],
            ['prime256v1', '1.2.840.10045.3.1.7', 32],
            ['secp112r1', '1.3.132.0.6', 14],
            ['secp112r2', '1.3.132.0.7', 14],
            ['secp128r1', '1.3.132.0.28', 16],
            ['secp128r2', '1.3.132.0.29', 16],
            ['secp160k1', '1.3.132.0.9', 20],
            ['secp160r1', '1.3.132.0.8', 20],
            ['secp160r2', '1.3.132.0.30', 20],
            ['secp192k1', '1.3.132.0.31', 24],
            ['secp224k1', '1.3.132.0.32', 28],
            ['secp224r1', '1.3.132.0.33', 28],
            ['secp256k1', '1.3.132.0.10', 32],
            ['secp384r1', '1.3.132.0.34', 48],
            ['secp521r1', '1.3.132.0.35', 66],
            ['c2pnb163v1', '1.2.840.10045.3.0.1', 21],
            ['c2pnb163v2', '1.2.840.10045.3.0.2', 21],
            ['c2pnb163v3', '1.2.840.10045.3.0.3', 21],
            ['c2pnb176v1', '1.2.840.10045.3.0.4', 22],
            ['c2tnb191v1', '1.2.840.10045.3.0.5', 24],
            ['c2tnb191v2', '1.2.840.10045.3.0.6', 24],
            ['c2tnb191v3', '1.2.840.10045.3.0.7', 24],
            ['c2pnb208w1', '1.2.840.10045.3.0.10', 26],
            ['c2tnb239v1', '1.2.840.10045.3.0.11', 30],
            ['c2tnb239v2', '1.2.840.10045.3.0.12', 30],
            ['c2tnb239v3', '1.2.840.10045.3.0.13', 30],
            ['c2pnb272w1', '1.2.840.10045.3.0.16', 34],
            ['c2pnb304w1', '1.2.840.10045.3.0.17', 38],
            ['c2tnb359v1', '1.2.840.10045.3.0.18', 45],
            ['c2pnb368w1', '1.2.840.10045.3.0.19', 46],
            ['c2tnb431r1', '1.2.840.10045.3.0.20', 54],
            ['sect113r1', '1.3.132.0.4', 15],
            ['sect113r2', '1.3.132.0.5', 15],
            ['sect131r1', '1.3.132.0.22', 17],
            ['sect131r2', '1.3.132.0.23', 17],
            ['sect163k1', '1.3.132.0.1', 21],
            ['sect163r1', '1.3.132.0.2', 21],
            ['sect163r2', '1.3.132.0.15', 21],
            ['sect193r1', '1.3.132.0.24', 25],
            ['sect193r2', '1.3.132.0.25', 25],
            ['sect233k1', '1.3.132.0.26', 30],
            ['sect233r1', '1.3.132.0.27', 30],
            ['sect239k1', '1.3.132.0.3', 30],
            ['sect283k1', '1.3.132.0.16', 36],
            ['sect283r1', '1.3.132.0.17', 36],
            ['sect409k1', '1.3.132.0.36', 52],
            ['sect409r1', '1.3.132.0.37', 52],
            ['sect571k1', '1.3.132.0.38', 72],
            ['sect571r1', '1.3.132.0.39', 72],
            ['brainpoolP160r1', '1.3.36.3.3.2.8.1.1.1', 20],
            ['brainpoolP160t1', '1.3.36.3.3.2.8.1.1.2', 20],
            ['brainpoolP192r1', '1.3.36.3.3.2.8.1.1.3', 24],
            ['brainpoolP192t1', '1.3.36.3.3.2.8.1.1.4', 24],
            ['brainpoolP224r1', '1.3.36.3.3.2.8.1.1.5', 28],
            ['brainpoolP224t1', '1.3.36.3.3.2.8.1.1.6', 28],
            ['brainpoolP256r1', '1.3.36.3.3.2.8.1.1.7', 32],
            ['brainpoolP256t1', '1.3.36.3.3.2.8.1.1.8', 32],
            ['brainpoolP320r1', '1.3.36.3.3.2.8.1.1.9', 40],
            ['brainpoolP320t1', '1.3.36.3.3.2.8.1.1.10', 40],
            ['brainpoolP384r1', '1.3.36.3.3.2.8.1.1.11', 48],
            ['brainpoolP384t1', '1.3.36.3.3.2.8.1.1.12', 48],
            ['brainpoolP512r1', '1.3.36.3.3.2.8.1.1.13', 64],
            ['brainpoolP512t1', '1.3.36.3.3.2.8.1.1.14', 64],
            ['wap-wsg-idm-ecid-wtls1', '2.23.43.1.4.1', 15],
            ['wap-wsg-idm-ecid-wtls3', '2.23.43.1.4.3', 21],
            ['wap-wsg-idm-ecid-wtls4', '2.23.43.1.4.4', 15],
            ['wap-wsg-idm-ecid-wtls5', '2.23.43.1.4.5', 21],
            ['wap-wsg-idm-ecid-wtls6', '2.23.43.1.4.6', 14],
            ['wap-wsg-idm-ecid-wtls7', '2.23.43.1.4.7', 20],
            ['wap-wsg-idm-ecid-wtls8', '2.23.43.1.4.8', 14],
            ['wap-wsg-idm-ecid-wtls9', '2.23.43.1.4.9', 20],
            ['wap-wsg-idm-ecid-wtls10', '2.23.43.1.4.10', 30],
            ['wap-wsg-idm-ecid-wtls11', '2.23.43.1.4.11', 30],
            ['wap-wsg-idm-ecid-wtls12', '2.23.43.1.4.12', 28],
            ['SM2', '1.2.156.10197.1.301', 32],
        ] as [$name, $oid, $size]) {
            yield $name => [$name, $oid, $size];
        }
    }

    #[Test]
    public function everyCurveOfKnownSizeIsListed(): void
    {
        $listed = [];
        foreach (self::knownCurveProvider() as [, $oid]) {
            $listed[] = $oid;
        }
        $known = array_keys(ECPublicKeyAlgorithmIdentifier::MAP_CURVE_TO_SIZE);
        sort($listed);
        sort($known);

        static::assertSame($known, $listed);
    }

    #[Test]
    #[DataProvider('knownCurveProvider')]
    public function everyKnownCurveTakesItsFieldSize(string $name, string $oid, int $size): void
    {
        $x = str_repeat("\x01", $size);
        foreach (["\x04" . $x . $x, "\x02" . $x, "\x03" . $x] as $point) {
            [, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::create($point, $oid));
            static::assertSame([], $notices, $name);
        }
        foreach ([
            ["\x04" . $x . $x . "\x00", 'uncompressed', 1 + 2 * $size],
            ["\x04" . $x . mb_substr($x, 1, null, '8bit'), 'uncompressed', 1 + 2 * $size],
            ["\x02" . $x . "\x00", 'compressed', 1 + $size],
            ["\x03" . mb_substr($x, 1, null, '8bit'), 'compressed', 1 + $size],
        ] as [$point, $form, $expected]) {
            [, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::create($point, $oid));
            static::assertSame([self::lengthNotice(strlen($point), $form, $oid, $expected)], $notices, $name);
        }
    }

    /**
     * The sizes are the ones OpenSSL encodes, and a key it makes reads back silently on every path the library has,
     * including the point rebuilt from its coordinates.
     */
    #[Test]
    #[DataProvider('knownCurveProvider')]
    public function everyKnownCurveIsSizedAsOpenSSLEncodesIt(string $name, string $oid, int $size): void
    {
        if (! in_array($name, openssl_get_curve_names() ?: [], true)) {
            static::markTestSkipped(sprintf('OpenSSL does not know %s.', $name));
        }
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $name,
        ]);
        static::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        static::assertIsArray($details);
        static::assertTrue(openssl_pkey_export($key, $privatePem));
        static::assertSame($oid, $details['ec']['curve_oid']);

        [$public, $publicNotices] = self::collect(static fn () => PublicKey::fromPEM(PEM::fromString($details['key'])));
        static::assertInstanceOf(ECPublicKey::class, $public);
        [$derived, $derivedNotices] = self::collect(
            static fn () => PrivateKey::fromPEM(PEM::fromString($privatePem))->publicKey()
        );
        [$x, $y] = $public->curvePoint();
        [$rebuilt, $rebuiltNotices] = self::collect(static fn (): ECPublicKey => ECPublicKey::fromCoordinates($x, $y, $oid));

        static::assertSame(1 + 2 * $size, strlen($public->ECPoint()));
        static::assertSame($public->ECPoint(), $derived->ECPoint());
        static::assertSame($public->ECPoint(), $rebuilt->ECPoint());
        static::assertSame([], [...$publicNotices, ...$derivedNotices, ...$rebuiltNotices]);
    }

    #[Test]
    public function fromCoordinatesPadsToTheFieldSizeOfEveryKnownCurve(): void
    {
        foreach (self::knownCurveProvider() as $name => [, $oid, $size]) {
            [$key, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::fromCoordinates(1, 2, $oid));

            static::assertSame(1 + 2 * $size, strlen($key->ECPoint()), $name);
            static::assertSame([], $notices, $name);
        }
    }

    #[Test]
    public function fromCoordinatesWithAnotherSizeIsDeprecated(): void
    {
        [$key, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::fromCoordinates(1, 2, self::P256, 384));

        static::assertSame(97, strlen($key->ECPoint()));
        static::assertSame([self::lengthNotice(97, 'uncompressed', self::P256, 65)], $notices);
    }

    #[Test]
    public function fromCoordinatesRoundsTheGivenSizeUpToWholeBytes(): void
    {
        [$key, $notices] = self::collect(
            static fn (): ECPublicKey => ECPublicKey::fromCoordinates(1, 2, ECPublicKeyAlgorithmIdentifier::CURVE_SECP521R1, 521)
        );

        static::assertSame(133, strlen($key->ECPoint()));
        static::assertSame([], $notices);
    }

    /**
     * @return Iterator<string, array{string, string, int}>
     */
    public static function curveSizedSince170Provider(): Iterator
    {
        foreach (self::knownCurveProvider() as $name => [, $oid, $size]) {
            if (! in_array($oid, self::CURVES_SIZED_BEFORE_1_7_0, true)) {
                yield $name => [$name, $oid, $size];
            }
        }
    }

    /**
     * Before 1.7.0, fromCoordinates() did not pad on these curves, so a coordinate larger than the field gave an
     * unpadded point. It still does, and the point is deprecated.
     */
    #[Test]
    #[DataProvider('curveSizedSince170Provider')]
    public function fromCoordinatesStillKeepsALargerCoordinateUnpadded(string $name, string $oid, int $size): void
    {
        $large = "\x01" . str_repeat("\x00", $size);
        $largeNumber = (string) BigInteger::of(2)->power(8 * $size);
        foreach ([
            [$largeNumber, 2, "\x04" . $large . "\x02"],
            [1, $largeNumber, "\x04\x01" . $large],
            [$largeNumber, $largeNumber, "\x04" . $large . $large],
        ] as [$x, $y, $point]) {
            [$key, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::fromCoordinates($x, $y, $oid));

            static::assertSame(bin2hex($point), bin2hex($key->ECPoint()), $name);
            static::assertSame(
                [self::lengthNotice(strlen($point), 'uncompressed', $oid, 1 + 2 * $size)],
                $notices,
                $name
            );
        }
    }

    /**
     * When the other coordinate is as much shorter, the point has the length of the curve and only the coordinate
     * is reported.
     */
    #[Test]
    #[DataProvider('curveSizedSince170Provider')]
    public function fromCoordinatesReportsALargerCoordinateInAPointOfTheRightLength(
        string $name,
        string $oid,
        int $size
    ): void {
        $large = "\x01" . str_repeat("\x00", $size);
        $short = str_repeat("\xFF", $size - 1);
        [$key, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::fromCoordinates(
            (string) BigInteger::of(2)->power(8 * $size),
            (string) BigInteger::of(2)->power(8 * ($size - 1))->minus(1),
            $oid
        ));

        static::assertSame(bin2hex("\x04" . $large . $short), bin2hex($key->ECPoint()), $name);
        static::assertSame([self::coordinateNotice($size + 1, $oid, $size)], $notices, $name);
    }

    /**
     * @return Iterator<string, array{string, int|string, int|string, string, int}>
     */
    public static function largeCoordinateProvider(): Iterator
    {
        $tenToThe80 = '035f9dea3e1f6bdfef70cdd17b25efa418ca63a22764cec100000000000000000000';
        $twoToThe256 = '01' . str_repeat('00', 32);
        foreach ([
            'brainpoolP256r1' => ['1.3.36.3.3.2.8.1.1.7', 65],
            'sect163k1' => ['1.3.132.0.1', 43],
            'SM2' => ['1.2.156.10197.1.301', 65],
        ] as $name => [$oid, $expected]) {
            yield $name . ', 10^80 and 2' => [
                $oid,
                '1' . str_repeat('0', 80),
                2,
                '04' . $tenToThe80 . '02',
                $expected,
            ];
            yield $name . ', 2^256 and 1' => [
                $oid,
                (string) BigInteger::of(2)->power(256),
                1,
                '04' . $twoToThe256 . '01',
                $expected,
            ];
        }
    }

    #[Test]
    #[DataProvider('largeCoordinateProvider')]
    public function fromCoordinatesGivesTheSamePointAsBeforeForALargerCoordinate(
        string $oid,
        int|string $x,
        int|string $y,
        string $point,
        int $expected
    ): void {
        [$key, $notices] = self::collect(static fn (): ECPublicKey => ECPublicKey::fromCoordinates($x, $y, $oid));

        static::assertSame($point, bin2hex($key->ECPoint()));
        static::assertSame(
            [self::lengthNotice(strlen($key->ECPoint()), 'uncompressed', $oid, $expected)],
            $notices
        );
    }

    /**
     * The curves fromCoordinates() already padded on keep refusing a coordinate larger than their field.
     */
    #[Test]
    public function fromCoordinatesStillRefusesALargerCoordinateOnTheCurvesSizedBefore170(): void
    {
        foreach (self::knownCurveProvider() as $name => [, $oid, $size]) {
            if (! in_array($oid, self::CURVES_SIZED_BEFORE_1_7_0, true)) {
                continue;
            }
            [$outcome, $notices] = self::collect(static function () use ($oid, $size): string {
                try {
                    ECPublicKey::fromCoordinates((string) BigInteger::of(2)->power(8 * $size), 2, $oid);
                    return 'accepted';
                } catch (RangeException $e) {
                    return $e->getMessage();
                }
            });

            static::assertSame('Number is too large.', $outcome, $name);
            static::assertSame([], $notices, $name);
        }
    }

    /**
     * A coordinate that cannot be converted fails as before, even after a larger one.
     *
     * @return Iterator<string, array{int|string, int|string, class-string, class-string}>
     */
    public static function invalidCoordinateProvider(): Iterator
    {
        $large = (string) BigInteger::of(2)->power(256);
        yield 'negative x' => [-1, $large, NegativeNumberException::class, NegativeNumberException::class];
        yield 'larger x, negative y' => [$large, -1, NegativeNumberException::class, RangeException::class];
        yield 'larger x, y not a number' => [$large, 'abc', InvalidArgumentException::class, RangeException::class];
    }

    /**
     * @param class-string $sizedSince170 Exception on brainpoolP256r1
     * @param class-string $sizedBefore170 Exception on P-256
     */
    #[Test]
    #[DataProvider('invalidCoordinateProvider')]
    public function fromCoordinatesStillFailsOnAnInvalidCoordinate(
        int|string $x,
        int|string $y,
        string $sizedSince170,
        string $sizedBefore170
    ): void {
        foreach ([
            '1.3.36.3.3.2.8.1.1.7' => $sizedSince170,
            self::P256 => $sizedBefore170,
        ] as $oid => $exception) {
            [$outcome, $notices] = self::collect(static function () use ($x, $y, $oid): string {
                try {
                    ECPublicKey::fromCoordinates($x, $y, (string) $oid);
                    return 'accepted';
                } catch (Throwable $e) {
                    return $e::class;
                }
            });

            static::assertSame($exception, $outcome, (string) $oid);
            static::assertSame([], $notices, (string) $oid);
        }
    }

    /**
     * @return array<string, Closure(string, string): PublicKey>
     */
    private static function paths(): array
    {
        return [
            'create' => ECPublicKey::create(...),
            'PublicKeyInfo' => static fn (string $point, string $curve): PublicKey => self::publicKeyInfo(
                $point,
                $curve
            )->publicKey(),
            'ECPublicKey::fromPEM' => static fn (string $point, string $curve): PublicKey => ECPublicKey::fromPEM(
                self::publicKeyInfo($point, $curve)->toPEM()
            ),
            'PublicKey::fromPEM' => static fn (string $point, string $curve): PublicKey => PublicKey::fromPEM(
                self::publicKeyInfo($point, $curve)->toPEM()
            ),
            'ECPrivateKey' => static fn (string $point, string $curve): PublicKey => ECPrivateKey::fromDER(
                ECPrivateKey::create(str_repeat("\x01", 32), $curve, $point)->toDER()
            )->publicKey(),
        ];
    }

    private static function publicKeyInfo(string $point, string $curve): PublicKeyInfo
    {
        return PublicKeyInfo::create(ECPublicKeyAlgorithmIdentifier::create($curve), BitString::create($point));
    }

    private static function genuinePoint(): string
    {
        $key = PublicKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/ec/public_key.pem'));
        static::assertInstanceOf(ECPublicKey::class, $key);

        return $key->ECPoint();
    }

    /**
     * @return array{mixed, list<string>}
     */
    private static function collect(callable $call): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $call();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }

    private static function lengthNotice(int $length, string $form, string $curve, int $expected): string
    {
        return sprintf(
            'An EC point of %d bytes in %s form on curve %s is deprecated and will be refused in 2.0.0. This curve '
            . 'takes %d bytes in that form.',
            $length,
            $form,
            $curve,
            $expected
        );
    }

    private static function coordinateNotice(int $length, string $curve, int $expected): string
    {
        return sprintf(
            'A coordinate of %d bytes on curve %s is deprecated and will be refused in 2.0.0. This curve takes %d '
            . 'bytes per coordinate.',
            $length,
            $curve,
            $expected
        );
    }

    private static function readingNotice(int $length): string
    {
        return sprintf(
            'Reading the coordinates of an uncompressed EC point of %d bytes is deprecated and will be refused in '
            . '2.0.0. They cannot have the same length: the last byte is ignored.',
            $length
        );
    }
}
