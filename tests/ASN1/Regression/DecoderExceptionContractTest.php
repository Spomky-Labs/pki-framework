<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\ASN1\Regression;

use Brick\Math\BigInteger;
use function chr;
use Exception;
use Iterator;
use function json_encode;
use OutOfBoundsException;
use const PHP_INT_MAX;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClassConstant;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Exception\DecodeException;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifierFactory;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\ECPublicKeyAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKey;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use function sprintf;
use Throwable;
use UnexpectedValueException;

/**
 * fromDER() must only ever throw DecodeException on malformed input.
 *
 * A TypeError in particular derives from Error, not Exception, so it escapes the catch (Exception) that callers
 * commonly wrap decoding in, and takes the process down instead of producing an error response.
 *
 * @internal
 */
final class DecoderExceptionContractTest extends TestCase
{
    /**
     * @return Iterator<string, array{string}>
     */
    public static function malformedInputProvider(): Iterator
    {
        yield 'long form length beyond PHP_INT_MAX' => ["\x30\x88\xff\xff\xff\xff\xff\xff\xff\xff"];
        yield 'long form length beyond data' => ["\x30\x84\x7f\xff\xff\xff"];
        yield 'constructed octet string holding an integer' => ["\x24\x03\x02\x01\x05"];
        yield 'constructed octet string, indefinite length' => ["\x24\x80\x02\x01\x05\x00\x00"];
        yield 'constructed octet string holding another string type' => ["\x24\x03\x0c\x01\x41"];
        yield 'zero length integer' => ["\x02\x00"];
        yield 'zero length integer nested' => ["\x30\x02\x02\x00"];
        yield 'zero length enumerated' => ["\x0a\x00"];
        yield 'indefinite length octet string' => ["\x04\x80\x00\x00"];
        yield 'indefinite length integer' => ["\x02\x80\x00\x00"];
        yield 'indefinite length object identifier' => ["\x06\x80\x00\x00"];
        yield 'indefinite length bit string' => ["\x03\x80\x00\x00"];
        yield 'indefinite length utc time' => ["\x17\x80\x00\x00"];
    }

    #[Test]
    #[DataProvider('malformedInputProvider')]
    public function malformedInputThrowsDecodeException(string $der): void
    {
        $this->expectException(DecodeException::class);
        Element::fromDER($der);
    }

    #[Test]
    #[DataProvider('malformedInputProvider')]
    public function malformedInputIsCatchableAsException(string $der): void
    {
        try {
            Element::fromDER($der);
            static::fail('Expected the decoder to reject this input.');
        } catch (Exception $e) {
            static::assertInstanceOf(DecodeException::class, $e);
        } catch (Throwable $e) {
            static::fail(sprintf('%s escaped catch (Exception): %s', $e::class, $e->getMessage()));
        }
    }

    #[Test]
    public function certificateEntryPointOnlyThrowsCatchableExceptions(): void
    {
        // A mutation corpus derived from a valid certificate must never take the process down or raise
        // an Error rather than an Exception.
        $escaped = [];
        foreach (self::mutations() as $mutated) {
            try {
                Certificate::fromDER($mutated);
            } catch (Exception) {
                // expected: every decoding failure is an Exception
            } catch (Throwable $e) {
                $escaped[$e::class] = ($escaped[$e::class] ?? 0) + 1;
            }
        }

        static::assertSame([], $escaped, 'Errors escaped catch (Exception): ' . json_encode($escaped));
    }

    #[Test]
    public function certificateEntryPointStaysWithinItsExceptionContract(): void
    {
        // Beyond being catchable, a decoding failure must be one of the types callers are told to expect.
        // OutOfBoundsException is tolerated: Structure::at() raises it when an X.501 structure is too short,
        // which is a shape check in the X.501 layer rather than an ASN.1 decoding failure.
        $allowed = [DecodeException::class, UnexpectedValueException::class, OutOfBoundsException::class];

        $offContract = [];
        foreach (self::mutations() as $mutated) {
            try {
                Certificate::fromDER($mutated);
            } catch (Throwable $e) {
                foreach ($allowed as $class) {
                    if ($e instanceof $class) {
                        continue 2;
                    }
                }
                $offContract[$e::class] = ($offContract[$e::class] ?? 0) + 1;
            }
        }

        static::assertSame([], $offContract, 'Off-contract exceptions: ' . json_encode($offContract));
    }

    #[Test]
    public function certificateVersionBeyondIntRangeIsReported(): void
    {
        // The version is read as an int; a version that does not fit used to let brick/math's
        // IntegerOverflowException out of Certificate::fromDER().
        $tbs = Sequence::create(
            ExplicitlyTaggedType::create(0, Integer::create(BigInteger::of(PHP_INT_MAX)->plus(1))),
            Integer::create(1)
        );

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Unsupported certificate version');
        TBSCertificate::fromASN1($tbs);
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function offContractInputProvider(): Iterator
    {
        // Identifier::intTag() called BigInt::toInt() with no guard, the mirror image of the guard
        // Length::intLength() already had, so 15 bytes reached every X.509 entry point.
        yield 'tag number beyond PHP_INT_MAX' => ["\x30\x0d\x1f\x81\x81\x81\x81\x81\x81\x81\x81\x81\x81\x00\x00"];
        // an universal tag this library does not implement used to raise an UnexpectedValueException
        yield 'EXTERNAL, not implemented' => ["\x08\x01\x00"];
        yield 'EMBEDDED PDV, not implemented' => ["\x0b\x01\x00"];
        yield 'universal tag 14, not implemented' => ["\x0e\x01\x00"];
        yield 'universal tag 15, not implemented' => ["\x0f\x01\x00"];
        // Real raised an UnexpectedValueException on a bad decimal payload, and reached
        // BigInt::fromSignedOctets('') on a binary REAL whose long form exponent length octet is zero
        yield 'decimal REAL with a bad payload' => ["\x09\x02\x01\x41"];
        yield 'binary REAL with a zero exponent length octet' => ["\x09\x02\x83\x00"];
    }

    #[Test]
    #[DataProvider('offContractInputProvider')]
    public function inputThatUsedToEscapeTheContractIsADecodeException(string $der): void
    {
        $this->expectException(DecodeException::class);
        Element::fromDER($der);
    }

    #[Test]
    public function everyUniversalTagStaysWithinTheContract(): void
    {
        // A sweep over every universal tag with a short payload: none of them may raise anything but a
        // DecodeException, whether the tag is implemented or not.
        $offContract = [];
        for ($tag = 0; $tag <= 0x1E; ++$tag) {
            foreach ([chr($tag), chr($tag | 0x20)] as $identifier) {
                foreach (["\x00", "\x01\x41", "\x02\x41\x42"] as $payload) {
                    try {
                        Element::fromDER($identifier . $payload);
                    } catch (DecodeException) {
                        // expected
                    } catch (Throwable $e) {
                        $offContract[sprintf('%02x %s', $tag, $e::class)] = $e->getMessage();
                    }
                }
            }
        }

        static::assertSame([], $offContract, 'Off-contract exceptions: ' . json_encode($offContract));
    }

    #[Test]
    public function anExtensionFieldBeyondIntRangeIsReported(): void
    {
        // TBSCertificate guards the version field with exactly this reasoning; the same intNumber() call was
        // unguarded on the extension fields, so a 1 KB certificate was enough.
        $ext = Sequence::create(
            ObjectIdentifier::create(Extension::OID_BASIC_CONSTRAINTS),
            OctetString::create(
                Sequence::create(Boolean::create(true), Integer::create('99999999999999999999999999'))->toDER()
            )
        );

        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('is too large');
        Extension::fromASN1($ext)->pathLen();
    }

    #[Test]
    public function aTruncatedExtensionIsReported(): void
    {
        // Extension::fromASN1() called Structure::at() with no arity check, so a one element SEQUENCE raised an
        // OutOfBoundsException.
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('must have 2 or 3 elements');
        Extension::fromASN1(Sequence::create(ObjectIdentifier::create(Extension::OID_BASIC_CONSTRAINTS)));
    }

    #[Test]
    public function aShippedRequestWithAnEmptyAttributeValueSetParses(): void
    {
        // The project's own asset, which OpenSSL parses without complaint, reached
        // Attribute::fromAttributeValues() and raised a LogicException.
        $csr = CertificationRequest::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ecdsa.csr'));

        static::assertTrue($csr->verify());
    }

    #[Test]
    public function everyRegisteredAlgorithmIdentifierStaysWithinTheContract(): void
    {
        // Every algorithm identifier the factory knows, with parameters of every common shape, where a peer puts
        // one: the subjectPublicKeyInfo, and both signature algorithm fields of a certificate. A negative RC2
        // version used to escape as a TypeError.
        $oids = array_keys(
            (new ReflectionClassConstant(AlgorithmIdentifierFactory::class, 'MAP_OID_TO_CLASS'))->getValue()
        );
        $certificate = Sequence::fromDER(
            Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'))->toDER()
        );
        $tbs = $certificate->at(0)
            ->asSequence();

        $offContract = [];
        foreach ($oids as $oid) {
            foreach (self::parameterShapes() as $shape => $params) {
                $algo = $params === null
                    ? Sequence::create(ObjectIdentifier::create($oid))
                    : Sequence::create(ObjectIdentifier::create($oid), $params);
                $inKey = $certificate->withReplaced(
                    0,
                    $tbs->withReplaced(6, Sequence::create($algo, BitString::create(str_repeat("\x04", 65))))
                );
                $inSignature = $certificate->withReplaced(0, $tbs->withReplaced(2, $algo))
                    ->withReplaced(1, $algo);
                foreach ([
                    'subjectPublicKeyInfo' => $inKey,
                    'signatureAlgorithm' => $inSignature,
                ] as $field => $der) {
                    $escaped = self::offContract(static fn (): Certificate => Certificate::fromDER($der->toDER()));
                    if ($escaped !== null) {
                        $offContract[sprintf('%s %s in %s', $oid, $shape, $field)] = $escaped;
                    }
                }
            }
        }

        static::assertSame([], $offContract, 'Off-contract exceptions: ' . json_encode($offContract));
    }

    #[Test]
    public function signatureValuesAndPublicKeysStayWithinTheContract(): void
    {
        // A signature value of the wrong length and a public key that is not one used to raise the
        // InvalidArgumentException their constructors use for a bad argument.
        $certificate = Sequence::fromDER(
            Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-rsa.pem'))->toDER()
        );
        $tbs = $certificate->at(0)
            ->asSequence();
        $values = [
            'empty' => '',
            'one octet' => "\x00",
            '63 octets' => str_repeat("\x04", 63),
            '65 octets' => str_repeat("\x04", 65),
            '113 octets' => str_repeat("\x04", 113),
            '115 octets' => str_repeat("\x30", 115),
        ];

        $offContract = [];
        foreach ([
            AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION,
            AlgorithmIdentifier::OID_ECDSA_WITH_SHA256,
            AlgorithmIdentifier::OID_ED25519,
            AlgorithmIdentifier::OID_ED448,
        ] as $oid) {
            $algo = AlgorithmIdentifier::fromASN1(Sequence::create(ObjectIdentifier::create($oid)))->toASN1();
            foreach ($values as $name => $value) {
                $der = $certificate->withReplaced(0, $tbs->withReplaced(2, $algo))
                    ->withReplaced(1, $algo)
                    ->withReplaced(2, BitString::create($value))
                    ->toDER();
                $escaped = self::offContract(static fn (): Certificate => Certificate::fromDER($der));
                if ($escaped !== null) {
                    $offContract[sprintf('signature %s, %s', $oid, $name)] = $escaped;
                }
            }
        }
        foreach ([
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_RSA_ENCRYPTION), NullType::create()),
            ECPublicKeyAlgorithmIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1)->toASN1(),
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_ED25519)),
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_ED448)),
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_X25519)),
            Sequence::create(ObjectIdentifier::create(AlgorithmIdentifier::OID_X448)),
        ] as $algo) {
            foreach ($values as $name => $value) {
                $der = $certificate->withReplaced(
                    0,
                    $tbs->withReplaced(6, Sequence::create($algo, BitString::create($value)))
                )->toDER();
                $escaped = self::offContract(
                    static fn (): PublicKey => Certificate::fromDER($der)->tbsCertificate()
                        ->subjectPublicKeyInfo()
                        ->publicKey()
                );
                if ($escaped !== null) {
                    $offContract[sprintf('public key %s, %s', $algo->at(0)->asObjectIdentifier()->oid(), $name)]
                        = $escaped;
                }
            }
        }

        static::assertSame([], $offContract, 'Off-contract exceptions: ' . json_encode($offContract));
    }

    /**
     * Parameter shapes for an algorithm identifier, null meaning that the parameters are absent.
     *
     * @return iterable<string, null|Element>
     */
    private static function parameterShapes(): iterable
    {
        $eight = str_repeat("\0", 8);
        yield 'absent' => null;
        yield 'NULL' => NullType::create();
        yield 'empty SEQUENCE' => Sequence::create();
        yield 'SEQUENCE { NULL }' => Sequence::create(NullType::create());
        yield 'SEQUENCE { INTEGER -1, OCTET STRING (8) }' => Sequence::create(
            Integer::create(-1),
            OctetString::create($eight)
        );
        yield 'SEQUENCE { INTEGER 0, OCTET STRING (8) }' => Sequence::create(
            Integer::create(0),
            OctetString::create($eight)
        );
        yield 'SEQUENCE { INTEGER 2^70, OCTET STRING (8) }' => Sequence::create(
            Integer::create('1180591620717411303424'),
            OctetString::create($eight)
        );
        yield 'SEQUENCE { INTEGER -1 }' => Sequence::create(Integer::create(-1));
        yield 'SEQUENCE { OCTET STRING (8) }' => Sequence::create(OctetString::create($eight));
        yield 'SEQUENCE { OCTET STRING (0) }' => Sequence::create(OctetString::create(''));
        yield 'SEQUENCE { INTEGER -1, OCTET STRING (0) }' => Sequence::create(
            Integer::create(-1),
            OctetString::create('')
        );
        yield 'SEQUENCE { SEQUENCE {} }' => Sequence::create(Sequence::create());
        yield 'SEQUENCE { OID }' => Sequence::create(
            ObjectIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1)
        );
        yield 'OCTET STRING (8)' => OctetString::create($eight);
        yield 'OCTET STRING (16)' => OctetString::create(str_repeat("\0", 16));
        yield 'OCTET STRING (0)' => OctetString::create('');
        yield 'INTEGER -1' => Integer::create(-1);
        yield 'INTEGER 0' => Integer::create(0);
        yield 'INTEGER 2^70' => Integer::create('1180591620717411303424');
        yield 'OID of a curve' => ObjectIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1);
        yield 'OID unknown' => ObjectIdentifier::create('1.3.6.1.4.1.99999');
        yield 'BOOLEAN' => Boolean::create(true);
        yield 'UTF8String' => UTF8String::create('x');
        yield 'BIT STRING' => BitString::create('');
        yield '[0] NULL' => ExplicitlyTaggedType::create(0, NullType::create());
    }

    /**
     * Run a decoding and describe what it threw when that is outside the contract of Certificate::fromDER().
     *
     * @param callable(): mixed $decode
     */
    private static function offContract(callable $decode): ?string
    {
        try {
            $decode();
        } catch (DecodeException|UnexpectedValueException|OutOfBoundsException) {
            return null;
        } catch (Throwable $e) {
            return $e::class . ': ' . $e->getMessage();
        }

        return null;
    }

    /**
     * A deterministic mutation corpus derived from a valid certificate.
     *
     * @return iterable<string>
     */
    private static function mutations(): iterable
    {
        $der = Certificate::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/acme-ca.pem'))->toDER();

        mt_srand(1337);
        for ($i = 0; $i < 2000; ++$i) {
            $mutated = $der;
            for ($m = 0, $n = mt_rand(1, 4); $m < $n; ++$m) {
                $pos = mt_rand(0, mb_strlen($mutated, '8bit') - 1);
                $mutated[$pos] = chr(mt_rand(0, 255));
            }
            yield $mutated;
        }
    }
}
