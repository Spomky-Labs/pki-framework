<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Regression;

use function chr;
use DateTimeImmutable;
use const E_USER_DEPRECATED;
use Iterator;
use LogicException;
use function ord;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoBridge\Crypto\OpenSSLCrypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\CipherAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\HashAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\GenericAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA1AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA224AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Hash\SHA512AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\RSASSAPSSAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Signature\RSASignature;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertIssuer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttCertValidityPeriod;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attribute\RoleAttributeValue;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificateInfo;
use SpomkyLabs\Pki\X509\AttributeCertificate\Attributes;
use SpomkyLabs\Pki\X509\AttributeCertificate\Holder;
use SpomkyLabs\Pki\X509\AttributeCertificate\IssuerSerial;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\SignaturePolicy;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use function sprintf;
use function str_repeat;
use function strlen;
use function substr;
use UnexpectedValueException;

/**
 * OpenSSLCrypto had no mapping for id-RSASSA-PSS, and its parameters were read as a GenericAlgorithmIdentifier, which
 * names no signature algorithm: a certificate, a certification request or an attribute certificate signed with
 * RSASSA-PSS was refused when parsed. The parameters are now read, and the signature is checked against them, the
 * same way on every runtime.
 *
 * The signatures are made by the openssl command line tool, either on a structure it builds itself, or on one built
 * here, so that the parameters a structure declares can differ from those its signature was made with.
 *
 * @internal
 */
final class RSASSAPSSSignatureTest extends TestCase
{
    /**
     * `openssl req -x509 -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256`
     * on an rsaEncryption key (OpenSSL 3.5), checked with `openssl verify`.
     */
    private const CERTIFICATE_SHA256 = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDcjCCAiagAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUA
oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwHTEbMBkGA1UEAwwS
UlNBU1NBLVBTUyBTSEEtMjU2MCAXDTI2MTIwNjE2NTUyOFoYDzIxMjYxMTEyMTY1
NTI4WjAdMRswGQYDVQQDDBJSU0FTU0EtUFNTIFNIQS0yNTYwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQDb1AUt9xxQubqcyOretvM8h3TaRmAGrkBl17F3
ykwDN4lyT1fr8lH2fJvjpsxsYHc1Nwfpc/qaKCLgAGTKE/RDRydPLRqrDq78GU/7
9VTtafVCletyDQs3TizOqRD+jrl+9TVRJnlV8GJbUwWZfabjCg654bG9c8ipu7zH
3Mw9GgHJQfUHVCrq3HWM/OBy8LgDvjOhCa35JTg+mFi9fhLvEBZKeZbznibq0Fee
At4LzmQPIllzSV8HaUN3+Jg3wOXZssH0riM4mFJVMcnE5KnoFNVL+kgBC9bVZbQ7
dc29r54eR3e9QVtECMz9ZW44A4AMG35qBpP4kzO15k0vru6jAgMBAAGjUzBRMB0G
A1UdDgQWBBQfJXWmcGAy81PbZ2a/OP5tODUh2TAfBgNVHSMEGDAWgBQfJXWmcGAy
81PbZ2a/OP5tODUh2TAPBgNVHRMBAf8EBTADAQH/MEEGCSqGSIb3DQEBCjA0oA8w
DQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIB
IAOCAQEAlu+pH6v0WwE8D0N5gIFEmhL6tkys+FDTZETiY+Ycy7sufevnnglEFLWJ
azYbG7CIbuA13EO6z6+0xeaSZRwefLNVco4mxgWS9PExOZHMKUPyN8DXqYdEL8/U
bluBfk09Z3VdXsap4QIdTzN4WlQoTa+5Ky8kajnURDvV2N6yn/yyolgtHz6HPTVK
B9d+jwNvQGL0bosgftvmy2jcDdiLEGok/68xW5pSClkGcKXyByh3ynHYmmvb5dOR
bdjvMq3UZene7djMl5EnvIHiCvMaNJITiw4fScMg22syGLz6vR7XoqSZHDPQReUA
t6u/iKZT+Sh9oIbvdiFIOKRSg5X54Q==
-----END CERTIFICATE-----
PEM;

    /**
     * `openssl req -x509` on an id-RSASSA-PSS key restricted to SHA-384, MGF1 with SHA-384 and a salt of at least 48
     * octets (`openssl genpkey -algorithm RSA-PSS`), checked with `openssl verify`.
     */
    private const CERTIFICATE_PSS_KEY = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIDnjCCAlKgAwIBAgIBAjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUA
oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwGTEXMBUGA1UEAwwO
UlNBU1NBLVBTUyBrZXkwIBcNMjYxMjA2MTY1NTI4WhgPMjEyNjExMTIxNjU1Mjha
MBkxFzAVBgNVBAMMDlJTQVNTQS1QU1Mga2V5MIIBVjBBBgkqhkiG9w0BAQowNKAP
MA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMC
ATADggEPADCCAQoCggEBAMxeXrHM0uWYhftXkmTmZADhbIAoFiLiuT/LvTlKoPMm
vyfVlZJbTPD/PlaLDa8ajAPC4y3e1Tr34AdfWbYdoYnpD9zVy9BoqDEVAaWGxHYr
1E0dWnVe8rkKsTyQ22hVdbGmmIFSiSrDOcX+55uw9tzcKYgTovnD/cSr5JNlPrBF
PWqoos7ulC6GWCZB9zERzUwm2RYQdKmWO2q+qvLyCIPDCrckRf9TRnX7Uk0zeA9p
HZqaRffWYQngqMsEOJ5r4+10qvsnYxIv15wjlchnC/iIitVG3jPSTXv4h2q4oAIP
SbnKFvNZpshNOqAm1GdyRTnJOGCYWNG+5n51hUxKVBUCAwEAAaNTMFEwHQYDVR0O
BBYEFGQzebcRx7FJxOLrP8S5k+J7Cu8AMB8GA1UdIwQYMBaAFGQzebcRx7FJxOLr
P8S5k+J7Cu8AMA8GA1UdEwEB/wQFMAMBAf8wQQYJKoZIhvcNAQEKMDSgDzANBglg
hkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgIFAKIDAgEwA4IB
AQCDNQhixDvosCgTyZT5mlyQTcp/YrLVvZzscpgqVF8n0KUGRX6E4r8zQUTQQ3wi
usGEeQXmdJlCWQzr0U8fBf5PT9TMDGXwA+Z1u//Bq20fJ2qjJYR8WNVhPS8/2G+1
vBLuTXzRUBH5OktqiZGleryFgecRp3IwQICY8G1K+aTeAmEJID46NjCKQSDmO301
Zvcjr22vEwlA+81VTdjDBT3AXPAVsvXLfLeVUPAIdxN6m2gi9ZZbma3JNqatzb5s
o0Jnope9UYn/ZPypm25TA6HHjX5q9Yp5WSoR+eN+9YBN9IK6UUETd+kbAz68oRbi
nZxhZtSyw5WDrrz+Jo7CsyP3
-----END CERTIFICATE-----
PEM;

    /**
     * `openssl req -new -sha1 -sigopt rsa_padding_mode:pss`: every parameter at its default value, so the
     * parameters are an empty SEQUENCE. Checked with `openssl req -verify`.
     */
    private const REQUEST_DEFAULTS = <<<'PEM'
-----BEGIN CERTIFICATE REQUEST-----
MIICYzCCAUsCAQAwHjEcMBoGA1UEAwwTUlNBU1NBLVBTUyBkZWZhdWx0czCCASIw
DQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANvUBS33HFC5upzI6t628zyHdNpG
YAauQGXXsXfKTAM3iXJPV+vyUfZ8m+OmzGxgdzU3B+lz+pooIuAAZMoT9ENHJ08t
GqsOrvwZT/v1VO1p9UKV63INCzdOLM6pEP6OuX71NVEmeVXwYltTBZl9puMKDrnh
sb1zyKm7vMfczD0aAclB9QdUKurcdYz84HLwuAO+M6EJrfklOD6YWL1+Eu8QFkp5
lvOeJurQV54C3gvOZA8iWXNJXwdpQ3f4mDfA5dmywfSuIziYUlUxycTkqegU1Uv6
SAEL1tVltDt1zb2vnh5Hd71BW0QIzP1lbjgDgAwbfmoGk/iTM7XmTS+u7qMCAwEA
AaAAMA0GCSqGSIb3DQEBCjAAA4IBAQBKbinr2rYRhy7gHTjf8bCYt09DUbm8JVBY
sDSPp/w74Q4l6kpMAzeV0G7u7vENMxvo/muQD7y9yVVpiGzWf7Dt1K6zhhZh0cJt
m3pRQVcaa5edIQELoJGV2U7hHMHf4ZXtGFAcgJuOcx5cPDnpANVweQmupgBUpMTN
6cr6AbB+4f99FgdUW+r5f5LnMmcBEkWFDt1T3MKRNsnEiW5kYxGszixxmyISC6IG
g8FBwj2ZQOvj3sVBRiFeq1R4D0q2KOXuDFw1b6jIWH/wcIEd97G/OaxqebRom4gH
eCl8jugucQMsKcXJdE1hxlIn751BQfMyASEQXcQNIfdZy0IIniLK
-----END CERTIFICATE REQUEST-----
PEM;

    /**
     * `openssl req -new -sha512 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:0 -sigopt rsa_mgf1_md:sha1`,
     * checked with `openssl req -verify`.
     */
    private const REQUEST_SHA512_MGF1_SHA1 = <<<'PEM'
-----BEGIN CERTIFICATE REQUEST-----
MIICgzCCAVUCAQAwKDEmMCQGA1UEAwwdUlNBU1NBLVBTUyBTSEEtNTEyIE1HRjEg
U0hBLTEwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDb1AUt9xxQubqc
yOretvM8h3TaRmAGrkBl17F3ykwDN4lyT1fr8lH2fJvjpsxsYHc1Nwfpc/qaKCLg
AGTKE/RDRydPLRqrDq78GU/79VTtafVCletyDQs3TizOqRD+jrl+9TVRJnlV8GJb
UwWZfabjCg654bG9c8ipu7zH3Mw9GgHJQfUHVCrq3HWM/OBy8LgDvjOhCa35JTg+
mFi9fhLvEBZKeZbznibq0FeeAt4LzmQPIllzSV8HaUN3+Jg3wOXZssH0riM4mFJV
McnE5KnoFNVL+kgBC9bVZbQ7dc29r54eR3e9QVtECMz9ZW44A4AMG35qBpP4kzO1
5k0vru6jAgMBAAGgADAjBgkqhkiG9w0BAQowFqAPMA0GCWCGSAFlAwQCAwUAogMC
AQADggEBAADN143sJ00dfgndMo89PbdgAfddBmx37Oy6B6a3qpxuxAr+71UTMww9
23bhXXRKvdpN3kDpgKwpxaQ7ImklHSzgHwFnS+feeMkRcyxZx+W3WAQVYz6m8sKL
fy9kKOrqxE3t4OE9PhRDOCHTq8YCuH6OxBgerQNnPFPTO6FieII5xCbeL5ATDehp
HnCABeF0J9uI9CMJP0lrnxvEN1c/ryChsdnC2J3fm9wocc3l/Mb95nXedBkjQZcT
6/5XEaBrOq+cm7mMmnoc740eqlXcDJdnDlgSnBxNoWxGVMPXUlE597JLQ6luuGhv
LFuajqaCiK6fkRXrZJrQz3Q/Gmhqynw=
-----END CERTIFICATE REQUEST-----
PEM;

    private const HASHES = [
        'sha1' => AlgorithmIdentifier::OID_SHA1,
        'sha224' => AlgorithmIdentifier::OID_SHA224,
        'sha256' => AlgorithmIdentifier::OID_SHA256,
        'sha384' => AlgorithmIdentifier::OID_SHA384,
        'sha512' => AlgorithmIdentifier::OID_SHA512,
    ];

    private static ?PrivateKeyInfo $key = null;

    private static ?PrivateKeyInfo $caKey = null;

    private static ?string $dir = null;

    public static function setUpBeforeClass(): void
    {
        self::$key = PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-interm-rsa.pem'))
            ->privateKeyInfo();
        self::$caKey = PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-ca-rsa.pem'))
            ->privateKeyInfo();
        $output = [];
        $status = 1;
        exec('openssl version 2>/dev/null', $output, $status);
        if ($status === 0) {
            self::$dir = sys_get_temp_dir() . '/pki-rsassa-pss-' . bin2hex(random_bytes(8));
            mkdir(self::$dir);
        }
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$dir !== null) {
            array_map(unlink(...), glob(self::$dir . '/*') ?: []);
            rmdir(self::$dir);
        }
        self::$dir = null;
        self::$key = null;
        self::$caKey = null;
    }

    #[Test]
    public function aCertificateSignedByOpenSSLVerifies(): void
    {
        $cert = Certificate::fromPEM(PEM::fromString(self::CERTIFICATE_SHA256));
        $algo = $cert->signatureAlgorithm();

        static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $algo);
        static::assertSame(AlgorithmIdentifier::OID_SHA256, $algo->hashAlgorithm()->oid());
        static::assertSame(AlgorithmIdentifier::OID_SHA256, $algo->maskGenHashAlgorithm()?->oid());
        static::assertSame(32, $algo->saltLength());
        static::assertTrue((new OpenSSLCrypto())->supportsSignatureAlgorithm($algo));
        static::assertTrue($cert->verify($cert->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertSame(self::CERTIFICATE_SHA256, $cert->toPEM()->string());
    }

    #[Test]
    public function aCertificateOfAnRSASSAPSSKeyVerifies(): void
    {
        $cert = Certificate::fromPEM(PEM::fromString(self::CERTIFICATE_PSS_KEY));
        $key = $cert->tbsCertificate()
            ->subjectPublicKeyInfo();
        $restrictions = $key->algorithmIdentifier();

        static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $restrictions);
        static::assertTrue($restrictions->hasParameters());
        static::assertSame(AlgorithmIdentifier::OID_SHA384, $restrictions->hashAlgorithm()->oid());
        static::assertSame(48, $restrictions->saltLength());
        static::assertTrue($cert->verify($key));
        static::assertSame(self::CERTIFICATE_PSS_KEY, $cert->toPEM()->string());
    }

    #[Test]
    public function requestsSignedByOpenSSLVerify(): void
    {
        foreach ([self::REQUEST_DEFAULTS, self::REQUEST_SHA512_MGF1_SHA1] as $pem) {
            $csr = CertificationRequest::fromPEM(PEM::fromString($pem));

            static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $csr->signatureAlgorithm());
            static::assertTrue($csr->verify());
            static::assertSame($pem, $csr->toPEM()->string());
        }
    }

    #[Test]
    public function aTamperedSignatureOrContentDoesNotVerify(): void
    {
        $der = Certificate::fromPEM(PEM::fromString(self::CERTIFICATE_SHA256))->toDER();
        $key = Certificate::fromDER($der)->tbsCertificate()
            ->subjectPublicKeyInfo();

        $signature = $der;
        $signature[strlen($signature) - 1] = chr(ord($signature[strlen($signature) - 1]) ^ 1);
        static::assertFalse(Certificate::fromDER($signature)->verify($key));

        $content = $der;
        $offset = strpos($content, 'RSASSA-PSS SHA-256');
        static::assertIsInt($offset);
        $content[$offset] = 'X';
        static::assertFalse(Certificate::fromDER($content)->verify($key));
    }

    /**
     * @return Iterator<string, array{string, int, string}>
     */
    public static function parametersProvider(): Iterator
    {
        yield 'SHA-1, the defaults' => ['sha1', 20, 'sha1'];
        yield 'SHA-224 without salt' => ['sha224', 0, 'sha224'];
        yield 'SHA-256' => ['sha256', 32, 'sha256'];
        yield 'SHA-256, MGF1 with SHA-1' => ['sha256', 20, 'sha1'];
        yield 'SHA-384, salt of 64 octets' => ['sha384', 64, 'sha384'];
        yield 'SHA-512' => ['sha512', 64, 'sha512'];
        yield 'SHA-512 without salt, MGF1 with SHA-256' => ['sha512', 0, 'sha256'];
        yield 'SHA-256, longest salt of a 2048 bit key' => ['sha256', 222, 'sha256'];
    }

    #[Test]
    #[DataProvider('parametersProvider')]
    public function certificatesAndRequestsMadeByOpenSSLVerify(string $hash, int $saltLength, string $maskGenHash): void
    {
        $options = sprintf(
            '-%s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d -sigopt rsa_mgf1_md:%s',
            $hash,
            $saltLength,
            $maskGenHash
        );
        $cert = Certificate::fromPEM(PEM::fromString(self::openssl('req -x509 -days 1 ' . $options)));
        $csr = CertificationRequest::fromPEM(PEM::fromString(self::openssl('req -new ' . $options)));

        foreach ([$cert->signatureAlgorithm(), $csr->signatureAlgorithm()] as $algo) {
            static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $algo);
            static::assertSame(self::HASHES[$hash], $algo->hashAlgorithm()->oid());
            static::assertSame(self::HASHES[$maskGenHash], $algo->maskGenHashAlgorithm()?->oid());
            static::assertSame($saltLength, $algo->saltLength());
        }
        static::assertTrue($cert->verify($cert->tbsCertificate()->subjectPublicKeyInfo()));
        static::assertTrue($csr->verify());
    }

    /**
     * @return Iterator<string, array{array{string, int, string}, array{string, int, string}}>
     */
    public static function mismatchProvider(): Iterator
    {
        yield 'shorter salt declared' => [['sha256', 20, 'sha256'], ['sha256', 32, 'sha256']];
        yield 'longer salt declared' => [['sha256', 32, 'sha256'], ['sha256', 20, 'sha256']];
        yield 'no salt declared' => [['sha256', 0, 'sha256'], ['sha256', 20, 'sha256']];
        yield 'other MGF1 hash declared' => [['sha256', 32, 'sha256'], ['sha256', 32, 'sha1']];
        yield 'other hash declared' => [['sha384', 32, 'sha384'], ['sha256', 32, 'sha384']];
    }

    /**
     * @param array{string, int, string} $declared
     * @param array{string, int, string} $actual
     */
    #[Test]
    #[DataProvider('mismatchProvider')]
    public function aSignatureMadeWithOtherParametersDoesNotVerify(array $declared, array $actual): void
    {
        $algo = self::algorithm(...$declared);

        static::assertTrue(self::certificate($algo, self::signer(...$declared))->verify(self::$key->publicKeyInfo()));
        static::assertFalse(self::certificate($algo, self::signer(...$actual))->verify(self::$key->publicKeyInfo()));
    }

    #[Test]
    public function aSignatureOfTheWrongLengthOrOutOfRangeDoesNotVerify(): void
    {
        $algo = self::algorithm('sha256', 32, 'sha256');
        $cert = self::certificate($algo, self::signer('sha256', 32, 'sha256'));
        $tbs = $cert->tbsCertificate();
        $signature = $cert->signatureValue()
            ->bitString()
            ->string();
        $details = openssl_pkey_get_details(openssl_pkey_get_public(self::$key->publicKeyInfo()->toPEM()->string()));
        $n = $details['rsa']['n'];

        static::assertTrue($cert->verify(self::$key->publicKeyInfo()));
        static::assertSame(256, strlen($n));

        foreach ([substr($signature, 1), "\0" . $signature, $n, str_repeat("\xff", 256), ''] as $value) {
            static::assertFalse(
                Certificate::create($tbs, $algo, RSASignature::fromSignatureString($value))
                    ->verify(self::$key->publicKeyInfo())
            );
        }
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function unsupportedProvider(): Iterator
    {
        yield 'no parameters' => ['', 'must have parameters'];
        yield 'NULL parameters' => ['0500', 'must have parameters'];
        yield 'trailer field 2' => ['3005a303020102', 'trailer field 2 is not supported'];
        yield 'SHA3-256' => ['300fa00d300b0609608648016503040208', 'hash algorithm 2.16.840.1.101.3.4.2.8'];
        yield 'MD5' => ['300ea00c300a06082a864886f70d0205', 'hash algorithm md5'];
        yield 'MGF1 with SHA3-256' => [
            '301ea11c301a06092a864886f70d010108300d06096086480165030402080500',
            'MGF1 hash algorithm 2.16.840.1.101.3.4.2.8',
        ];
        yield 'other mask generation function' => ['300ba109300706032a03040500', 'mask generation function 1.2.3.4'];
    }

    #[Test]
    #[DataProvider('unsupportedProvider')]
    public function parametersThatCannotBeVerifiedAreRefused(string $params, string $message): void
    {
        $algo = RSASSAPSSAlgorithmIdentifier::fromASN1Params(
            $params === '' ? null : UnspecifiedType::fromDER(hex2bin($params))
        );
        $cert = self::certificate($algo, self::signer('sha1', 20, 'sha1'));
        $crypto = new OpenSSLCrypto();

        static::assertFalse($crypto->supportsSignatureAlgorithm($algo));
        static::assertFalse($cert->verify(self::$key->publicKeyInfo()));
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage($message);
        $crypto->verify(
            $cert->tbsCertificate()
                ->toASN1()
                ->toDER(),
            $cert->signatureValue(),
            self::$key->publicKeyInfo(),
            $algo
        );
    }

    /**
     * @return Iterator<string, array{array{string, int, string}, bool}>
     */
    public static function keyRestrictionProvider(): Iterator
    {
        yield 'parameters of the key' => [['sha256', 32, 'sha256'], true];
        yield 'longer salt' => [['sha256', 64, 'sha256'], true];
        yield 'shorter salt' => [['sha256', 20, 'sha256'], false];
        yield 'other hash' => [['sha384', 32, 'sha384'], false];
        yield 'other hash, same MGF1 hash' => [['sha384', 32, 'sha256'], false];
        yield 'other MGF1 hash' => [['sha256', 32, 'sha1'], false];
    }

    /**
     * @param array{string, int, string} $parameters
     */
    #[Test]
    #[DataProvider('keyRestrictionProvider')]
    public function anRSASSAPSSKeyOnlyVerifiesTheParametersItIsRestrictedTo(array $parameters, bool $valid): void
    {
        $restricted = PublicKeyInfo::create(
            self::algorithm('sha256', 32, 'sha256'),
            self::$key->publicKeyInfo()
                ->publicKeyData()
        );
        $unrestricted = PublicKeyInfo::create(
            RSASSAPSSAlgorithmIdentifier::fromASN1Params(),
            self::$key->publicKeyInfo()
                ->publicKeyData()
        );
        $cert = self::certificate(self::algorithm(...$parameters), self::signer(...$parameters));

        static::assertSame($valid, $cert->verify(PublicKeyInfo::fromDER($restricted->toDER())));
        static::assertTrue($cert->verify(PublicKeyInfo::fromDER($unrestricted->toDER())));
        static::assertTrue($cert->verify(self::$key->publicKeyInfo()));
    }

    #[Test]
    public function anAttributeCertificateVerifies(): void
    {
        $algo = self::algorithm('sha384', 48, 'sha384');
        $issuer = self::certificate($algo, self::signer('sha384', 48, 'sha384'));
        $ac = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($issuer)),
            AttCertIssuer::fromPKC($issuer),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )
            ->withSerialNumber(1)
            ->sign($algo, self::$key, self::signer('sha384', 48, 'sha384'));
        $ac = AttributeCertificate::fromDER($ac->toDER());

        static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $ac->signatureAlgorithm());
        static::assertTrue($ac->verify(self::$key->publicKeyInfo()));

        $other = AttributeCertificateInfo::create(
            Holder::create(IssuerSerial::fromPKC($issuer)),
            AttCertIssuer::fromPKC($issuer),
            AttCertValidityPeriod::fromStrings('2025-01-01 12:00:00 UTC', '2035-01-01 12:00:00 UTC'),
            Attributes::fromAttributeValues(RoleAttributeValue::fromString('urn:administrator'))
        )
            ->withSerialNumber(1)
            ->sign($algo, self::$key, self::signer('sha384', 20, 'sha384'));
        static::assertFalse(AttributeCertificate::fromDER($other->toDER())->verify(self::$key->publicKeyInfo()));
    }

    #[Test]
    public function aRequestBuiltHereVerifies(): void
    {
        $algo = self::algorithm('sha512', 0, 'sha1');
        $csr = CertificationRequestInfo::create(Name::fromString('cn=request'), self::$key->publicKeyInfo())
            ->sign($algo, self::$key, self::signer('sha512', 0, 'sha1'));

        static::assertTrue(CertificationRequest::fromDER($csr->toDER())->verify());
    }

    #[Test]
    public function aPathSignedWithRSASSAPSSValidates(): void
    {
        [$root, $leaf] = self::path('sha256', 32, 'sha256');

        foreach ([self::config($root), self::config($root, true)] as $config) {
            static::assertInstanceOf(
                PathValidationResult::class,
                CertificationPath::create($root, $leaf)->validate($config)
            );
        }
    }

    #[Test]
    public function rsassaPSSWithSHA1IsRefusedWhereSHA1Is(): void
    {
        [$root, $leaf] = self::path('sha1', 20, 'sha1');
        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($root, $leaf)->validate(self::config($root))
        );
        [$mgf1Root, $mgf1Leaf] = self::path('sha256', 32, 'sha1');
        static::assertInstanceOf(
            PathValidationResult::class,
            CertificationPath::create($mgf1Root, $mgf1Leaf)->validate(self::config($mgf1Root, true))
        );

        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('Signature algorithm rsassa-pss is not allowed.');
        CertificationPath::create($root, $leaf)->validate(self::config($root, true));
    }

    #[Test]
    public function allowingSHA1WithRSAEncryptionAllowsRSASSAPSSWithSHA1(): void
    {
        $sha1 = self::algorithm('sha1', 20, 'sha1');
        $sha256 = self::algorithm('sha256', 32, 'sha256');
        $pss = [AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION];

        static::assertFalse(SignaturePolicy::isAlgorithmAllowed($sha1, $pss));
        static::assertTrue(SignaturePolicy::isAlgorithmAllowed($sha256, $pss));
        static::assertTrue(
            SignaturePolicy::isAlgorithmAllowed(
                $sha1,
                [...$pss, AlgorithmIdentifier::OID_SHA1_WITH_RSA_ENCRYPTION]
            )
        );
        static::assertFalse(
            SignaturePolicy::isAlgorithmAllowed($sha256, [AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION])
        );
    }

    #[Test]
    public function aLeafForgedUnderAnExponentOneRSASSAPSSKeyIsRefused(): void
    {
        $modulus = RSAPublicKey::fromDER(self::$key->publicKeyInfo()->publicKeyData()->string())->modulus();
        $weak = PublicKeyInfo::create(
            RSASSAPSSAlgorithmIdentifier::fromASN1Params(),
            RSAPublicKey::create($modulus, '1')->publicKeyInfo()
                ->publicKeyData()
        );
        $algo = self::algorithm('sha256', 32, 'sha256');
        $root = TBSCertificate::create(
            Name::fromString('cn=PSS Root'),
            self::$caKey->publicKeyInfo(),
            Name::fromString('cn=PSS Root'),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(BasicConstraintsExtension::create(true, true))
            ->sign($algo, self::$caKey, self::signer('sha256', 32, 'sha256'));
        $sub = TBSCertificate::create(
            Name::fromString('cn=PSS Sub CA'),
            $weak,
            $root->tbsCertificate()
                ->subject(),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(2)
            ->withAdditionalExtensions(BasicConstraintsExtension::create(true, true))
            ->sign($algo, self::$caKey, self::signer('sha256', 32, 'sha256'));
        $leaf = TBSCertificate::create(
            Name::fromString('cn=victim.example'),
            self::$key->publicKeyInfo(),
            $sub->tbsCertificate()
                ->subject(),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(3)
            ->sign($algo, self::$key, self::forger());
        $leaf = Certificate::fromDER($leaf->toDER());

        $root = Certificate::fromDER($root->toDER());

        static::assertTrue($leaf->verify($weak), 'The forgery is a valid signature under that key.');
        $this->expectException(PathValidationException::class);
        $this->expectExceptionMessage('RSA public exponent 1 is not an odd number of at least 3.');
        CertificationPath::create($root, Certificate::fromDER($sub->toDER()), $leaf)
            ->validate(self::config($root));
    }

    #[Test]
    public function anRSASSAPSSKeyIsMeasuredAsAnRSAKey(): void
    {
        $small = PublicKeyInfo::create(
            RSASSAPSSAlgorithmIdentifier::fromASN1Params(),
            PrivateKey::fromPEM(PEM::fromFile(TEST_ASSETS_DIR . '/certs/keys/acme-rsa.pem'))
                ->publicKey()
                ->subjectPublicKey()
        );

        static::assertNull(SignaturePolicy::keyRefusal($small, 1024, 0));
        static::assertSame(
            'RSA key size 1024 is below the minimum of 2048 bits.',
            SignaturePolicy::keyRefusal($small, 2048, 0)
        );
    }

    #[Test]
    public function signingIsNotSupported(): void
    {
        $this->expectException(UnexpectedValueException::class);
        TBSCertificate::create(
            Name::fromString('cn=PSS'),
            self::$key->publicKeyInfo(),
            Name::fromString('cn=PSS'),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(1)
            ->sign(self::algorithm('sha256', 32, 'sha256'), self::$key);
    }

    /**
     * @return Iterator<string, array{string}>
     */
    public static function undecodableParametersProvider(): Iterator
    {
        yield 'INTEGER' => ['020105'];
        yield 'unknown field' => ['3005a403020101'];
        yield 'negative salt length' => ['3005a2030201ff'];
    }

    #[Test]
    #[DataProvider('undecodableParametersProvider')]
    public function aKeyWhoseParametersDoNotDecodeIsStillReadWithADeprecation(string $params): void
    {
        $der = Sequence::create(
            Sequence::create(
                ObjectIdentifier::create(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION),
                UnspecifiedType::fromDER(hex2bin($params))->asElement()
            ),
            self::$key->publicKeyInfo()
                ->publicKeyData()
        )->toDER();

        $deprecations = self::collectDeprecations(static fn (): PublicKeyInfo => PublicKeyInfo::fromDER($der), $key);

        static::assertInstanceOf(PublicKeyInfo::class, $key);
        static::assertInstanceOf(GenericAlgorithmIdentifier::class, $key->algorithmIdentifier());
        static::assertSame($der, $key->toDER());
        static::assertCount(1, $deprecations);
        static::assertStringContainsString(
            'RSASSA-PSS parameters that cannot be decoded are deprecated and will be refused in 2.0.0.',
            $deprecations[0]
        );
        static::assertFalse(
            self::certificate(self::algorithm('sha1', 20, 'sha1'), self::signer('sha1', 20, 'sha1'))->verify($key)
        );
    }

    #[Test]
    public function aKeyWithValidParametersIsReadWithoutDeprecation(): void
    {
        foreach ([null, '0500', '3000', '3005a203020120'] as $params) {
            $elements = [ObjectIdentifier::create(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION)];
            if ($params !== null) {
                $elements[] = UnspecifiedType::fromDER(hex2bin($params))->asElement();
            }
            $der = Sequence::create(Sequence::create(...$elements), self::$key->publicKeyInfo()->publicKeyData())
                ->toDER();

            static::assertSame(
                [],
                self::collectDeprecations(static fn (): PublicKeyInfo => PublicKeyInfo::fromDER($der), $key)
            );
            static::assertInstanceOf(PublicKeyInfo::class, $key);
            static::assertInstanceOf(RSASSAPSSAlgorithmIdentifier::class, $key->algorithmIdentifier());
            static::assertSame($der, $key->toDER());
        }
    }

    #[Test]
    public function aCertificateWhoseParametersDoNotDecodeIsRefusedAsBefore(): void
    {
        $seq = Certificate::fromPEM(PEM::fromString(self::CERTIFICATE_SHA256))->toASN1();
        $algo = Sequence::create(
            ObjectIdentifier::create(AlgorithmIdentifier::OID_RSASSA_PSS_ENCRYPTION),
            Integer::create(5)
        );
        $tbs = $seq->at(0)
            ->asSequence();
        $der = Sequence::create(
            $tbs->withReplaced(2, $algo),
            $algo,
            BitString::create(str_repeat("\1", 256))
        )->toDER();

        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Unsupported signature algorithm');
        Certificate::fromDER($der);
    }

    private static function algorithm(string $hash, int $saltLength, string $maskGenHash): RSASSAPSSAlgorithmIdentifier
    {
        return RSASSAPSSAlgorithmIdentifier::create(
            self::hashAlgorithm($hash),
            self::hashAlgorithm($maskGenHash),
            $saltLength
        );
    }

    private static function hashAlgorithm(string $name): HashAlgorithmIdentifier
    {
        return match ($name) {
            'sha1' => SHA1AlgorithmIdentifier::create(),
            'sha224' => SHA224AlgorithmIdentifier::create(),
            'sha256' => SHA256AlgorithmIdentifier::create(),
            'sha384' => SHA384AlgorithmIdentifier::create(),
            'sha512' => SHA512AlgorithmIdentifier::create(),
        };
    }

    private static function certificate(SignatureAlgorithmIdentifier $algo, Crypto $signer): Certificate
    {
        $cert = TBSCertificate::create(
            Name::fromString('cn=RSASSA-PSS'),
            self::$key->publicKeyInfo(),
            Name::fromString('cn=RSASSA-PSS'),
            Validity::fromStrings('2025-01-01 00:00:00 UTC', '2035-01-01 00:00:00 UTC')
        )
            ->withSerialNumber(1)
            ->sign($algo, self::$key, $signer);

        return Certificate::fromDER($cert->toDER());
    }

    /**
     * @return array{Certificate, Certificate}
     */
    private static function path(string $hash, int $saltLength, string $maskGenHash): array
    {
        $algo = self::algorithm($hash, $saltLength, $maskGenHash);
        $signer = self::signer($hash, $saltLength, $maskGenHash);
        $root = TBSCertificate::create(
            Name::fromString('cn=PSS Root'),
            self::$caKey->publicKeyInfo(),
            Name::fromString('cn=PSS Root'),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(1)
            ->withAdditionalExtensions(BasicConstraintsExtension::create(true, true))
            ->sign($algo, self::$caKey, $signer);
        $leaf = TBSCertificate::create(
            Name::fromString('cn=leaf'),
            self::$key->publicKeyInfo(),
            $root->tbsCertificate()
                ->subject(),
            Validity::fromStrings('now - 1 hour', 'now + 1 day')
        )
            ->withSerialNumber(2)
            ->sign($algo, self::$caKey, $signer);

        return [Certificate::fromDER($root->toDER()), Certificate::fromDER($leaf->toDER())];
    }

    private static function config(Certificate $root, bool $hardened = false): PathValidationConfig
    {
        $config = PathValidationConfig::create(new DateTimeImmutable(), 5)->withTrustAnchor($root);

        return $hardened
            ? $config->withAllowedSignatureAlgorithms(...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS)
            : $config;
    }

    /**
     * Run the openssl command line tool on the 2048 bit test key, and return what it writes.
     */
    private static function openssl(string $command): string
    {
        $dir = self::directory();
        exec(sprintf(
            'openssl %s -key %s -subj /CN=pss -out %s 2>/dev/null',
            $command,
            escapeshellarg(TEST_ASSETS_DIR . '/certs/keys/acme-interm-rsa.pem'),
            escapeshellarg($dir . '/out.pem')
        ), $output, $status);
        if ($status !== 0) {
            static::fail('openssl ' . $command . ' failed.');
        }
        $pem = (string) file_get_contents($dir . '/out.pem');
        unlink($dir . '/out.pem');

        return $pem;
    }

    /**
     * A crypto engine that signs with the openssl command line tool and the given parameters, whatever the
     * algorithm it is handed declares.
     */
    private static function signer(string $hash, int $saltLength, string $maskGenHash): Crypto
    {
        $dir = self::directory();

        return new class($dir, $hash, $saltLength, $maskGenHash) extends Crypto {
            public function __construct(
                private readonly string $dir,
                private readonly string $hash,
                private readonly int $saltLength,
                private readonly string $maskGenHash
            ) {
            }

            public function sign(
                string $data,
                PrivateKeyInfo $privkey_info,
                SignatureAlgorithmIdentifier $algo
            ): Signature {
                file_put_contents($this->dir . '/key.pem', $privkey_info->toPEM()->string());
                file_put_contents($this->dir . '/data', $data);
                exec(sprintf(
                    'openssl dgst -%s -sign %s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d '
                    . '-sigopt rsa_mgf1_md:%s -out %s %s 2>/dev/null',
                    $this->hash,
                    escapeshellarg($this->dir . '/key.pem'),
                    $this->saltLength,
                    $this->maskGenHash,
                    escapeshellarg($this->dir . '/signature'),
                    escapeshellarg($this->dir . '/data')
                ), $output, $status);
                $signature = (string) file_get_contents($this->dir . '/signature');
                array_map(unlink(...), glob($this->dir . '/*') ?: []);
                if ($status !== 0) {
                    throw new LogicException('openssl dgst -sign failed.');
                }

                return RSASignature::fromSignatureString($signature);
            }

            public function verify(
                string $data,
                Signature $signature,
                PublicKeyInfo $pubkey_info,
                SignatureAlgorithmIdentifier $algo
            ): bool {
                return (new OpenSSLCrypto())->verify($data, $signature, $pubkey_info, $algo);
            }

            public function encrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                throw new LogicException('Not used.');
            }

            public function decrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                throw new LogicException('Not used.');
            }
        };
    }

    /**
     * A crypto engine that signs without the private key: under an RSA key whose exponent is 1, s^e mod n is s, so
     * EMSA-PSS-ENCODE of the content (SHA-256, MGF1 with SHA-256, 32 octets of salt) is its own signature.
     */
    private static function forger(): Crypto
    {
        return new class() extends Crypto {
            public function sign(
                string $data,
                PrivateKeyInfo $privkey_info,
                SignatureAlgorithmIdentifier $algo
            ): Signature {
                $emLen = 256;
                $salt = random_bytes(32);
                $h = hash('sha256', "\0\0\0\0\0\0\0\0" . hash('sha256', $data, true) . $salt, true);
                $db = str_repeat("\0", $emLen - 32 - 32 - 2) . "\x01" . $salt;
                $mask = '';
                for ($counter = 0; strlen($mask) < $emLen - 33; ++$counter) {
                    $mask .= hash('sha256', $h . pack('N', $counter), true);
                }
                $maskedDB = $db ^ substr($mask, 0, $emLen - 33);
                $maskedDB[0] = chr(ord($maskedDB[0]) & 0x7F);

                return RSASignature::fromSignatureString($maskedDB . $h . "\xbc");
            }

            public function verify(
                string $data,
                Signature $signature,
                PublicKeyInfo $pubkey_info,
                SignatureAlgorithmIdentifier $algo
            ): bool {
                return (new OpenSSLCrypto())->verify($data, $signature, $pubkey_info, $algo);
            }

            public function encrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                throw new LogicException('Not used.');
            }

            public function decrypt(string $data, string $key, CipherAlgorithmIdentifier $algo): string
            {
                throw new LogicException('Not used.');
            }
        };
    }

    private static function directory(): string
    {
        if (self::$dir === null) {
            static::markTestSkipped('The openssl command line tool is not available.');
        }

        return self::$dir;
    }

    /**
     * @param callable(): mixed $read
     *
     * @return list<string>
     */
    private static function collectDeprecations(callable $read, mixed &$result): array
    {
        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            $deprecations[] = $errstr;

            return true;
        }, E_USER_DEPRECATED);
        try {
            $result = $read();
        } finally {
            restore_error_handler();
        }

        return $deprecations;
    }
}
