<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\CryptoEncoding;

use FilesystemIterator;
use function ini_get;
use function is_string;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use const PREG_NO_ERROR;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionClass;
use SplFileInfo;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoEncoding\PEMBundle;
use SpomkyLabs\Pki\X509\Certificate\CertificateChain;
use UnexpectedValueException;

/**
 * The line breaks around a PEM payload used to be matched by three adjacent quantifiers that all accept a line break:
 * the separator after the header, the lazy payload and the separator before the trailer. A run of N line breaks after
 * a BEGIN line could be split between them in O(N^2) ways, each followed by a scan of the rest of the run, so that one
 * BEGIN line cost O(N^3). PCRE counts its backtracking per start position, so blocks of about 900 line breaks each
 * stayed below the stock pcre.backtrack_limit while ten kilobytes of them took seconds of CPU.
 *
 * The cost is asserted through the backtrack limit rather than through time: with a possessive payload, the matcher
 * keeps a bounded number of backtracking points per start position, whatever the size of the input, so a limit that
 * a few dozen line breaks used to exhaust is never reached.
 *
 * @internal
 */
final class PEMLineBreaksTest extends TestCase
{
    private const LOW_BACKTRACK_LIMIT = '1000';

    private const HEADER_LINE = '/^[A-Za-z0-9][A-Za-z0-9-]*:/';

    /**
     * @return iterable<string, array{string}>
     */
    public static function runsOfLineBreaks(): iterable
    {
        yield 'a BEGIN line and a run of line feeds' => ["-----BEGIN A-----\n" . str_repeat("\n", 5000)];
        yield 'a BEGIN line and a run of CRLF pairs' => ["-----BEGIN A-----\r\n" . str_repeat("\r\n", 2500)];
        yield 'a BEGIN line and a run of carriage returns' => ["-----BEGIN A-----\r" . str_repeat("\r", 5000)];
        yield 'blocks of 900 line feeds' => [str_repeat("-----BEGIN A-----\n" . str_repeat("\n", 900), 12)];
        yield 'runs on both sides of a payload' => [
            str_repeat("-----BEGIN A-----\n" . str_repeat("\n", 300) . 'QUJD' . str_repeat("\n", 300), 8),
        ];
        yield 'runs between payload lines' => ["-----BEGIN A-----\n" . str_repeat('QUJD' . str_repeat("\n", 50), 100)];
        yield 'a run before the END line of another label' => [
            "-----BEGIN A-----\n" . str_repeat("\n", 2000) . "QUJD\n" . str_repeat("\n", 2000) . '-----END B-----',
        ];
        yield 'a run before a truncated END line' => [
            "-----BEGIN A-----\n" . str_repeat("\n", 2000) . '-----END A----',
        ];
        yield 'runs before RFC 1421 headers' => [
            str_repeat("-----BEGIN A-----\n" . str_repeat("\n", 900) . "A: 1\n\nQUJD\n", 11),
        ];
        yield 'a run after RFC 1421 headers' => ["-----BEGIN A-----\nA: 1\n\n" . str_repeat("\n", 5000)];
    }

    #[Test]
    #[DataProvider('runsOfLineBreaks')]
    public function aRunOfLineBreaksIsRefusedWithoutBacktracking(string $input): void
    {
        $this->assertRefusedBelowALowBacktrackLimit(
            static fn (): PEM => PEM::fromString($input),
            'Not a PEM formatted string.'
        );
    }

    #[Test]
    #[DataProvider('runsOfLineBreaks')]
    public function aBundleOfRunsOfLineBreaksIsRefusedWithoutBacktracking(string $input): void
    {
        $this->assertRefusedBelowALowBacktrackLimit(static fn (): PEMBundle => PEMBundle::fromString($input), 'No PEM blocks.');
    }

    #[Test]
    #[DataProvider('runsOfLineBreaks')]
    public function aChainOfRunsOfLineBreaksIsRefusedWithoutBacktracking(string $input): void
    {
        $this->assertRefusedBelowALowBacktrackLimit(
            static fn (): CertificateChain => CertificateChain::fromPEMString($input),
            'No PEM blocks.'
        );
    }

    /**
     * The lazy payload left one backtracking point per character, so a block of about a megabyte exhausted the stock
     * limit and was reported as a matcher failure.
     */
    #[Test]
    public function theWorkDoesNotGrowWithThePayload(): void
    {
        $data = str_repeat("\x30\x82\x01\x0a", 16384);
        $string = PEM::create(PEM::TYPE_CRL, $data)->string() . "\r\n" .
            str_replace("\n", "\r\n", (string) file_get_contents(TEST_ASSETS_DIR . '/certs/intermediate-bundle.pem'));

        $limit = (string) ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', self::LOW_BACKTRACK_LIMIT);
        try {
            $pem = PEM::fromString($string);
            $bundle = PEMBundle::fromString($string);
        } finally {
            ini_set('pcre.backtrack_limit', $limit);
        }

        static::assertSame($data, $pem->data());
        static::assertCount(3, $bundle);
        static::assertSame($data, $bundle->first()->data());
        static::assertSame(PEM::TYPE_CERTIFICATE, $bundle->last()->type());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function fixtures(): iterable
    {
        $files = [];
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(
            TEST_ASSETS_DIR,
            FilesystemIterator::SKIP_DOTS
        ));
        foreach ($iterator as $file) {
            if (! $file instanceof SplFileInfo) {
                continue;
            }
            if (str_contains((string) file_get_contents($file->getPathname()), '-----BEGIN ')) {
                $files[] = $file->getPathname();
            }
        }
        sort($files);
        foreach ($files as $file) {
            yield mb_substr($file, mb_strlen(TEST_ASSETS_DIR, '8bit') + 1, null, '8bit') => [$file];
        }
    }

    /**
     * Every fixture, the certificate bundle with its explanatory text and the RFC 7468 examples included, reads the
     * same whatever its line breaks, trailing whitespace, blank lines and surrounding text.
     */
    #[Test]
    #[DataProvider('fixtures')]
    public function aFixtureReadsTheSameWithAnyLineBreaks(string $file): void
    {
        $lf = (string) file_get_contents($file);
        $expected = self::decodeLineByLine($lf);
        static::assertNotSame([], $expected);

        foreach (self::layouts($lf) as $layout => $string) {
            $bundle = PEMBundle::fromString($string);
            $read = array_map(static fn (PEM $pem): array => [$pem->type(), $pem->data()], $bundle->all());
            static::assertSame($expected, $read, $layout);

            $first = PEM::fromString($string);
            static::assertSame($expected[0], [$first->type(), $first->data()], $layout);
        }
    }

    #[Test]
    public function theRfc7468ExamplesAreReadInOrder(): void
    {
        $bundle = PEMBundle::fromFile(TEST_ASSETS_DIR . '/rfc7468/examples.txt');
        static::assertSame([
            PEM::TYPE_CERTIFICATE,
            PEM::TYPE_CERTIFICATE,
            PEM::TYPE_CRL,
            PEM::TYPE_CERTIFICATE_REQUEST,
            PEM::TYPE_PKCS7,
            PEM::TYPE_CMS,
            PEM::TYPE_PRIVATE_KEY,
            PEM::TYPE_ENCRYPTED_PRIVATE_KEY,
            PEM::TYPE_ATTRIBUTE_CERTIFICATE,
            PEM::TYPE_PUBLIC_KEY,
        ], array_map(static fn (PEM $pem): string => $pem->type(), $bundle->all()));
    }

    #[Test]
    public function aChainReadsTheSameWithAnyLineBreaks(): void
    {
        $lf = (string) file_get_contents(TEST_ASSETS_DIR . '/certs/intermediate-bundle.pem');
        $expected = CertificateChain::fromPEMString($lf);
        static::assertCount(2, $expected);
        foreach (self::layouts($lf) as $layout => $string) {
            $chain = CertificateChain::fromPEMString($string);
            static::assertCount(2, $chain, $layout);
            foreach ($expected->certificates() as $i => $certificate) {
                static::assertTrue($certificate->equals($chain->certificates()[$i]), $layout);
            }
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function labels(): iterable
    {
        $constants = (new ReflectionClass(PEM::class))->getConstants();
        foreach ($constants as $name => $label) {
            if (str_starts_with($name, 'TYPE_') && is_string($label)) {
                yield $label => [$label];
            }
        }
        // labels that RFC 7468 lists as still in use
        yield 'X509 CERTIFICATE' => ['X509 CERTIFICATE'];
        yield 'NEW CERTIFICATE REQUEST' => ['NEW CERTIFICATE REQUEST'];
        yield 'CERTIFICATE CHAIN' => ['CERTIFICATE CHAIN'];
    }

    #[Test]
    #[DataProvider('labels')]
    public function everyLabelRoundTrips(string $label): void
    {
        $data = str_repeat("\x00\xff\x7f", 100);
        $string = PEM::create($label, $data)->string();
        foreach (["\n", "\r\n", "\r"] as $eol) {
            $pem = PEM::fromString(str_replace("\n", $eol, $string));
            static::assertSame($label, $pem->type());
            static::assertSame($data, $pem->data());
        }
    }

    /**
     * Both sides of the shortest block: a block needs a line break after its BEGIN line, one before its END line and at
     * least one character in between, which may be whitespace.
     *
     * @return iterable<string, array{string, string|null}>
     */
    public static function shortBlocks(): iterable
    {
        yield 'END right after the BEGIN line' => ["-----BEGIN A-----\n-----END A-----", null];
        yield 'END right after a CRLF BEGIN line' => ["-----BEGIN A-----\r\n-----END A-----", null];
        yield 'two line feeds' => ["-----BEGIN A-----\n\n-----END A-----", null];
        yield 'no line break after the BEGIN line' => ["-----BEGIN A-----QQ==\n-----END A-----", null];
        yield 'no line break before the END line' => ["-----BEGIN A-----\nQQ==-----END A-----", null];
        yield 'another label on the END line' => ["-----BEGIN A-----\nQQ==\n-----END B-----", null];
        yield 'three line feeds' => ["-----BEGIN A-----\n\n\n-----END A-----", ''];
        yield 'a space between two line feeds' => ["-----BEGIN A-----\n \n-----END A-----", ''];
        yield 'one byte' => ["-----BEGIN A-----\nQQ==\n-----END A-----", 'A'];
        yield 'one byte with CRLF' => ["-----BEGIN A-----\r\nQQ==\r\n-----END A-----", 'A'];
        yield 'one byte with CR' => ["-----BEGIN A-----\rQQ==\r-----END A-----", 'A'];
        yield 'one byte between long runs of line breaks' => [
            "-----BEGIN A-----\n" . str_repeat("\n", 5000) . "QQ==\n" . str_repeat("\r\n", 5000) . '-----END A-----',
            'A',
        ];
        yield 'headers and a line break' => ["-----BEGIN A-----\nA: 1\n\n\n-----END A-----", null];
        yield 'headers and a space' => ["-----BEGIN A-----\nA: 1\n\n \n-----END A-----", ''];
        yield 'headers and one byte' => ["-----BEGIN A-----\r\n\r\nA: 1\r\n\r\nQQ==\r\n-----END A-----", 'A'];
        yield 'one byte after an empty block' => [
            "-----BEGIN A-----\n-----END A-----\n-----BEGIN A-----\nQQ==\n-----END A-----",
            'A',
        ];
    }

    #[Test]
    #[DataProvider('shortBlocks')]
    public function theShortestBlock(string $input, ?string $data): void
    {
        if ($data === null) {
            $this->expectException(UnexpectedValueException::class);
            $this->expectExceptionMessage('Not a PEM formatted string.');
        }
        static::assertSame($data, PEM::fromString($input)->data());
    }

    #[Test]
    #[DataProvider('shortBlocks')]
    public function theShortestBlockInABundle(string $input, ?string $data): void
    {
        if ($data === null) {
            $this->expectException(UnexpectedValueException::class);
            $this->expectExceptionMessage('No PEM blocks.');
        }
        $bundle = PEMBundle::fromString($input);
        static::assertCount(1, $bundle);
        static::assertSame($data, $bundle->first()->data());
    }

    /**
     * @param callable(): mixed $parse
     */
    private function assertRefusedBelowALowBacktrackLimit(callable $parse, string $message): void
    {
        $limit = (string) ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', self::LOW_BACKTRACK_LIMIT);
        try {
            $parse();
            static::fail('Expected the input to be refused.');
        } catch (UnexpectedValueException $e) {
            static::assertSame($message, $e->getMessage());
            static::assertSame(PREG_NO_ERROR, preg_last_error());
        } finally {
            ini_set('pcre.backtrack_limit', $limit);
        }
    }

    /**
     * The same text with other line breaks and other whitespace where a PEM block allows it.
     *
     * @return array<string, string>
     */
    private static function layouts(string $lf): array
    {
        $padded = preg_replace('/^(?!-----BEGIN )(.+)$/m', "\$1 \t", $lf);
        $spaced = preg_replace(
            ['/^(-----BEGIN [^\n]*-----)$/m', '/^(-----END [^\n]*-----)$/m'],
            ["\$1\n\n", "\n\n\$1"],
            $lf
        );
        static::assertIsString($padded);
        static::assertIsString($spaced);

        return [
            'LF' => $lf,
            'CRLF' => str_replace("\n", "\r\n", $lf),
            'CR' => str_replace("\n", "\r", $lf),
            'trailing whitespace' => $padded,
            'trailing whitespace and CRLF' => str_replace("\n", "\r\n", $padded),
            'blank lines around the payload' => $spaced,
            'explanatory text' => "Subject: CN=Atlantis\nIssuer: CN=Atlantis\n" . $lf . "\nThat was all.\n",
            'no final line break' => rtrim($lf),
        ];
    }

    /**
     * Read the blocks line by line, independently of the pattern under test, skipping RFC 1421 headers.
     *
     * @return list<array{string, string}>
     */
    private static function decodeLineByLine(string $lf): array
    {
        $blocks = [];
        $label = null;
        $payload = '';
        $inHeaders = false;
        foreach (explode("\n", $lf) as $line) {
            if ($label === null && preg_match('/^-----BEGIN (.+)-----$/', $line, $match) === 1) {
                $label = $match[1];
                $payload = '';
            } elseif ($label !== null && $line === "-----END {$label}-----") {
                $data = base64_decode($payload, true);
                static::assertIsString($data);
                $blocks[] = [$label, $data];
                $label = null;
            } elseif ($label !== null && $payload === '' && preg_match(self::HEADER_LINE, $line) === 1) {
                $inHeaders = true;
            } elseif ($label !== null && $inHeaders && trim($line) === '') {
                $inHeaders = false;
            } elseif ($label !== null) {
                $payload .= trim($line);
            }
        }

        return $blocks;
    }
}
