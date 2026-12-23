<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use Composer\InstalledVersions;
use const JSON_THROW_ON_ERROR;
use const PHP_BINARY;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\X501\StringPrep\Exception\StringPreparationException;
use SpomkyLabs\Pki\X509\CertificationPath\Exception\PathValidationException;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationResult;
use UnexpectedValueException;

/**
 * Without the intl extension, normalizer_normalize() only exists where symfony/polyfill-intl-normalizer is loaded.
 * The library required neither, and where both were missing every name comparison ended with an Error, which no
 * catch (Exception) of a caller stops: Name::equals() as well as the validation of any path comparing names.
 *
 * The function cannot be taken away from the process running the suite, which usually has intl and loads the polyfill
 * through the Composer autoloader. Each case therefore runs in a child PHP process started with the function
 * disabled, as on a runtime without intl, either with an autoloader for the library alone, which leaves the polyfill
 * out, or with the Composer autoloader, which brings it in.
 *
 * @internal
 */
final class MissingNormalizerTest extends TestCase
{
    /**
     * @var array<string, array<string, array{returned: mixed, thrown: ?string, message: ?string, previous: ?string}>>
     */
    private static array $outcomes = [];

    #[Test]
    public function theNormalizeStepFailsWithAStringPreparationExceptionWithoutNormalizer(): void
    {
        $outcome = self::outcome('library', 'step');

        static::assertSame(StringPreparationException::class, $outcome['thrown'], self::describe($outcome));
        static::assertStringContainsString('normalizer_normalize()', (string) $outcome['message']);
    }

    /**
     * StringPreparationException derives from UnexpectedValueException, which is what a caller of the preparation
     * already had to catch, so the new failure reaches the catch blocks that were written before it.
     */
    #[Test]
    public function aCallerCatchingUnexpectedValueExceptionCatchesTheFailureWithoutNormalizer(): void
    {
        $outcome = self::outcome('library', 'preparer');

        static::assertSame(StringPreparationException::class, $outcome['thrown'], self::describe($outcome));
        static::assertTrue(is_a($outcome['thrown'], UnexpectedValueException::class, true));
    }

    #[Test]
    public function aNameComparisonFailsWithAStringPreparationExceptionWithoutNormalizer(): void
    {
        $outcome = self::outcome('library', 'name');

        static::assertSame(StringPreparationException::class, $outcome['thrown'], self::describe($outcome));
    }

    #[Test]
    public function aPathValidationFailsWithAPathValidationExceptionWithoutNormalizer(): void
    {
        $outcome = self::outcome('library', 'path');

        static::assertSame(PathValidationException::class, $outcome['thrown'], self::describe($outcome));
        static::assertSame(StringPreparationException::class, $outcome['previous']);
    }

    /**
     * With the function disabled and the polyfill loaded, the polyfill normalises: the ligature becomes "fi", so
     * the name compares equal to its capitalised spelling and the path validates.
     */
    #[Test]
    public function thePolyfillNormalisesWhenIntlIsMissing(): void
    {
        static::assertSame('file', self::outcome('composer', 'step')['returned']);
        static::assertSame(' file ', self::outcome('composer', 'preparer')['returned']);
        static::assertTrue(self::outcome('composer', 'name')['returned']);
        static::assertSame(PathValidationResult::class, self::outcome('composer', 'path')['returned']);
    }

    /**
     * An application installing the library only gets what its require section lists. symfony/string also brings
     * the polyfill through require-dev, so the cases above stay green in this repository even when composer.json no
     * longer requires it: this one asks Composer whether the polyfill is installed for the library itself, and not
     * only for its development.
     */
    #[Test]
    public function thePolyfillIsARuntimeDependency(): void
    {
        static::assertTrue(InstalledVersions::isInstalled('symfony/polyfill-intl-normalizer', false));
    }

    /**
     * Runs the child script once per autoloader and returns what one of its scenarios produced.
     *
     * The child prints its JSON on stdout and any diagnostic on stderr (display_errors=stderr), read apart: a notice,
     * a deprecation or a debugger message the child prints cannot corrupt the JSON, and both outputs are shown when
     * the child fails or prints no JSON.
     *
     * @return array{returned: mixed, thrown: ?string, message: ?string, previous: ?string}
     */
    private static function outcome(string $autoload, string $scenario): array
    {
        if (! isset(self::$outcomes[$autoload])) {
            $process = proc_open(
                [
                    PHP_BINARY,
                    '-d',
                    'disable_functions=normalizer_normalize',
                    '-d',
                    'display_errors=stderr',
                    __DIR__ . '/without-normalizer.php',
                    $autoload,
                ],
                [
                    1 => ['pipe', 'w'],
                    2 => ['pipe', 'w'],
                ],
                $pipes
            );
            static::assertIsResource($process);
            $output = (string) stream_get_contents($pipes[1]);
            $errors = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            static::assertSame(0, proc_close($process), $output . $errors);
            $outcomes = json_decode($output, true);
            static::assertIsArray($outcomes, $output . $errors);
            self::$outcomes[$autoload] = $outcomes;
        }

        return self::$outcomes[$autoload][$scenario];
    }

    /**
     * @param array{returned: mixed, thrown: ?string, message: ?string, previous: ?string} $outcome
     */
    private static function describe(array $outcome): string
    {
        return json_encode($outcome, JSON_THROW_ON_ERROR);
    }
}
