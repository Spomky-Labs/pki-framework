<?php

declare(strict_types=1);

use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\StringPrep\NormalizeStep;
use SpomkyLabs\Pki\X501\StringPrep\StringPreparer;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

/**
 * Child script of MissingNormalizerTest: runs each name comparison scenario and prints what came out of it as JSON.
 *
 * The test starts it with normalizer_normalize() disabled, as on a runtime without intl. Given "library", it
 * autoloads the classes of the library and of brick/math only, as an application whose autoloader leaves
 * symfony/polyfill-intl-normalizer out would. Given "composer", it uses the Composer autoloader of the project, which
 * loads the polyfill.
 */
$root = dirname(__DIR__, 3);
if (($argv[1] ?? '') === 'composer') {
    require $root . '/vendor/autoload.php';
} else {
    $prefixes = [
        'SpomkyLabs\\Pki\\' => $root . '/src/',
        'Brick\\Math\\' => $root . '/vendor/brick/math/src/',
    ];
    spl_autoload_register(static function (string $class) use ($prefixes): void {
        foreach ($prefixes as $prefix => $directory) {
            if (str_starts_with($class, $prefix)) {
                $file = $directory . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
                if (is_file($file)) {
                    require $file;
                }
                return;
            }
        }
    });
}

$run = static function (callable $scenario): array {
    try {
        $value = $scenario();

        return [
            'returned' => is_object($value) ? $value::class : $value,
            'thrown' => null,
            'message' => null,
            'previous' => null,
        ];
    } catch (Throwable $e) {
        return [
            'returned' => null,
            'thrown' => $e::class,
            'message' => $e->getMessage(),
            'previous' => $e->getPrevious() === null ? null : $e->getPrevious()::class,
        ];
    }
};

$certificate = static fn (string $name): Certificate => Certificate::fromPEM(
    PEM::fromFile($root . '/tests/assets/certs/' . $name . '.pem')
);

echo json_encode([
    'step' => $run(static fn (): string => (new NormalizeStep())->apply("\u{FB01}le")),
    'preparer' => $run(
        static fn (): string => StringPreparer::forStringType(Element::TYPE_UTF8_STRING)->prepare("\u{FB01}le")
    ),
    'name' => $run(static fn (): bool => Name::fromString("cn=\u{FB01}le")->equals(Name::fromString('cn=FILE'))),
    'path' => $run(static fn (): object => CertificationPath::create(
        $certificate('acme-ca'),
        $certificate('acme-interm-ecdsa'),
        $certificate('acme-ecdsa')
    )->validate(
        PathValidationConfig::defaultConfig()->withDateTime(new DateTimeImmutable('2025-01-01', new DateTimeZone('UTC')))
    )),
], \JSON_THROW_ON_ERROR);
