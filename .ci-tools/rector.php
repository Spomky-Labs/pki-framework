<?php

declare(strict_types=1);

use Rector\Config\RectorConfig;
use Rector\PHPUnit\CodeQuality\Rector\Class_\PreferPHPUnitThisCallRector;
use Rector\PHPUnit\CodeQuality\Rector\ClassMethod\DataProviderArrayItemsNewLinedRector;
use Rector\PHPUnit\Set\PHPUnitSetList;
use Rector\Set\ValueObject\SetList;
use Rector\TypeDeclaration\Rector\Class_\AddTestsVoidReturnTypeWhereNoReturnRector;
use Rector\ValueObject\PhpVersion;

$builder = RectorConfig::configure();
// PHPUnit is not a dependency of the project: it comes with the phpqa image. Loading its autoloader at bootstrap lets
// Rector see PHPUnit\Framework\TestCase; without it, the parent::setUp() and parent::tearDown() calls of the tests
// look like calls to a missing parent and RemoveParentCallWithoutParentRector removes them.
if (file_exists('/tools/.composer/vendor-bin/phpunit/vendor/autoload.php')) {
    $builder->withBootstrapFiles(['/tools/.composer/vendor-bin/phpunit/vendor/autoload.php']);
}
$builder->withSets([
    SetList::DEAD_CODE,
    PHPUnitSetList::PHPUNIT_CODE_QUALITY,
    PHPUnitSetList::ANNOTATIONS_TO_ATTRIBUTES,
]);
$builder->withPhpSets(php81: true);
$builder->withRules([AddTestsVoidReturnTypeWhereNoReturnRector::class]);
$builder->withComposerBased(phpunit: true);
$builder->withPhpVersion(PhpVersion::PHP_81);
$builder->withPaths([
    __DIR__ . '/../src',
    __DIR__ . '/../tests',
    __DIR__ . '/../castor.php',
    __DIR__ . '/ecs.php',
    __DIR__ . '/rector.php',
]);
$builder->withSkip([DataProviderArrayItemsNewLinedRector::class, PreferPHPUnitThisCallRector::class]);
$builder->withParallel();
$builder->withImportNames();

return $builder;
