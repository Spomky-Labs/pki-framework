<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use const E_USER_DEPRECATED;
use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\AttributeValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\MatchingRule\CaseIgnoreMatch;
use SpomkyLabs\Pki\X501\MatchingRule\MatchingRule;
use SpomkyLabs\Pki\X501\StringPrep\Exception\StringPreparationException;
use SpomkyLabs\Pki\X501\StringPrep\InsignificantNonSubstringSpaceStep;
use SpomkyLabs\Pki\X501\StringPrep\StringPreparer;

/**
 * RFC 4518 section 2.6.1 counts a SPACE as a space only when no combining mark follows it, but the preparation
 * handled every SPACE as a space, so two values that differ only in the spaces before a combining mark compared
 * equal. They still do, since a comparison decides whether a certification path validates, but with a deprecation
 * notice: 2.0.0 will keep such a SPACE and tell the two values apart.
 *
 * @internal
 */
final class SpaceBeforeCombiningMarkTest extends TestCase
{
    private const NOTICE = 'Two values that differ only in the spaces before a combining mark compare equal. This is '
        . 'deprecated: in 2.0.0, a space followed by a combining mark will be kept as it is, and such values will '
        . 'compare different.';

    /**
     * @return Iterator<string, array{string, string, string}>
     */
    public static function preparedStrings(): Iterator
    {
        yield 'plain spaces' => ['Victim  Bank', ' victim  bank ', ' victim  bank '];
        yield 'space before a mark' => ["Victim \u{0301}Bank", " victim  \u{0301}bank ", " victim \u{0301}bank "];
        yield 'two spaces before a mark' => [
            "Victim  \u{0301}Bank",
            " victim  \u{0301}bank ",
            " victim   \u{0301}bank ",
        ];
        yield 'leading space before a mark' => [" \u{0301}Bank", " \u{0301}bank ", "  \u{0301}bank "];
        yield 'leading mark' => ["\u{0301}Bank", " \u{0301}bank ", " \u{0301}bank "];
        yield 'acute accent' => ["Victim\u{00B4}Bank", " victim  \u{0301}bank ", " victim \u{0301}bank "];
        yield 'space before an acute accent' => [
            "Victim \u{00B4}Bank",
            " victim  \u{0301}bank ",
            " victim   \u{0301}bank ",
        ];
        yield 'only spaces' => ['   ', '  ', '  '];
    }

    #[Test]
    #[DataProvider('preparedStrings')]
    public function theStrictHandlingKeepsASpaceFollowedByACombiningMark(
        string $value,
        string $default,
        string $strict
    ): void {
        $preparer = StringPreparer::forStringType(Element::TYPE_UTF8_STRING)->withCaseFolding(true);

        static::assertSame($default, $preparer->prepare($value));
        static::assertSame($default, $preparer->withStrictSpaceHandling(false)->prepare($value));
        static::assertSame($strict, $preparer->withStrictSpaceHandling(true)->prepare($value));
        static::assertSame($default, $preparer->prepare($value));

        $rule = CaseIgnoreMatch::create(Element::TYPE_UTF8_STRING);
        static::assertSame($strict, $rule->prepareStrictly($value));
        static::assertSame($default, $rule->prepare($value));
    }

    #[Test]
    public function theStepKeepsTheSpaceOnlyWhenStrict(): void
    {
        static::assertSame(" a  \u{0301}b ", (new InsignificantNonSubstringSpaceStep())->apply(" a  \u{0301}b"));
        static::assertSame(" a   \u{0301}b ", (new InsignificantNonSubstringSpaceStep(true))->apply(" a  \u{0301}b"));
        static::assertSame(' a  b ', (new InsignificantNonSubstringSpaceStep(true))->apply("\u{00A0}a\u{2002}b "));
    }

    /**
     * @return Iterator<string, array{string, string}>
     */
    public static function valuesThatDifferOnlyInTheSpacesBeforeAMark(): Iterator
    {
        yield 'inner space' => ["Victim \u{0301}Bank", "Victim  \u{0301}Bank"];
        yield 'leading space' => ["\u{0301}Bank", " \u{0301}Bank"];
        yield 'acute accent' => ["Victim\u{00B4}Bank", "Victim \u{00B4}Bank"];
        yield 'katakana voiced sound mark' => ["\u{30AB}\u{309B}", "\u{30AB} \u{309B}"];
    }

    #[Test]
    #[DataProvider('valuesThatDifferOnlyInTheSpacesBeforeAMark')]
    public function namesStillCompareEqualWithANotice(string $left, string $right): void
    {
        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): bool => self::dn($left)->equals(
            self::dn($right)
        )));
        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): bool => self::dn($right)->equals(
            self::dn($left)
        )));
    }

    #[Test]
    #[DataProvider('valuesThatDifferOnlyInTheSpacesBeforeAMark')]
    public function rdnsAttributesAndTheRuleStillCompareEqualWithANotice(string $left, string $right): void
    {
        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): bool => RDN::create(
            static::attribute($left)
        )->equals(RDN::create(static::attribute($right)))));
        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): bool => static::attribute($left)->equals(
            static::attribute($right)
        )));
        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): ?bool => CaseIgnoreMatch::create(
            Element::TYPE_UTF8_STRING
        )->compare($left, $right)));
    }

    #[Test]
    public function theStringTypesOfBothSidesAreKept(): void
    {
        $left = static::attribute("Victim \u{0301}Bank");
        $right = static::attribute(
            BMPString::create(mb_convert_encoding("Victim  \u{0301}Bank", 'UCS-2BE', 'UTF-8'))
        );

        static::assertSame([true, [self::NOTICE]], self::collect(static fn (): bool => $left->equals($right)));
        static::assertSame([true, [self::NOTICE]], self::collect(
            static fn (): bool => Name::create(RDN::create($left))->equals(Name::create(RDN::create($right)))
        ));
    }

    #[Test]
    public function aMultiValuedRdnIsComparedAsASet(): void
    {
        $one = static::attribute("Victim \u{0301}Bank");
        $two = static::attribute("Victim  \u{0301}Bank");

        static::assertSame([true, []], self::collect(
            static fn (): bool => RDN::create($one, $two)->equals(RDN::create($two, $one))
        ));
        static::assertSame([true, [self::NOTICE]], self::collect(
            static fn (): bool => RDN::create($one, $one)->equals(RDN::create($two, $one))
        ));
    }

    /**
     * @return Iterator<string, array{string, string, bool}>
     */
    public static function comparisonsThatDoNotChange(): Iterator
    {
        yield 'the same value' => ["Victim \u{0301}Bank", "Victim \u{0301}Bank", true];
        yield 'the same acute accent' => ["O\u{00B4}Brien", "O\u{00B4}Brien", true];
        yield 'in another case' => ["Victim \u{0301}Bank", "VICTIM \u{0301}BANK", true];
        yield 'plain spaces' => ['Victim Bank', '  Victim   Bank ', true];
        yield 'composed and decomposed' => ["Caf\u{00E9}", "Cafe\u{0301}", true];
        yield 'another value' => ["Victim \u{0301}Bank", "Victim \u{0301}Bonk", false];
        yield 'a mark that is not after a space' => ["Victim\u{0301}Bank", "Victim \u{0301}Bank", false];
    }

    #[Test]
    #[DataProvider('comparisonsThatDoNotChange')]
    public function aComparisonThatDoesNotChangeIsSilent(string $left, string $right, bool $equal): void
    {
        static::assertSame([$equal, []], self::collect(static fn (): bool => self::dn($left)->equals(
            self::dn($right)
        )));
        static::assertSame([$equal, []], self::collect(static fn (): bool => RDN::create(
            static::attribute($left)
        )->equals(RDN::create(static::attribute($right)))));
        static::assertSame([$equal, []], self::collect(static fn (): bool => static::attribute($left)->equals(
            static::attribute($right)
        )));
        static::assertSame([$equal, []], self::collect(static fn (): ?bool => CaseIgnoreMatch::create(
            Element::TYPE_UTF8_STRING
        )->compare($left, $right)));
    }

    #[Test]
    public function aNameThatDiffersInAnotherRdnIsSilent(): void
    {
        static::assertSame([false, []], self::collect(
            static fn (): bool => self::dn("Victim \u{0301}Bank")->equals(self::dn("Victim  \u{0301}Bank", 'Other CA'))
        ));
    }

    #[Test]
    public function aNameComparedRdnByRdnRaisesTheNoticeOnlyWhenItEndsEqual(): void
    {
        $name = static fn (string $organization, string $other): Name => Name::create(
            RDN::create(self::keyless($other)),
            RDN::create(static::attribute($organization))
        );

        static::assertSame([false, []], self::collect(
            static fn (): bool => $name("Victim \u{0301}Bank", 'x')->equals($name("Victim  \u{0301}Bank", 'y'))
        ));
        static::assertSame([true, [self::NOTICE]], self::collect(
            static fn (): bool => $name("Victim \u{0301}Bank", 'x')->equals($name("Victim  \u{0301}Bank", 'X'))
        ));
        static::assertSame([true, []], self::collect(
            static fn (): bool => $name("Victim \u{0301}Bank", 'x')->equals($name("Victim \u{0301}Bank", 'X'))
        ));
    }

    #[Test]
    public function anRdnComparedPairByPairRaisesTheNoticeOnlyWhenItEndsEqual(): void
    {
        $rdn = static fn (string $organization, string $other): RDN => RDN::create(
            static::attribute($organization),
            self::keyless($other)
        );

        static::assertSame([false, []], self::collect(
            static fn (): bool => $rdn("Victim \u{0301}Bank", 'x')->equals($rdn("Victim  \u{0301}Bank", 'y'))
        ));
        static::assertSame([true, [self::NOTICE]], self::collect(
            static fn (): bool => $rdn("Victim \u{0301}Bank", 'x')->equals($rdn("Victim  \u{0301}Bank", 'X'))
        ));
        static::assertSame([true, [self::NOTICE]], self::collect(
            static fn (): bool => Name::create($rdn("Victim \u{0301}Bank", 'x'))->equals(
                Name::create($rdn("Victim  \u{0301}Bank", 'X'))
            )
        ));
    }

    #[Test]
    public function aComparisonThatThrowsStopsDeferringTheNotice(): void
    {
        $unprepared = 'a' . str_repeat("\u{0301}\u{0316}", 16);
        $name = static fn (string $organization): Name => Name::create(
            RDN::create(static::attribute($unprepared)),
            RDN::create(static::attribute($organization))
        );

        static::assertSame([StringPreparationException::class, []], self::collect(static function () use ($name) {
            try {
                return $name("Victim \u{0301}Bank")->equals($name("Victim  \u{0301}Bank"));
            } catch (StringPreparationException $e) {
                return $e::class;
            }
        }));
        static::assertSame([true, [self::NOTICE]], self::collect(
            static fn (): bool => self::dn("Victim \u{0301}Bank")->equals(self::dn("Victim  \u{0301}Bank"))
        ));
    }

    #[Test]
    public function aValueIsPreparedStrictlyOnceHoweverOftenItIsCompared(): void
    {
        CountingCaseIgnoreMatch::$preparedStrictly = 0;
        $left = self::countedRdn(' ');
        $right = self::countedRdn('  ');
        $leftName = Name::create($left);
        $rightName = Name::create($right);

        [, $notices] = self::collect(static function () use ($left, $right, $leftName, $rightName): void {
            for ($i = 0; $i < 50; ++$i) {
                static::assertTrue($left->equals($right));
                static::assertTrue($leftName->equals($rightName));
            }
        });

        static::assertCount(100, $notices);
        static::assertSame(20, CountingCaseIgnoreMatch::$preparedStrictly);
    }

    #[Test]
    public function aValueWithNoSpaceBeforeAMarkIsNotPreparedStrictly(): void
    {
        CountingCaseIgnoreMatch::$preparedStrictly = 0;
        $left = self::countedRdn(' ', '');
        $right = self::countedRdn('  ', '');

        static::assertSame([true, []], self::collect(
            static fn (): bool => $left->equals($right) && Name::create($left)->equals(Name::create($right))
        ));
        static::assertSame(0, CountingCaseIgnoreMatch::$preparedStrictly);
    }

    #[Test]
    public function theComparisonKeysDoNotChange(): void
    {
        $left = static::attribute("Victim \u{0301}Bank");
        $right = static::attribute("Victim  \u{0301}Bank");

        $prefix = AttributeType::OID_ORGANIZATION_NAME . "\0" . CaseIgnoreMatch::class . "\0";
        static::assertSame($prefix . " victim  \u{0301}bank ", $left->comparisonKey());
        static::assertSame($prefix . " victim  \u{0301}bank ", $right->comparisonKey());
        static::assertSame($prefix . " victim \u{0301}bank ", $left->strictComparisonKey());
        static::assertSame($prefix . " victim   \u{0301}bank ", $right->strictComparisonKey());
        static::assertSame(
            static::attribute('Victim Bank')->comparisonKey(),
            static::attribute('Victim Bank')->strictComparisonKey()
        );
    }

    private static function dn(string $organization, string $commonName = 'Issuing CA'): Name
    {
        return Name::create(
            RDN::create(static::attribute($organization)),
            RDN::create(
                AttributeTypeAndValue::create(
                    AttributeType::create(AttributeType::OID_COMMON_NAME),
                    AttributeValue::fromASN1ByOID(
                        AttributeType::OID_COMMON_NAME,
                        UTF8String::create($commonName)->asUnspecified()
                    )
                )
            )
        );
    }

    /**
     * An attribute compared under a rule that gives no comparison key, so that its RDN and its name are compared
     * pair by pair.
     */
    private static function keyless(string $value): AttributeTypeAndValue
    {
        $oid = '1.3.6.1.4.1.99999.3';

        return AttributeTypeAndValue::create(
            AttributeType::create($oid),
            RuleBoundAttributeValue::create($oid, $value, new class() extends MatchingRule {
                public function compare(string $assertion, string $value): bool
                {
                    return strcasecmp($assertion, $value) === 0;
                }
            })
        );
    }

    /**
     * An RDN of ten values under a rule that counts its preparations, each with the given spaces and then the given
     * mark.
     */
    private static function countedRdn(string $spaces, string $mark = "\u{0301}"): RDN
    {
        $oid = '1.3.6.1.4.1.99999.4';
        $attributes = [];
        for ($i = 0; $i < 10; ++$i) {
            $attributes[] = AttributeTypeAndValue::create(
                AttributeType::create($oid),
                RuleBoundAttributeValue::create($oid, "x{$spaces}{$mark}y{$i}", CountingCaseIgnoreMatch::create())
            );
        }

        return RDN::create(...$attributes);
    }

    private static function attribute(string|Element $value): AttributeTypeAndValue
    {
        $element = $value instanceof Element ? $value : UTF8String::create($value);

        return AttributeTypeAndValue::create(
            AttributeType::create(AttributeType::OID_ORGANIZATION_NAME),
            AttributeValue::fromASN1ByOID(AttributeType::OID_ORGANIZATION_NAME, $element->asUnspecified())
        );
    }

    /**
     * @return array{mixed, list<string>}
     */
    private static function collect(callable $compare): array
    {
        $notices = [];
        set_error_handler(static function (int $errno, string $message) use (&$notices): bool {
            $notices[] = $message;
            return true;
        }, E_USER_DEPRECATED);

        try {
            $result = $compare();
        } finally {
            restore_error_handler();
        }

        return [$result, $notices];
    }
}
