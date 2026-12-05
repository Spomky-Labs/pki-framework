<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X501\Regression;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SpomkyLabs\Pki\X501\ASN1\AttributeType;
use SpomkyLabs\Pki\X501\ASN1\AttributeTypeAndValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\CommonNameValue;
use SpomkyLabs\Pki\X501\ASN1\AttributeValue\OrganizationNameValue;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\ASN1\RDN;
use SpomkyLabs\Pki\X501\MatchingRule\MatchingRule;
use SpomkyLabs\Pki\X501\StringPrep\Exception\StringPreparationException;

/**
 * Every Name::equals() call prepared every attribute value of both names afresh, running the whole RFC 4518
 * preparation again, although a name never changes. The certification path builder compares one issuer name with
 * every candidate subject at every step and checks whether each candidate is self-issued, so a bundle of a few
 * kilobytes of certificates with long names cost seconds of preparation before any signature was checked.
 *
 * The normalisation also costs time quadratic in the length of a run of combining marks, and nothing bounded it: a
 * single attribute value of 40 kilobytes cost a quarter of a second to prepare, every time it was compared.
 *
 * @internal
 */
final class NameComparisonCostTest extends TestCase
{
    private const OID = '1.3.6.1.4.1.99999.2';

    protected function setUp(): void
    {
        CountingCaseIgnoreMatch::$prepared = 0;
    }

    #[Test]
    public function eachValueIsPreparedOnceHoweverOftenTheNamesAreCompared(): void
    {
        $a = self::countedName('A0', 20);
        $b = self::countedName('A1', 20);
        $same = self::countedName('A0', 20);

        for ($i = 0; $i < 100; ++$i) {
            static::assertFalse($a->equals($b));
            static::assertFalse($b->equals($a));
            static::assertTrue($a->equals($same));
        }

        // three names of twenty values each
        static::assertSame(60, CountingCaseIgnoreMatch::$prepared);
    }

    #[Test]
    public function thirtyCombiningMarksInARowArePrepared(): void
    {
        $value = 'a' . str_repeat("\u{0301}\u{0316}", 15);

        static::assertTrue(self::cn($value)->equals(self::cn($value)));
    }

    #[Test]
    public function aLongValueMadeOfShortRunsOfMarksIsPrepared(): void
    {
        $value = str_repeat('a' . str_repeat("\u{0301}\u{0316}", 15), 100);

        static::assertTrue(self::cn($value)->equals(self::cn($value)));
        static::assertFalse(self::cn($value)->equals(self::cn($value . 'b')));
    }

    #[Test]
    public function thirtyOneCombiningMarksInARowAreRefused(): void
    {
        $value = 'a' . str_repeat("\u{0301}\u{0316}", 15) . "\u{0301}";

        $this->expectException(StringPreparationException::class);
        $this->expectExceptionMessage('String carries a run of more than 30 combining marks.');

        self::cn($value)->equals(self::cn('a'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function runsOfCodePointsNormalisedToMarks(): iterable
    {
        // U+FF9E and U+FF9F are letters that normalise to the combining katakana sound marks
        yield 'halfwidth voiced sound marks' => ['a' . str_repeat("\u{0301}\u{FF9E}", 15) . "\u{FF9E}"];
        yield 'halfwidth semi-voiced sound marks' => ['a' . str_repeat("\u{FF9F}\u{0316}", 16)];
        // a mark of Unicode 16, which an older PCRE does not know
        yield 'a mark newer than the regular expression library' => ['a' . str_repeat("\u{0301}\u{0897}", 16)];
    }

    #[Test]
    #[DataProvider('runsOfCodePointsNormalisedToMarks')]
    public function aRunOfCodePointsNormalisedToMarksIsRefused(string $value): void
    {
        $this->expectException(StringPreparationException::class);
        $this->expectExceptionMessage('String carries a run of more than 30 combining marks.');

        self::cn($value)->equals(self::cn('a'));
    }

    #[Test]
    public function halfwidthKatakanaIsStillEqualToItsFullwidthForm(): void
    {
        static::assertTrue(self::cn("\u{FF76}\u{FF9E}\u{FF7D}")->equals(self::cn("\u{30AC}\u{30B9}")));
        $thirty = 'a' . str_repeat("\u{0301}\u{FF9E}", 15);
        static::assertTrue(self::cn($thirty)->equals(self::cn($thirty)));
    }

    #[Test]
    public function theOrderOfTheAttributesOfAnRDNStillDoesNotCount(): void
    {
        $left = Name::create(RDN::fromAttributeValues(
            OrganizationNameValue::create('One'),
            OrganizationNameValue::create('Two')
        ), RDN::fromAttributeValues(CommonNameValue::create('Three')));
        $right = Name::create(RDN::fromAttributeValues(
            OrganizationNameValue::create('TWO'),
            OrganizationNameValue::create('one')
        ), RDN::fromAttributeValues(CommonNameValue::create('three')));

        static::assertTrue($left->equals($right));
        static::assertTrue($right->equals($left));
    }

    #[Test]
    public function theBoundariesBetweenRDNsStillCount(): void
    {
        $left = Name::create(
            RDN::fromAttributeValues(OrganizationNameValue::create('a'), OrganizationNameValue::create('b')),
            RDN::fromAttributeValues(OrganizationNameValue::create('c'))
        );
        $right = Name::create(
            RDN::fromAttributeValues(OrganizationNameValue::create('a')),
            RDN::fromAttributeValues(OrganizationNameValue::create('b'), OrganizationNameValue::create('c'))
        );

        static::assertFalse($left->equals($right));
        static::assertFalse($right->equals($left));
    }

    #[Test]
    public function theOrderOfTheRDNsStillCounts(): void
    {
        $left = Name::fromString('cn=a,o=b');
        $right = Name::fromString('o=b,cn=a');

        static::assertFalse($left->equals($right));
    }

    #[Test]
    public function aNameWithAnUncomparableValueStillAnswersWhereItDid(): void
    {
        // the RDNs are compared from the last one, so a difference there is found before the uncomparable value
        $uncomparable = Name::fromString("o=One,cn=Acme\u{E000}");
        $different = Name::fromString('o=Two,cn=Acme');

        static::assertFalse($uncomparable->equals($different));
        static::assertFalse(Name::fromString('cn=Acme')->equals($uncomparable));

        $this->expectException(StringPreparationException::class);
        $uncomparable->equals(Name::fromString('o=One,cn=Acme'));
    }

    #[Test]
    public function aComparedNameIsStillEqualToAFreshCopy(): void
    {
        $compared = Name::fromString('cn=Acme,o=Acme Bank,c=FI');
        static::assertTrue($compared->equals(Name::fromString('CN=ACME,O=ACME  BANK,C=fi')));

        // what a comparison learns about a name is not kept in the name, so == still sees two equal objects
        static::assertEquals(Name::fromString('cn=Acme,o=Acme Bank,c=FI'), $compared);
    }

    #[Test]
    public function aMatchingRuleThatCannotNameItsValuesIsStillUsed(): void
    {
        $left = Name::create(RDN::create(self::keyless('Value'), self::keyless('Other')));
        $right = Name::create(RDN::create(self::keyless('OTHER'), self::keyless('value')));

        static::assertTrue($left->equals($right));
        static::assertFalse($left->equals(Name::create(RDN::create(self::keyless('Value'), self::keyless('x')))));
    }

    private static function cn(string $value): Name
    {
        return Name::create(RDN::fromAttributeValues(CommonNameValue::create($value)));
    }

    /**
     * A name of the given number of RDNs, the first one carrying the given value and the others a constant one.
     */
    private static function countedName(string $first, int $rdns): Name
    {
        $list = [RDN::create(self::counted($first))];
        for ($i = 1; $i < $rdns; ++$i) {
            $list[] = RDN::create(self::counted('x'));
        }

        return Name::create(...$list);
    }

    private static function counted(string $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::create(self::OID),
            RuleBoundAttributeValue::create(self::OID, $value, CountingCaseIgnoreMatch::create())
        );
    }

    private static function keyless(string $value): AttributeTypeAndValue
    {
        return AttributeTypeAndValue::create(
            AttributeType::create(self::OID),
            RuleBoundAttributeValue::create(self::OID, $value, new NameComparisonCostTest_KeylessRule())
        );
    }
}

/**
 * A case insensitive rule that, like a rule declared outside the package, gives no comparison key.
 */
final class NameComparisonCostTest_KeylessRule extends MatchingRule
{
    public function compare(string $assertion, string $value): bool
    {
        return strcasecmp($assertion, $value) === 0;
    }
}
