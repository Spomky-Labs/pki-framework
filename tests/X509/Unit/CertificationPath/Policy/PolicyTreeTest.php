<?php

declare(strict_types=1);

namespace SpomkyLabs\Pki\Test\X509\Unit\CertificationPath\Policy;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\CPSQualifier;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\PolicyInformation;
use SpomkyLabs\Pki\X509\CertificationPath\Policy\PolicyNode;
use SpomkyLabs\Pki\X509\CertificationPath\Policy\PolicyTree;

/**
 * @internal
 */
final class PolicyTreeTest extends TestCase
{
    /**
     * Cover edge case where root node is pruned.
     */
    #[Test]
    public function nodesAtDepthNoRoot(): void
    {
        $tree = PolicyTree::create(PolicyNode::anyPolicyNode());
        $obj = new ReflectionClass($tree);
        $prop = $obj->getProperty('root');
        $prop->setValue($tree, null);
        static::assertEmpty($tree->policiesAtDepth(1));
    }

    /**
     * Cover edge case where root node is pruned.
     */
    #[Test]
    public function validPolicyNodeSetNoRoot(): void
    {
        $tree = PolicyTree::create(PolicyNode::anyPolicyNode());
        $obj = new ReflectionClass($tree);
        $prop = $obj->getProperty('root');
        $prop->setValue($tree, null);
        $mtd = $obj->getMethod('validPolicyNodeSet');
        static::assertEmpty($mtd->invoke($tree));
    }

    /**
     * Cover edge case where root node is pruned.
     */
    #[Test]
    public function pruneNoRoot(): void
    {
        $tree = PolicyTree::create(PolicyNode::anyPolicyNode());
        $obj = new ReflectionClass($tree);
        $prop = $obj->getProperty('root');
        $prop->setValue($tree, null);
        $mtd = $obj->getMethod('pruneTree');
        static::assertSame(0, $mtd->invoke($tree, 0));
    }

    /**
     * Cover edge case where root node is pruned.
     */
    #[Test]
    public function anchorDomainPoliciesNoRoot(): void
    {
        static::assertSame([], PolicyTree::create(null)->anchorDomainPolicies(1));
    }

    #[Test]
    public function anchorDomainPoliciesListEachPolicyOnceWithItsFirstQualifiers(): void
    {
        $first = CPSQualifier::create('https://first.example/cps');
        $root = PolicyNode::anyPolicyNode();
        $any = PolicyNode::anyPolicyNode();
        $policy = PolicyNode::create('1.3.6.1.3.1', [$first], ['1.3.6.1.3.1']);
        $root->addChild($any)
            ->addChild($policy);
        $any->addChild(
            PolicyNode::create('1.3.6.1.3.1', [CPSQualifier::create('https://second.example/cps')], ['1.3.6.1.3.1'])
        );
        $policy->addChild(PolicyNode::create('1.3.6.1.3.1', [], ['1.3.6.1.3.1']));

        $policies = PolicyTree::create($root)->anchorDomainPolicies(2);

        static::assertCount(1, $policies);
        static::assertSame('1.3.6.1.3.1', $policies[0]->oid());
        static::assertSame([$first], $policies[0]->qualifiers());
    }

    #[Test]
    public function anchorDomainPoliciesListAnyPolicyOnlyAtTheEndEntityDepth(): void
    {
        $root = PolicyNode::anyPolicyNode();
        $root->addChild(PolicyNode::anyPolicyNode());
        $tree = PolicyTree::create($root);

        static::assertSame([PolicyInformation::OID_ANY_POLICY], array_map(
            static fn (PolicyInformation $policy) => $policy->oid(),
            $tree->anchorDomainPolicies(1)
        ));
        static::assertSame([], $tree->anchorDomainPolicies(2));
    }

    #[Test]
    public function anchorDomainPoliciesNeedAnAnyPolicyRoot(): void
    {
        $root = PolicyNode::create('1.3.6.1.3.1', [], ['1.3.6.1.3.1']);
        $root->addChild(PolicyNode::create('1.3.6.1.3.1', [], ['1.3.6.1.3.1']));

        static::assertSame([], PolicyTree::create($root)->anchorDomainPolicies(1));
    }
}
