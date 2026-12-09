# SPDX-License-Identifier: Apache-2.0
"""Read-only helpers over python-hcl2's lark syntax trees; nothing here evaluates an expression."""
from collections.abc import Iterator

from lark import Token, Tree

HclTree = Tree[Token]


def nodes(tree: HclTree, kind: str) -> list[HclTree]:
    """Direct children of `tree` that are subtrees named `kind`."""
    return [child for child in tree.children if isinstance(child, Tree) and child.data == kind]


def identifier(tree: object) -> str | None:
    """The name of a plain `identifier` node; None for any other shape."""
    if isinstance(tree, Tree) and tree.data == "identifier" and len(tree.children) == 1:
        return str(tree.children[0])
    return None


def attribute_pairs(body: HclTree) -> Iterator[tuple[str | None, HclTree | None]]:
    """(name, expression) of every attribute of `body` in source order.

    The name is None when it is not a plain identifier, the expression None when it is not a subtree;
    callers decide whether that (or a repeated name) refuses the input or is skipped.
    """
    for attribute in nodes(body, "attribute"):
        expression = attribute.children[-1]
        yield identifier(attribute.children[0]), expression if isinstance(expression, Tree) else None
