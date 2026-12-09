# SPDX-License-Identifier: Apache-2.0
"""Read-only evaluation of the tiny Terraform expression subset Nimbus can see through.

Supported, exactly: plain literals, `var.NAME`, `local.NAME` and string templates whose every
`${...}` is a single `var.`/`local.` reference resolving to a string, integer or bool. Nothing
else is evaluated (no functions, operators, indexing, conditionals, heredocs, directives).

A resolved expression is wrapped in `Resolved`: it carries the value for matching and compliance
reads and the original tree for positions. It is never a license to rewrite the source: in-place
edits of an attribute whose expression is a `Resolved` are refused by `hcl_patch`.
"""
import json
import math
from collections.abc import Mapping
from enum import Enum
from typing import Final

import hcl2
from lark import Token, Tree
from lark.exceptions import LarkError

from nimbus.errors import NimbusError
from nimbus.hcl_tree import HclTree, attribute_pairs, identifier, nodes


class NotLiteral(Enum):
    """The single marker for "not a plain or resolvable literal"; compare with `is NOT_LITERAL`."""
    NOT_LITERAL = "NOT_LITERAL"

    def __repr__(self) -> str:
        return "NOT_LITERAL"


NOT_LITERAL: Final = NotLiteral.NOT_LITERAL
Scalar = str | bool | int | float | None
Value = str | bool | int | float
MAX_LOCAL_PASSES = 20
MAX_RESOLVED_CHARS = 4096
TYPE_NAMES = ("string", "number", "bool")


def _json_string(raw: str) -> str | None:
    """The value of the HCL string body `raw` (JSON escapes), or None when it is not a valid body."""
    try:
        value = json.loads('"' + raw + '"')
    except ValueError:
        return None
    return value if isinstance(value, str) else None


def strict_literal_string(tree: HclTree) -> str | None:
    """A plain quoted string without templates or heredocs; never sees through `Resolved`."""
    if tree.data == "expr_term" and len(tree.children) == 1 and isinstance(tree.children[0], Tree):
        tree = tree.children[0]
    if tree.data != "string":
        return None
    # Only plain quoted string parts are accepted, never templates/heredocs.
    if any(isinstance(n, Tree) and n.data not in ("string", "string_part")
           for n in tree.iter_subtrees()):
        return None
    parts = nodes(tree, "string_part")
    if any(any(not isinstance(c, Token) for c in part.children) for part in parts):
        return None
    raw = "".join(str(c) for part in parts for c in part.children)
    if "${" in raw or "%{" in raw:
        return None
    return _json_string(raw)


def strict_literal_value(tree: HclTree) -> Scalar | NotLiteral:
    """A plain string, bool, null or (signed) number; NOT_LITERAL for anything else (also `Resolved`)."""
    text = strict_literal_string(tree)
    if text is not None:
        return text
    sign = 1
    if tree.data == "unary_op" and len(tree.children) == 2 and str(tree.children[0]) == "-":
        operand = tree.children[1]
        if not isinstance(operand, Tree):
            return NOT_LITERAL
        sign, tree = -1, operand
    if tree.data != "expr_term" or len(tree.children) != 1 or not isinstance(tree.children[0], Tree):
        return NOT_LITERAL
    node = tree.children[0]
    if len(node.children) != 1 or not isinstance(node.children[0], Token):
        return NOT_LITERAL
    raw = str(node.children[0])
    if node.data == "literal_value" and sign == 1:
        return {"true": True, "false": False, "null": None}.get(raw, NOT_LITERAL)
    try:
        if node.data == "int_lit":
            return sign * int(raw, 10)
        if node.data == "float_lit":
            return sign * float(raw)
    except ValueError:
        pass
    return NOT_LITERAL


def plain_traversal(tree: HclTree) -> tuple[str, ...] | None:
    """Names of a plain `a.b.c` reference; None for any other expression shape."""
    names: list[str] = []
    while True:
        if tree.data != "expr_term" or len(tree.children) != 1 or not isinstance(tree.children[0], Tree):
            return None
        node = tree.children[0]
        name = identifier(node)
        if name is not None:
            names.append(name)
            return tuple(reversed(names))
        if node.data != "get_attr_expr_term" or len(node.children) != 2:
            return None
        base, step = node.children
        ids = nodes(step, "identifier") if isinstance(step, Tree) and step.data == "get_attr" else []
        if not isinstance(base, Tree) or len(ids) != 1 or len(ids[0].children) != 1:
            return None
        names.append(str(ids[0].children[0]))
        tree = base


class Resolved(Tree[Token]):
    """An expression whose value was read through variables/locals; positions come from `origin`."""

    def __init__(self, origin: HclTree, value: Value):
        super().__init__("resolved", [origin], origin.meta)
        self.origin = origin
        self.value = value


def _render(value: Scalar) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int)):
        return str(value)
    return None


def _reference(tree: HclTree, scope: Mapping[str, Scalar]) -> Scalar | NotLiteral:
    names = plain_traversal(tree)
    if names is None or len(names) != 2 or names[0] not in ("var", "local"):
        return NOT_LITERAL
    value = scope.get(f"{names[0]}.{names[1]}")
    return NOT_LITERAL if value is None else value


def _template(tree: HclTree, scope: Mapping[str, Scalar]) -> Scalar | NotLiteral:
    string = tree.children[0]
    if not isinstance(string, Tree) or string.data != "string":
        return NOT_LITERAL
    pieces: list[Scalar] = []
    all_parts = nodes(string, "string_part")
    for part in all_parts:
        children = part.children
        if len(children) == 1 and isinstance(children[0], Tree) and children[0].data == "interpolation":
            inner = [c for c in children[0].children if isinstance(c, Tree)]
            if len(inner) != 1 or any(isinstance(c, Token) and str(c) not in ("${", "}")
                                      for c in children[0].children):
                return NOT_LITERAL
            piece = _reference(inner[0], scope)
        elif not children or any(not isinstance(c, Token) or c.type != "STRING_CHARS" for c in children):
            return NOT_LITERAL  # escaped interpolation, directives, nested trees
        else:
            text = _json_string("".join(str(c) for c in children))
            piece = NOT_LITERAL if text is None else text
        if piece is NOT_LITERAL:
            return NOT_LITERAL
        pieces.append(piece)
    if not pieces:
        return NOT_LITERAL
    if len(all_parts) == 1 and not isinstance(all_parts[0].children[0], Token):
        return pieces[0]  # a lone `"${x}"` is the value itself
    texts: list[str] = []
    for piece in pieces:
        text = _render(piece)
        if text is None:
            return NOT_LITERAL
        texts.append(text)
    if sum(len(text) for text in texts) > MAX_RESOLVED_CHARS:
        return NOT_LITERAL  # a chain of self-doubling locals must not grow without bound
    return "".join(texts)


def resolve(tree: HclTree, scope: Mapping[str, Scalar]) -> Scalar | NotLiteral:
    """The value of `tree` under `scope` (keys `var.NAME`/`local.NAME`) or NOT_LITERAL."""
    if isinstance(tree, Resolved):
        return tree.value
    plain = strict_literal_value(tree)
    if plain is not NOT_LITERAL:
        return plain
    if not scope:
        return NOT_LITERAL
    if tree.data != "expr_term" or len(tree.children) != 1 or not isinstance(tree.children[0], Tree):
        return NOT_LITERAL
    if tree.children[0].data == "string":
        return _template(tree, scope)
    return _reference(tree, scope)


def _blocks(tree: HclTree, kind: str) -> list[tuple[tuple[str, ...], HclTree]]:
    """(labels, body) of every top-level block of `kind` in a parsed file."""
    found = []
    for body in nodes(tree, "body"):
        for block in nodes(body, "block"):
            trees = [c for c in block.children if isinstance(c, Tree)]
            if len(trees) < 2 or identifier(trees[0]) != kind:
                continue
            labels: list[str] = []
            for label in trees[1:-1]:
                text = strict_literal_string(label) if label.data == "string" else None
                if text is None:
                    break
                labels.append(text)
            else:
                found.append((tuple(labels), trees[-1]))
    return found


def _attributes(body: HclTree) -> dict[str, HclTree]:
    """Plain-identifier attributes of a body; the first of a repeated name wins (HCL refuses those anyway)."""
    attrs: dict[str, HclTree] = {}
    for name, expression in attribute_pairs(body):
        if name is not None and expression is not None and name not in attrs:
            attrs[name] = expression
    return attrs


def variable_names(tree: HclTree) -> list[str]:
    """Names of every `variable "NAME"` block of one parsed file."""
    return [labels[0] for labels, _ in _blocks(tree, "variable") if len(labels) == 1]


def variable_defaults(tree: HclTree) -> dict[str, Value]:
    """`default` of each variable whose default is a plain string/number/bool literal."""
    defaults: dict[str, Value] = {}
    for labels, body in _blocks(tree, "variable"):
        expression = _attributes(body).get("default")
        if len(labels) != 1 or expression is None:
            continue
        value = strict_literal_value(expression)
        if value is not NOT_LITERAL and value is not None:
            defaults[labels[0]] = value
    return defaults


def variable_types(tree: HclTree) -> dict[str, str]:
    """Declared `type` of each variable when it is exactly `string`, `number` or `bool`."""
    types: dict[str, str] = {}
    for labels, body in _blocks(tree, "variable"):
        expression = _attributes(body).get("type")
        names = plain_traversal(expression) if expression is not None else None
        if len(labels) == 1 and names is not None and len(names) == 1 and names[0] in TYPE_NAMES:
            types[labels[0]] = names[0]
    return types


def local_values(tree: HclTree) -> dict[str, HclTree]:
    """Expression of each local of one parsed file (a name declared twice is dropped)."""
    values: dict[str, HclTree] = {}
    dropped: set[str] = set()
    for _, body in _blocks(tree, "locals"):
        for name, expression in _attributes(body).items():
            if name in values:
                dropped.add(name)
            values[name] = expression
    return {k: v for k, v in values.items() if k not in dropped}


def coerce(value: Scalar, type_name: str | None) -> Scalar | NotLiteral:
    """Terraform's conversion of a supplied value to a declared primitive type."""
    if value is None:
        return NOT_LITERAL
    if type_name is None:
        return value
    if type_name == "string":
        text = _render(value) if not isinstance(value, float) else None
        return NOT_LITERAL if text is None else text
    if type_name == "bool":
        if isinstance(value, bool):
            return value
        return {"true": True, "false": False}.get(value, NOT_LITERAL) if isinstance(value, str) else NOT_LITERAL
    if isinstance(value, bool):
        return NOT_LITERAL
    if isinstance(value, (int, float)):
        return value
    try:
        return int(value, 10)
    except ValueError:
        try:
            number = float(value)
        except ValueError:
            return NOT_LITERAL
        return number if math.isfinite(number) else NOT_LITERAL


def with_locals(scope: Mapping[str, Scalar], expressions: Mapping[str, HclTree]) -> dict[str, Scalar]:
    """`scope` plus every local that resolves (at most 20 passes; cycles stay unresolved)."""
    result = dict(scope)
    pending = dict(expressions)
    for _ in range(MAX_LOCAL_PASSES):
        progress = False
        for name, expression in list(pending.items()):
            value = resolve(expression, result)
            if value is not NOT_LITERAL and value is not None:
                result[f"local.{name}"] = value
                del pending[name]
                progress = True
        if not progress or not pending:
            break
    return result


def _tfvars_error() -> NimbusError:
    return NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE", "A .tfvars file could not be read as plain assignments.")


def parse_tfvars(text: str) -> dict[str, Scalar | NotLiteral]:
    """Assigned values of a `.tfvars` file; NOT_LITERAL for non-literal values (never echoed)."""
    try:
        tree = hcl2.parses(text).to_lark()
    except (LarkError, ValueError, RuntimeError, RecursionError):
        raise _tfvars_error() from None
    bodies = nodes(tree, "body")
    if len(bodies) != 1 or nodes(bodies[0], "block"):
        raise _tfvars_error()
    values: dict[str, Scalar | NotLiteral] = {}
    for name, expression in attribute_pairs(bodies[0]):
        if name is None or expression is None or name in values:
            raise _tfvars_error()
        values[name] = strict_literal_value(expression)
    return values


def tfvars_from_json(document: object) -> dict[str, Scalar | NotLiteral]:
    """Assigned values of a `.tfvars.json` top-level object; non-scalars become NOT_LITERAL."""
    if not isinstance(document, dict):
        raise _tfvars_error()
    return {str(k): (v if isinstance(v, (str, bool, int, float)) or v is None else NOT_LITERAL)
            for k, v in document.items()}
