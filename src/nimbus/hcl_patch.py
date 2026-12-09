# SPDX-License-Identifier: Apache-2.0
"""Position-based, minimal in-place edits of Terraform sources, with a re-parse proof.

Edits splice the original text at lark-recorded positions; nothing is
reformatted. Every patched file is parsed again and must equal the original
structure with exactly the requested attribute values changed.
"""
import copy
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from itertools import pairwise
from typing import Any, Literal

import hcl2
from lark import Tree
from lark.exceptions import LarkError

from nimbus.errors import NimbusError
from nimbus.hcl_tree import HclTree
from nimbus.terraform_reader import Block, Resource, parse_file, traversal
from nimbus.tf_eval import NOT_LITERAL, Resolved, Scalar, strict_literal_value

_REST_OF_LINE = re.compile(r"[ \t]*(?:(?:#|//).*|/\*.*?\*/[ \t]*)?\r?\Z")
# Nested edit requests: attribute name -> HCL literal text, or block name -> nested requests.
Requests = dict[str, "str | Requests"]


@dataclass(frozen=True)
class AttributeEdit:
    resource: Resource
    path: tuple[str, ...]  # nested block names then the attribute name
    value: str  # HCL literal text, e.g. `true`, `7`, `"required"`


def _internal(message: str) -> NimbusError:
    return NimbusError("INTERNAL_ERROR", message, 3)


def parse_value(value: str) -> Scalar:
    """Python value of a literal HCL snippet; rejects anything but a plain literal."""
    try:
        tree = hcl2.parses(f"v = {value}\n").to_lark()
    except (LarkError, ValueError, RuntimeError, RecursionError):
        raise _internal("A generated attribute value is not valid HCL.") from None
    attributes = list(tree.find_data("attribute"))
    expression = attributes[0].children[-1] if len(attributes) == 1 else None
    result = strict_literal_value(expression) if isinstance(expression, Tree) else NOT_LITERAL
    if result is NOT_LITERAL:
        raise _internal("Generated attribute values must be plain literals.")
    return result


def _ignored(resource: Resource, attribute: str) -> Literal["ignored", "unreadable"] | None:
    """Whether a `lifecycle.ignore_changes` covers `attribute`; "unreadable" when its shape cannot be read."""
    for lifecycle in resource.nested("lifecycle"):
        tree = lifecycle.attributes.get("ignore_changes")
        if tree is None:
            continue
        if strict_literal_value(tree) == "all" or traversal(tree) == ("all",):
            return "ignored"
        node = tree.children[0] if tree.data == "expr_term" and len(tree.children) == 1 else None
        if not isinstance(node, Tree) or node.data != "tuple":
            return "unreadable"
        for element in node.children:
            if not isinstance(element, Tree):
                continue
            first = element
            while first.data != "identifier":
                nested = [c for c in first.children if isinstance(c, Tree)]
                if not nested:
                    return "unreadable"
                first = nested[0]
            if str(first.children[0]) == attribute:
                return "ignored"
    return None


def check_edit(edit: AttributeEdit) -> None:
    """Refusals that depend on the target resource, not on the text layout."""
    resource = edit.resource
    if resource.tree is None:
        raise _internal("Patch target lacks parsed source positions.")
    if resource.multi_instance:
        raise NimbusError("MULTI_INSTANCE_RESOURCE", f"{resource.address} uses count/for_each; edit it manually.")
    ignored = _ignored(resource, edit.path[0])
    if ignored == "unreadable":
        raise NimbusError("IGNORED_BY_LIFECYCLE",
                          f"{resource.address}: lifecycle.ignore_changes could not be read; edit manually.")
    if ignored == "ignored":
        raise NimbusError("IGNORED_BY_LIFECYCLE",
                          f"{resource.address} ignores changes to `{edit.path[0]}`; a patch would have no effect.")
    parse_value(edit.value)


def _line_start(text: str, pos: int) -> int:
    return text.rfind("\n", 0, pos) + 1


def _indent_at(text: str, pos: int) -> str:
    start = _line_start(text, pos)
    end = start
    while end < len(text) and text[end] in " \t":
        end += 1
    return text[start:end]


def _items(body: HclTree) -> list[HclTree]:
    return [c for c in body.children if isinstance(c, Tree) and c.data in ("attribute", "block")]


def _render(requests: Requests, indent: str, unit: str) -> list[str]:
    leaves = [(k, v) for k, v in requests.items() if isinstance(v, str)]
    width = max((len(k) for k, _ in leaves), default=0)
    lines = [f"{indent}{k.ljust(width)} = {v}" for k, v in leaves]
    for key, value in requests.items():
        if isinstance(value, dict):
            if lines:
                lines.append("")
            lines.append(f"{indent}{key} {{")
            lines += _render(value, indent + unit, unit)
            lines.append(f"{indent}}}")
    return lines


def _insertion(text: str, block: HclTree, address: str) -> tuple[int, str, bool]:
    """(offset, indent, body_has_items) for appending lines inside `block`'s body."""
    if block.meta.line == block.meta.end_line:
        raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE", f"{address}: one-line blocks are not patched.")
    trees = [c for c in block.children if isinstance(c, Tree)]
    body = trees[-1]
    items = _items(body)
    if items:
        last = items[-1]
        end = last.meta.end_pos
        indent = _indent_at(text, items[0].meta.start_pos)
    else:
        end = text.index("{", trees[-2].meta.end_pos) + 1
        if text[trees[-2].meta.end_pos:end - 1].strip():
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE", f"{address}: unexpected block layout.")
        outer = _indent_at(text, block.meta.start_pos)
        indent = outer + ("\t" if "\t" in outer else "  ")
    if text[end - 1] == "\n":  # heredoc values end with their own newline
        return end, indent, bool(items)
    line_end = text.find("\n", end)
    if line_end == -1 or not _REST_OF_LINE.match(text[end:line_end]):
        raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                          f"{address}: block layout prevents a safe insertion; edit it manually.")
    return line_end + 1, indent, bool(items)


def _plan(text: str, container: Resource | Block, block: HclTree, requests: Requests, address: str,
          newline: str, splices: list[tuple[int, int, str]]) -> None:
    inserts: Requests = {}
    for key, value in requests.items():
        if isinstance(value, str):
            if container.nested(key) or container.has_dynamic(key):
                raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                                  f"{address}: `{key}` is a block, not an attribute.")
            current = container.attributes.get(key)
            if current is None:
                inserts[key] = value
                continue
            existing = strict_literal_value(current)
            if existing is NOT_LITERAL:
                raise NimbusError("NON_LITERAL_ATTRIBUTE", f"{address}: `{key}` is an expression; change it manually.")
            wanted = parse_value(value)
            if type(existing) is not type(wanted) or existing != wanted:
                splices.append((current.meta.start_pos, current.meta.end_pos, value))
            continue
        if key in container.attributes or container.has_dynamic(key):
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE",
                              f"{address}: `{key}` is set as an attribute or dynamic block; edit it manually.")
        nested = container.nested(key)
        if len(nested) > 1:
            raise NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE", f"{address}: repeated `{key}` blocks are not patched.")
        if nested:
            _plan(text, nested[0], nested[0].tree, value, address, newline, splices)
        else:
            inserts[key] = value
    if inserts:
        offset, indent, has_items = _insertion(text, block, address)
        unit = "\t" if indent.startswith("\t") else "  "
        lines = _render(inserts, indent, unit)
        previous = text[_line_start(text, max(offset - 1, 0)):offset].strip()
        if has_items and previous:
            lines.insert(0, "")
        splices.append((offset, offset, "".join(line + newline for line in lines)))


def _requests(edits: Iterable[AttributeEdit]) -> Requests:
    tree: Requests = {}
    for edit in edits:
        node = tree
        for name in edit.path[:-1]:
            child = node.setdefault(name, {})
            if not isinstance(child, dict):
                raise _internal("Conflicting nested edit paths.")
            node = child
        if isinstance(node.get(edit.path[-1]), dict) or node.get(edit.path[-1], edit.value) != edit.value:
            raise NimbusError("CONFLICTING_EDITS", "Two remediations set different values for one attribute.")
        node[edit.path[-1]] = edit.value
    return tree


def resolved_noop(edit: AttributeEdit) -> bool:
    """True when the edited attribute is written as a variable/local expression whose resolved value
    already equals the wanted literal. Such an edit changes nothing and never rewrites the expression;
    any other edit of a resolved attribute is refused (`NON_LITERAL_ATTRIBUTE`).
    """
    container: Resource | Block = edit.resource
    for name in edit.path[:-1]:
        nested = container.nested(name)
        if len(nested) != 1 or container.has_dynamic(name):
            return False
        container = nested[0]
    tree = container.attributes.get(edit.path[-1])
    if not isinstance(tree, Resolved):
        return False
    wanted = parse_value(edit.value)
    return type(tree.value) is type(wanted) and tree.value == wanted


def patch_text(text: str, source_file: str, edits: list[AttributeEdit]) -> str:
    """Apply all `edits` (which must target `source_file`) and prove the result."""
    newline = "\r\n" if "\r\n" in text else "\n"
    splices: list[tuple[int, int, str]] = []
    by_resource: dict[str, list[AttributeEdit]] = {}
    changing: list[AttributeEdit] = []
    for edit in edits:
        if edit.resource.source_file != source_file:
            raise _internal("Edit routed to the wrong file.")
        check_edit(edit)
        if resolved_noop(edit):
            continue
        changing.append(edit)
        by_resource.setdefault(edit.resource.address, []).append(edit)
    for address, group in sorted(by_resource.items()):
        resource = group[0].resource
        if resource.tree is None:
            raise _internal("Patch target lacks parsed source positions.")
        _plan(text, resource, resource.tree, _requests(group), address, newline, splices)
    if not splices:  # every edit already holds: the text is unchanged, so there is nothing to prove
        return text
    splices.sort()
    for (_, end, _), (start, _, _) in pairwise(splices):
        if start < end:
            raise _internal("Overlapping source edits.")
    patched = text
    for start, end, replacement in reversed(splices):
        patched = patched[:start] + replacement + patched[end:]
    prove(text, patched, source_file, changing)
    return patched


def _strip(value: object) -> object:
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k != "__comments__"}
    if isinstance(value, list):
        return [_strip(v) for v in value]
    return value


@lru_cache(maxsize=64)
def _document(text: str) -> dict[str, Any]:
    """The comment-free `hcl2.loads` structure of a source text. Every tier run and the convergence check
    prove edits against the same original texts, so each is parsed once; callers must not mutate the result."""
    document = _strip(hcl2.loads(text))
    if not isinstance(document, dict):
        raise _internal("Terraform source did not parse to a document.")
    return document


@lru_cache(maxsize=64)
def _reparse(text: str, source_file: str) -> None:
    """Index the patched text like a source file (raises on any refusal); cached per text."""
    parse_file(text, source_file)


def _resource_body(document: dict[str, Any], resource: Resource) -> dict[str, Any]:
    matches = [
        body for entry in document.get("resource", [])
        for kind, labels in entry.items() if kind == f'"{resource.resource_type}"'
        for label, body in labels.items() if label == f'"{resource.label}"'
    ]
    if len(matches) != 1 or not isinstance(matches[0], dict):
        raise _internal("Patched resource could not be located for proof.")
    return matches[0]


def prove(original: str, patched: str, source_file: str, edits: list[AttributeEdit]) -> None:
    """Patched structure == original structure + exactly the intended values."""
    try:
        expected = copy.deepcopy(_document(original))
        actual = _document(patched)
        _reparse(patched, source_file)
    except (LarkError, ValueError, RuntimeError, RecursionError, NimbusError):
        raise _internal("Patched Terraform failed to re-parse; no patch emitted.") from None
    for edit in edits:
        node = _resource_body(expected, edit.resource)
        for name in edit.path[:-1]:
            blocks = node.setdefault(name, [{"__is_block__": True}])
            if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
                raise _internal("Patched nested block could not be located for proof.")
            node = blocks[0]
        node[edit.path[-1]] = hcl2.loads(f"v = {edit.value}\n")["v"]
    if expected != actual:
        raise _internal("Patched Terraform differs from the intended change; no patch emitted.")
