# SPDX-License-Identifier: Apache-2.0
"""Read-only HCL2 indexing; inspect syntax trees without evaluating expressions.

`index_root` reads the selected root and follows local module calls
(`source = "./…"`/`"../…"`) that stay inside the root, up to `MAX_MODULE_DEPTH`
nested calls, sharing one byte budget. Remote, looped or escaping calls are
recorded but not followed.

Attribute expressions that read through variables, locals or tfvars values (see `tf_eval`)
are wrapped in `Resolved`: `literal_string`/`literal_value` see their value, but they are
never rewritten (`strict_literal_*` ignore the resolution and back every edit decision).
"""
import os
import posixpath
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
from types import MappingProxyType

import hcl2
from lark import Tree
from lark.exceptions import LarkError

from nimbus.errors import NimbusError
from nimbus.hcl_tree import HclTree, attribute_pairs, identifier, nodes
from nimbus.safe_io import (
    decode_text,
    directory_fd,
    has_control,
    not_found,
    parse_json,
    read_at,
    read_bytes,
    safe_path,
)
from nimbus.tf_eval import (
    NOT_LITERAL,
    NotLiteral,
    Resolved,
    Scalar,
    coerce,
    local_values,
    parse_tfvars,
    plain_traversal,
    resolve,
    strict_literal_string,
    strict_literal_value,
    tfvars_from_json,
    variable_defaults,
    variable_names,
    variable_types,
    with_locals,
)

MAX_TF_BYTES = 1024 * 1024
MAX_ROOT_BYTES = 5 * 1024 * 1024  # shared by the root and every followed module directory
MAX_MODULE_DEPTH = 3  # nested module calls followed below the root
MAX_MODULE_INSTANCES = 100  # bounds re-evaluation of shared module directories
LOCAL_SOURCE_PREFIXES = ("./", "../")
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z", re.ASCII)


@dataclass(frozen=True, eq=False)
class Block:
    """A nested block (e.g. `metadata_options { ... }`), with source positions."""
    block_type: str
    labels: tuple[str, ...]
    attributes: Mapping[str, HclTree]
    blocks: tuple["Block", ...]
    tree: HclTree

    def nested(self, name: str) -> list["Block"]:
        return [b for b in self.blocks if b.block_type == name]

    def has_dynamic(self, name: str) -> bool:
        return any(b.block_type == "dynamic" and b.labels == (name,) for b in self.blocks)


@dataclass(frozen=True, eq=False)
class Resource:
    resource_type: str
    label: str
    source_file: str  # root-relative POSIX path of the declaring file
    attributes: Mapping[str, HclTree]
    blocks: tuple[Block, ...] = ()
    tree: HclTree | None = None
    module_path: tuple[str, ...] = ()  # module call names, outermost first
    directory: str = ""  # root-relative POSIX directory; "" is the root

    @property
    def local_address(self) -> str:
        return f"{self.resource_type}.{self.label}"

    @property
    def module_address(self) -> str | None:
        return ".".join(f"module.{name}" for name in self.module_path) or None

    @property
    def address(self) -> str:
        prefix = self.module_address
        return f"{prefix}.{self.local_address}" if prefix else self.local_address

    def nested(self, name: str) -> list[Block]:
        return [b for b in self.blocks if b.block_type == name]

    def has_dynamic(self, name: str) -> bool:
        return any(b.block_type == "dynamic" and b.labels == (name,) for b in self.blocks)

    @property
    def multi_instance(self) -> bool:
        return "count" in self.attributes or "for_each" in self.attributes


@dataclass(frozen=True, eq=False)
class ProviderConfig:
    name: str
    attributes: Mapping[str, HclTree]
    source_file: str
    directory: str = ""
    module_path: tuple[str, ...] = ()


@dataclass(frozen=True, eq=False)
class ModuleCall:
    name: str
    source: str | None  # literal `source`, None when not a plain string
    attributes: Mapping[str, HclTree]
    source_file: str
    directory: str = ""  # directory of the calling configuration
    module_path: tuple[str, ...] = ()  # module path of the caller
    target_directory: str | None = None  # root-relative directory when followed
    skip_reason: str | None = None  # why a call was not followed (None when followed)

    @property
    def remote(self) -> bool:
        """Registry, VCS, URL or absolute sources; Terraform downloads these into `.terraform/`."""
        return self.source is not None and not self.source.startswith(LOCAL_SOURCE_PREFIXES)

    @property
    def refusal_code(self) -> str:
        return "REMOTE_MODULE" if self.remote else "MODULE_NOT_FOLLOWED"

    @property
    def address(self) -> str:
        return ".".join(f"module.{n}" for n in (*self.module_path, self.name))


@dataclass(frozen=True)
class TerraformIndex:
    resources: tuple[Resource, ...]
    providers: tuple[ProviderConfig, ...] = ()
    module_calls: tuple[ModuleCall, ...] = ()
    sources: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    # root-relative directory -> number of module instances that evaluate it
    directory_instances: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({"": 1}))

    @cached_property
    def _by_type(self) -> dict[str, list[Resource]]:
        grouped: dict[str, list[Resource]] = {}
        for resource in self.resources:
            grouped.setdefault(resource.resource_type, []).append(resource)
        return grouped

    @cached_property
    def _by_address(self) -> dict[str, Resource]:
        found: dict[str, Resource] = {}
        for resource in self.resources:
            found.setdefault(resource.address, resource)
        return found

    def of_type(self, resource_type: str) -> list[Resource]:
        return list(self._by_type.get(resource_type, ()))

    def by_address(self, address: str) -> Resource | None:
        return self._by_address.get(address)

    def instances(self, directory: str) -> int:
        return self.directory_instances.get(directory, 0)

    @property
    def unresolved_modules(self) -> list[ModuleCall]:
        return [m for m in self.module_calls if m.target_directory is None]


def _unsupported(message: str) -> NimbusError:
    return NimbusError("UNSUPPORTED_TERRAFORM_STRUCTURE", message)


def _identifier(tree: HclTree) -> str:
    name = identifier(tree)
    if name is None:
        raise _unsupported("An identifier could not be resolved safely.")
    return name


def literal_string(tree: HclTree) -> str | None:
    """A plain or resolved (variable/local) string; see `strict_literal_string` for plain only."""
    if isinstance(tree, Resolved):
        return tree.value if isinstance(tree.value, str) else None
    return strict_literal_string(tree)


def literal_value(tree: HclTree) -> Scalar | NotLiteral:
    """A plain or resolved string, bool, null or number; NOT_LITERAL for anything else."""
    if isinstance(tree, Resolved):
        return tree.value
    return strict_literal_value(tree)


def traversal(tree: HclTree) -> tuple[str, ...] | None:
    """Names of a plain `a.b.c` reference; None for any other expression shape."""
    return plain_traversal(tree.origin if isinstance(tree, Resolved) else tree)


def _wrap(expression: HclTree, scope: Mapping[str, Scalar] | None) -> HclTree:
    if not scope or strict_literal_value(expression) is not NOT_LITERAL:
        return expression
    value = resolve(expression, scope)
    return expression if value is NOT_LITERAL or value is None else Resolved(expression, value)


def _attributes(body: HclTree, scope: Mapping[str, Scalar] | None = None) -> dict[str, HclTree]:
    attrs: dict[str, HclTree] = {}
    for name, expression in attribute_pairs(body):
        if name is None:
            raise _unsupported("An identifier could not be resolved safely.")
        if name in attrs:
            raise _unsupported("Duplicate HCL attributes are not supported.")
        if expression is None:
            raise _unsupported("Unsupported HCL attribute expression.")
        attrs[name] = _wrap(expression, scope)
    return attrs


def _check_duplicates(tree: HclTree) -> None:
    for body in tree.find_data("body"):
        _attributes(body)
    for obj in tree.find_data("object"):
        seen: set[str] = set()
        for elem in nodes(obj, "object_elem"):
            key = nodes(elem, "object_elem_key")[0]
            if len(key.children) == 1 and isinstance(key.children[0], Tree):
                child = key.children[0]
                value = literal_string(child)
                normalized = value if value is not None else child.pretty()
                if child.data == "identifier":
                    normalized = _identifier(child)
                if normalized in seen:
                    raise _unsupported("Duplicate HCL object keys are not supported.")
                seen.add(normalized)


def _block_parts(block: HclTree) -> tuple[str, tuple[str, ...], HclTree]:
    trees = [child for child in block.children if isinstance(child, Tree)]
    labels = []
    for label in trees[1:-1]:
        text = strict_literal_string(label) if label.data == "string" else (
            _identifier(label) if label.data == "identifier" else None)
        if text is None:
            raise _unsupported("Block labels must be plain strings.")
        labels.append(text)
    return _identifier(trees[0]), tuple(labels), trees[-1]


def _block(tree: HclTree, scope: Mapping[str, Scalar] | None = None) -> Block:
    kind, labels, body = _block_parts(tree)
    return Block(kind, labels, MappingProxyType(_attributes(body, scope)),
                 tuple(_block(b, scope) for b in nodes(body, "block")), tree)


@dataclass
class ParsedFile:
    resources: list[Resource]
    providers: list[ProviderConfig]
    module_calls: list[ModuleCall]


def _parse_tree(text: str) -> HclTree:
    try:
        tree = hcl2.parses(text).to_lark()
    except (LarkError, ValueError, RuntimeError, RecursionError):
        raise _unsupported("A Terraform file could not be parsed as HCL2.") from None
    _check_duplicates(tree)
    return tree


def parse_file(text: str, source_file: str, *, directory: str = "",
               module_path: tuple[str, ...] = ()) -> ParsedFile:
    return _extract(_parse_tree(text), source_file, directory, module_path)


def _extract(tree: HclTree, source_file: str, directory: str, module_path: tuple[str, ...],
             scope: Mapping[str, Scalar] | None = None) -> ParsedFile:
    parsed = ParsedFile([], [], [])
    body = nodes(tree, "body")[0]
    for node in nodes(body, "block"):
        kind, labels, block_body = _block_parts(node)
        attrs = MappingProxyType(_attributes(block_body, scope))
        if kind == "resource":
            if len(labels) != 2 or not all(IDENTIFIER.fullmatch(x) for x in labels):
                raise _unsupported("Resource type and label must be simple Terraform identifiers.")
            parsed.resources.append(Resource(
                labels[0], labels[1], source_file, attrs,
                tuple(_block(b, scope) for b in nodes(block_body, "block")), node, module_path, directory,
            ))
        elif kind == "provider" and len(labels) == 1:
            parsed.providers.append(ProviderConfig(labels[0], attrs, source_file, directory, module_path))
        elif kind == "module":
            if len(labels) != 1 or not IDENTIFIER.fullmatch(labels[0]):
                raise _unsupported("Module names must be simple Terraform identifiers.")
            source = strict_literal_string(attrs["source"]) if "source" in attrs else None
            parsed.module_calls.append(ModuleCall(labels[0], source, attrs, source_file, directory, module_path))
    return parsed


def _spend(budget: list[int], size: int) -> None:
    budget[0] -= size
    if budget[0] < 0:
        raise NimbusError("INPUT_TOO_LARGE", "Terraform sources exceed the 5 MiB limit.")


def read_directory(fd: int, directory: str, budget: list[int],
                   overlay: Mapping[str, str] | None = None) -> list[tuple[str, str]]:
    """Bounded `.tf` texts of one directory (root-relative names); budget[0] is bytes left.

    `overlay` maps file names of this directory to replacement texts that replace or add to the disk files.
    A directory without `.tf` files gives an empty list.
    """
    overlay = overlay or {}
    names = sorted(n for n in os.listdir(fd) if not n.startswith("."))
    if any(n.endswith(".tf.json") for n in names):
        raise _unsupported("Terraform JSON configuration files are outside the supported profile.")
    names = sorted({n for n in names if n.endswith(".tf")} | set(overlay))
    sources = []
    for name in names:
        if name == "override.tf" or name.endswith("_override.tf"):
            raise _unsupported("Terraform override file merging is outside the supported profile.")
        if name in overlay:
            try:
                raw = overlay[name].encode("utf-8")
            except UnicodeError:
                raise _unsupported("Overlay text must be valid UTF-8.") from None
            if len(raw) > MAX_TF_BYTES:
                raise NimbusError("INPUT_TOO_LARGE", "Input exceeds the configured size limit.")
        else:
            raw = read_at(fd, name, MAX_TF_BYTES)
        _spend(budget, len(raw))
        relative = f"{directory}/{name}" if directory else name
        sources.append((relative, decode_text(raw, "UNSUPPORTED_TERRAFORM_STRUCTURE")))
    return sources


def _check_addresses(resources: list[Resource]) -> None:
    seen: set[str] = set()
    for resource in resources:
        if resource.address in seen:
            raise _unsupported("Duplicate Terraform resource addresses are not supported.")
        seen.add(resource.address)


_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z", re.ASCII)


def _module_directory(root: str, caller: str, source: str) -> str | None:
    """Root-relative directory of a local source, cleaned lexically against the absolute root
    (as Terraform does), so `../root/m` called from `root` is `m`.

    None when it leaves the root or names a hidden directory such as `.terraform/`.
    """
    joined = posixpath.normpath(posixpath.join(root, caller, source))
    relative = posixpath.relpath(joined, root)
    if relative == ".":
        return ""
    if not all(_COMPONENT.fullmatch(part) for part in relative.split("/")):
        return None
    return relative


def _open_directory(root_fd: int, directory: str) -> int | None:
    """No-follow walk from the root handle; None when a component is missing or not a directory.

    A symlinked component refuses the whole run (`UNSAFE_PATH`), like every other symlink.
    """
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=root_fd)
    for part in directory.split("/") if directory else ():
        try:
            child: int | None = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except OSError:
            child = None
            try:
                link = stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode)
            except OSError:
                link = False
            if link:
                os.close(fd)
                raise NimbusError("UNSAFE_PATH", "Symlinked module directories are not supported.") from None
        os.close(fd)
        if child is None:
            return None
        fd = child
    return fd


META_ARGUMENTS = frozenset({"source", "version", "count", "for_each", "providers", "depends_on"})
Supplied = Mapping[str, Scalar | NotLiteral]  # variable name -> value, or NOT_LITERAL when it cannot be evaluated


@dataclass(frozen=True)
class _Declarations:
    names: frozenset[str]  # variables declared exactly once in the directory
    defaults: Mapping[str, Scalar]
    types: Mapping[str, str]
    locals: Mapping[str, HclTree]


def _overlay_by_directory(overlay: Mapping[str, str] | None) -> dict[str, dict[str, str]]:
    grouped: dict[str, dict[str, str]] = {}
    for key, text in (overlay or {}).items():
        parts = key.split("/") if isinstance(key, str) else []
        if (not isinstance(text, str) or not key.endswith(".tf") or "\\" in key
                or any(not p or p.startswith(".") or has_control(p) for p in parts)):
            raise NimbusError("UNSAFE_PATH", "Overlay keys must be plain relative .tf paths.")
        grouped.setdefault("/".join(parts[:-1]), {})[parts[-1]] = text
    return grouped


def _supplied_values(name: str, raw: bytes) -> dict[str, Scalar | NotLiteral]:
    if name.endswith(".json"):
        return tfvars_from_json(parse_json(raw))
    return parse_tfvars(decode_text(raw, "UNSUPPORTED_TERRAFORM_STRUCTURE"))


class _Walker:
    """Reads each directory once (shared budget) and evaluates every module instance."""

    def __init__(self, root: str, root_fd: int, overlay: Mapping[str, str] | None = None):
        self.root = root  # normalized absolute root path, for lexical resolution only
        self.root_fd = root_fd
        self.budget = [MAX_ROOT_BYTES]
        self.overlay = _overlay_by_directory(overlay)
        self.files: dict[str, list[tuple[str, HclTree]]] = {}
        self.missing: set[str] = set()
        self.texts: dict[str, str] = {}
        self.instances: dict[str, int] = {}
        self.visits = 0
        self.parsed = ParsedFile([], [], [])
        self.unfollowed: list[ModuleCall] = []  # local calls whose instances were not evaluated
        self.shared: set[str] = set()
        self.supplied: dict[str, Scalar | NotLiteral] = {}  # root variable values from tfvars files
        self.declarations: dict[str, _Declarations] = {}

    def load(self, directory: str) -> bool:
        """Read and parse a directory once; False when it is missing, not a directory or (below the root)
        holds no `.tf` file, so a module call into it is not followed."""
        if directory in self.files:
            return True
        if directory in self.missing:
            return False
        fd = _open_directory(self.root_fd, directory)
        if fd is None:
            self.missing.add(directory)
            return False
        try:
            sources = read_directory(fd, directory, self.budget, self.overlay.get(directory))
        finally:
            os.close(fd)
        if not sources:
            if not directory:
                raise _unsupported("Each Terraform directory must contain at least one .tf file.")
            self.missing.add(directory)
            return False
        self.texts.update(sources)
        self.files[directory] = [(name, _parse_tree(text)) for name, text in sources]
        return True

    def read_variable_files(self, workspace: str | Path | None, var_files: Sequence[str]) -> None:
        """Root `terraform.tfvars[.json]`, then `*.auto.tfvars[.json]` (sorted), then `var_files` in order."""
        fd = _open_directory(self.root_fd, "")
        if fd is None:
            return
        try:
            names = sorted(n for n in os.listdir(fd) if not n.startswith("."))
            ordered: list[str] = [n for n in ("terraform.tfvars", "terraform.tfvars.json") if n in names]
            ordered += [n for n in names if n.endswith((".auto.tfvars", ".auto.tfvars.json"))]
            for name in ordered:
                raw = read_at(fd, name, MAX_TF_BYTES)
                _spend(self.budget, len(raw))
                self.supplied.update(_supplied_values(name, raw))
        finally:
            os.close(fd)
        for var_file in var_files:
            path = safe_path(var_file, workspace)
            raw = read_bytes(path, MAX_TF_BYTES, workspace)
            _spend(self.budget, len(raw))
            self.supplied.update(_supplied_values(path.name, raw))

    def follow(self, call: ModuleCall) -> tuple[str | None, str | None]:
        """(target directory, None) when followed, else (None, reason)."""
        if call.source is None:
            return None, "its `source` is not a literal string"
        if call.remote:
            return None, "its `source` is not a local `./` or `../` path"
        if "count" in call.attributes or "for_each" in call.attributes:
            return None, "the module call uses count/for_each"
        if len(call.module_path) >= MAX_MODULE_DEPTH:
            return None, f"it is nested deeper than {MAX_MODULE_DEPTH} module levels"
        directory = _module_directory(self.root, call.directory, call.source)
        if directory is None:
            return None, "its path leaves the analyzed root or names a hidden directory"
        if not self.load(directory):
            return None, "its directory is missing, empty or not a directory"
        return directory, None

    def _declared(self, directory: str) -> _Declarations:
        if directory not in self.declarations:
            counts: dict[str, int] = {}
            defaults: dict[str, Scalar] = {}
            types: dict[str, str] = {}
            local_counts: dict[str, int] = {}
            local_exprs: dict[str, HclTree] = {}
            for _, tree in self.files[directory]:
                for name in variable_names(tree):
                    counts[name] = counts.get(name, 0) + 1
                defaults.update(variable_defaults(tree))
                types.update(variable_types(tree))
                for name, expression in local_values(tree).items():
                    local_counts[name] = local_counts.get(name, 0) + 1
                    local_exprs[name] = expression
            self.declarations[directory] = _Declarations(
                frozenset(n for n, c in counts.items() if c == 1), defaults, types,
                {n: e for n, e in local_exprs.items() if local_counts[n] == 1})
        return self.declarations[directory]

    def _scope(self, directory: str, inputs: Supplied) -> dict[str, Scalar]:
        """`var.*` and `local.*` values of one module instance (absent = not evaluable).

        A supplied value always wins over the default, even when it cannot be evaluated.
        """
        declared = self._declared(directory)
        scope: dict[str, Scalar] = {}
        for name in declared.names:
            raw = inputs[name] if name in inputs else declared.defaults.get(name, NOT_LITERAL)
            value = NOT_LITERAL if raw is NOT_LITERAL else coerce(raw, declared.types.get(name))
            if value is not NOT_LITERAL:
                scope[f"var.{name}"] = value
        return with_locals(scope, declared.locals)

    @staticmethod
    def _inputs(call: ModuleCall) -> dict[str, Scalar | NotLiteral]:
        values: dict[str, Scalar | NotLiteral] = {}
        for name, tree in call.attributes.items():
            if name not in META_ARGUMENTS:
                value = literal_value(tree)
                values[name] = NOT_LITERAL if value is None else value
        return values

    def visit(self, directory: str, module_path: tuple[str, ...], inputs: Supplied | None = None) -> None:
        self.instances[directory] = self.instances.get(directory, 0) + 1
        self.visits += 1
        if self.visits > MAX_MODULE_INSTANCES:
            raise _unsupported(f"More than {MAX_MODULE_INSTANCES} module instances are outside the supported profile.")
        scope = self._scope(directory, self.supplied if inputs is None else inputs)
        calls: list[ModuleCall] = []
        for name, tree in self.files[directory]:
            result = _extract(tree, name, directory, module_path, scope)
            self.parsed.resources += result.resources
            self.parsed.providers += result.providers
            calls += result.module_calls
        if len({c.name for c in calls}) != len(calls):
            raise _unsupported("Duplicate module calls are not supported.")
        for call in calls:
            target, reason = self.follow(call)
            self.parsed.module_calls.append(replace(call, target_directory=target, skip_reason=reason))
            if target is not None:
                self.visit(target, (*module_path, call.name), self._inputs(call))
            elif call.source is not None and not call.remote:
                self.unfollowed.append(call)

    def _share(self, directory: str) -> None:
        """Mark a directory as evaluated by an unknown number of instances, with everything it calls."""
        if directory in self.shared:
            return
        self.shared.add(directory)
        self.instances[directory] = self.instances.get(directory, 0) + 2
        for name, tree in self.files[directory]:
            self.unfollowed += [c for c in _extract(tree, name, directory, ()).module_calls
                                if c.source is not None and not c.remote]

    def settle(self) -> None:
        """Count uses through local calls not followed for count/for_each or depth.

        Such a call still evaluates its directory, possibly many times, so the directory and
        every directory it calls must never be patched as if it had a single instance.
        """
        while self.unfollowed:
            call = self.unfollowed.pop(0)
            directory = _module_directory(self.root, call.directory, call.source or "")
            if directory is not None and self.load(directory):
                self._share(directory)


def index_root(path: str | Path, *, workspace: str | Path | None = None, var_files: Sequence[str] = (),
               overlay: Mapping[str, str] | None = None) -> TerraformIndex:
    """Index a root. `var_files` are extra variable files (later wins, after the root's auto files);
    `overlay` maps root-relative `.tf` paths to replacement texts layered over the files on disk.
    """
    root = safe_path(path, workspace)
    try:
        with directory_fd(root) as fd:
            walker = _Walker(posixpath.normpath(str(root)), fd, overlay)
            walker.load("")
            walker.read_variable_files(workspace, var_files)
            walker.visit("", ())
            walker.settle()
    except OSError as error:
        if not_found(error):
            raise NimbusError("INPUT_NOT_FOUND", "The selected Terraform root does not exist.") from None
        raise NimbusError("UNSAFE_PATH", "Cannot safely read the selected Terraform root.") from None
    _check_addresses(walker.parsed.resources)
    return TerraformIndex(
        tuple(walker.parsed.resources), tuple(walker.parsed.providers), tuple(walker.parsed.module_calls),
        MappingProxyType(dict(sorted(walker.texts.items()))),
        MappingProxyType(dict(sorted(walker.instances.items()))),
    )
