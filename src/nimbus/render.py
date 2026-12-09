# SPDX-License-Identifier: Apache-2.0
"""Unified diffs, the PR summary and safe, non-overwriting artifact installation."""
import difflib
import os
import re
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import TypeAlias

from nimbus.errors import NimbusError
from nimbus.models import Impact, RemediationReport, State
from nimbus.safe_io import directory_fd, has_control, read_at, safe_path

PATCH_FILENAME = "nimbus.patch"
REPORT_FILENAME = "report.json"
SUMMARY_FILENAME = "summary.md"
MIGRATIONS_DIR = "migrations"
PR_FILENAME = "pr.md"
NEXT_STEPS_FILENAME = "NEXT_STEPS.md"
HTML_FILENAME = "report.html"
TIERS_DIR = "tiers"
GITIGNORE_FILENAME = ".gitignore"
GITIGNORE = b"*\n"  # every output directory is ignored by git: plans and reports can hold sensitive values

_Tree: TypeAlias = dict[str, "bytes | _Tree"]  # artifact name -> file bytes or a subdirectory
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z", re.ASCII)


_LINE = re.compile(r"[^\n]*\n|[^\n]+\Z")


def unified_diff(old: str, new: str, path: str) -> str:
    """git-apply compatible hunk text; `old == ""` means a new file.

    Lines split on LF only (as git and HCL do), never on other Unicode breaks.
    """
    lines = []
    for line in difflib.unified_diff(
        _LINE.findall(old), _LINE.findall(new),
        fromfile="/dev/null" if old == "" else f"a/{path}", tofile=f"b/{path}",
    ):
        if line.endswith("\n"):
            lines.append(line)
        else:
            lines.append(line + "\n\\ No newline at end of file\n")
    return "".join(lines)


def render_patch(changes: dict[str, tuple[str, str]]) -> str:
    """One patch for all files; in-place edits first, then new files, each sorted."""
    edited = sorted(p for p, (old, _) in changes.items() if old)
    created = sorted(p for p, (old, _) in changes.items() if not old)
    return "".join(unified_diff(*changes[p], p) for p in edited + created)


_CELL_SPECIAL = re.compile(r"([\\|`<>\[\]!@])")


def _code_cell(text: str | None) -> str:
    """A value inside a code span of a table cell: only the delimiter needs escaping (identifiers, not free text)."""
    return (text or "").replace("|", "\\|").replace("\n", " ")


def _cell(text: str | None) -> str:
    """A value for a Markdown table cell: control and format (e.g. bidi) characters become spaces; characters that start links, images,
    mentions, HTML or code (and the table delimiter) are backslash-escaped, so untrusted names stay plain text."""
    plain = "".join(" " if has_control(c) else c for c in (text or ""))
    return _CELL_SPECIAL.sub(r"\\\1", plain)


def render_summary(report: RemediationReport) -> str:
    """PR-ready Markdown; deterministic and free of raw finding text beyond identifiers."""
    s = report.summary
    lines = [
        "# Nimbus remediation proposal", "",
        "Nothing was applied. Review each change, run `terraform plan`, and check it with",
        "`nimbus verify-plan` before any apply.", "",
        (f"Findings: {s.findings_total} · eligible: {s.eligible} · drop-in: {s.proposed} · "
         f"migration: {s.migration} · no change: {s.no_change} · refused: {s.refused} · "
         f"unsupported: {s.skipped_unsupported}"), "",
        "| Check | Resource | Status | Impact | Terraform address | Disruption |",
        "|---|---|---|---|---|---|",
    ]
    for result in report.results:
        remediation = result.remediation
        impact = remediation.impact.value if remediation else "-"
        status = result.status.value if result.status != State.REFUSED else f"REFUSED ({result.reason_code})"
        lines.append(
            f"| `{_code_cell(result.finding.check_id)}` | {_cell(result.finding.resource_name)} | {status} | {impact} | "
            f"{'`' + _code_cell(result.target.terraform_address) + '`' if result.target else '-'} | "
            f"{remediation.disruption.value if remediation else '-'} |"
        )
    notes = sorted({(r.rule_id or "", note) for r in report.results if r.remediation
                    for note in r.remediation.notes})
    if notes:
        lines += ["", "## Notes", ""] + [f"- **{rule}**: {note}" for rule, note in notes]
    migrations = [a for a in report.artifacts if a.startswith(MIGRATIONS_DIR + "/")]
    if migrations:
        lines += ["", "## Migration guides (no patch)", ""] + [f"- `{m}`" for m in migrations]
    expected = sorted({(a.address, tuple(a.actions)) for r in report.results if r.remediation
                       and r.remediation.impact != Impact.MIGRATION for a in r.remediation.expected_plan})
    if expected:
        lines += ["", "## Expected `terraform plan` actions", ""]
        lines += [f"- `{address}`: {', '.join(actions)}" for address, actions in expected]
    return "\n".join(lines) + "\n"


def validate_output(
    root: str | Path, output: str | Path, *, workspace: str | Path | None = None,
) -> Path:
    """The output directory: outside the Terraform root, and missing, empty or holding only Nimbus-managed names."""
    source = safe_path(root, workspace)
    destination = safe_path(output, workspace)
    if destination.is_relative_to(source):
        raise NimbusError("UNSAFE_PATH", "Output must be separate from the Terraform root.")
    if destination.exists() and not destination.is_dir():
        raise NimbusError("UNSAFE_PATH", "Output path must be a directory.")
    if destination.is_dir() and not all(_managed(name) for name in os.listdir(destination)):
        raise NimbusError("OUTPUT_CONFLICT", "The output directory holds files Nimbus did not write; "
                                             "use a missing or empty directory.")
    return destination


def _tf_directories(target: Path, workspace: str | Path | None) -> Iterator[Path]:
    """Every directory from `target`'s parent up to the workspace boundary that contains a `.tf` file."""
    boundary = safe_path(".", workspace)
    directory = target.parent
    while directory.is_relative_to(boundary):
        if directory.is_dir() and any(p.suffix == ".tf" and p.is_file() for p in directory.iterdir()):
            yield directory
        if directory == boundary:
            break
        directory = directory.parent


def html_target(path: str | Path, *, workspace: str | Path | None = None) -> Path:
    """A safe `nimbus report --output` path: a `.html` name, never inside a directory that holds Terraform files."""
    target = safe_path(path, workspace)
    if target.suffix != ".html":
        raise NimbusError("UNSAFE_PATH", "The report output must be a .html file.")
    if next(_tf_directories(target, workspace), None) is not None:
        raise NimbusError("UNSAFE_PATH", "The report output must not be inside a directory that holds .tf files.")
    return target


def _managed(name: str) -> bool:
    """Top-level output names that only Nimbus writes; stale ones block a run."""
    return name in (PATCH_FILENAME, SUMMARY_FILENAME, MIGRATIONS_DIR, PR_FILENAME, NEXT_STEPS_FILENAME, TIERS_DIR,
                    HTML_FILENAME, REPORT_FILENAME, GITIGNORE_FILENAME) or (
                        name.startswith("nimbus_") and name.endswith(".tf"))


def _tree(contents: dict[str, bytes]) -> _Tree:
    tree: _Tree = {}
    for path, data in contents.items():
        parts = path.split("/")
        if path != GITIGNORE_FILENAME and not all(_COMPONENT.fullmatch(p) for p in parts):
            raise NimbusError("INTERNAL_ERROR", "Unsafe artifact path.", 3)
        node = tree
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise NimbusError("INTERNAL_ERROR", "Artifact path collision.", 3)
            node = child
        if parts[-1] in node:
            raise NimbusError("INTERNAL_ERROR", "Artifact path collision.", 3)
        node[parts[-1]] = data
    return tree


def _preflight(fd: int, tree: _Tree, top: bool) -> None:
    """Existing entries must match the plan byte-for-byte; never overwrite or merge."""
    existing = set(os.listdir(fd))
    if top:
        stale = {n for n in existing if _managed(n)} - set(tree)
    else:
        stale = existing - set(tree)
    if stale:
        raise NimbusError("OUTPUT_CONFLICT", "Use a fresh output directory; other Nimbus artifacts already exist.")
    for name, value in tree.items():
        if name not in existing:
            continue
        if isinstance(value, dict):
            try:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                raise NimbusError("OUTPUT_CONFLICT", "An existing output cannot be safely reused.") from None
            try:
                _preflight(child, value, False)
            finally:
                os.close(child)
            continue
        try:
            current = read_at(fd, name, 64 * 1024 * 1024)
        except (NimbusError, OSError):
            raise NimbusError("OUTPUT_CONFLICT", "An existing output cannot be safely reused.") from None
        if current != value:
            raise NimbusError("OUTPUT_CONFLICT", "Existing output differs; use a fresh output directory.")


def _install(root_fd: int, fd: int, tree: _Tree, created: list[tuple[int, str]],
             installed: list[tuple[int, str, int]], staged: list[str]) -> None:
    existing = set(os.listdir(fd))
    for name, value in sorted(tree.items(), key=lambda kv: kv[0] == REPORT_FILENAME):
        if isinstance(value, dict):
            if name not in existing:
                os.mkdir(name, mode=0o700, dir_fd=fd)
                created.append((os.dup(fd), name))
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                _install(root_fd, child, value, created, installed, staged)
                os.fsync(child)
            finally:
                os.close(child)
            continue
        if name in existing:
            continue  # byte-identical, checked during preflight
        temporary = f".nimbus-{secrets.token_hex(16)}.tmp"
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root_fd)
        staged.append(temporary)
        with os.fdopen(handle, "wb") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, name, src_dir_fd=root_fd, dst_dir_fd=fd, follow_symlinks=False)
        except FileExistsError:
            raise NimbusError("OUTPUT_CONFLICT", "Output appeared during writing; no overwrite performed.") from None
        installed.append((os.dup(fd), name, os.stat(temporary, dir_fd=root_fd, follow_symlinks=False).st_ino))


def write_artifacts(
    report: RemediationReport, root: str | Path, output: str | Path,
    *, workspace: str | Path | None = None,
) -> None:
    """Preflight all outputs, stage bytes, then install without overwriting files.

    Each file installation is atomic and `report.json` is published last. A
    handled failure rolls back newly installed files and directories. A
    process/machine crash can leave a subset (no multi-file FS transaction).
    """
    destination = validate_output(root, output, workspace=workspace)
    contents: dict[str, bytes] = {}
    if report.bundle is not None:
        contents.update({p: t.encode("utf-8") for p, t in report.bundle.files.items()})
    contents[REPORT_FILENAME] = report.json_text().encode("utf-8")
    contents[GITIGNORE_FILENAME] = GITIGNORE
    tree = _tree(contents)
    created: list[tuple[int, str]] = []
    installed: list[tuple[int, str, int]] = []
    staged: list[str] = []
    try:
        with directory_fd(destination, create=True) as fd:
            try:
                _preflight(fd, tree, True)
                _install(fd, fd, tree, created, installed, staged)
                os.fsync(fd)
            except Exception:
                for dir_fd, name, inode in reversed(installed):
                    try:
                        if os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_ino == inode:
                            os.unlink(name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                for dir_fd, name in reversed(created):
                    try:
                        os.rmdir(name, dir_fd=dir_fd)
                    except OSError:
                        pass
                raise
            finally:
                for temporary in staged:
                    try:
                        os.unlink(temporary, dir_fd=fd)
                    except FileNotFoundError:
                        pass
                for open_fd in [*(entry[0] for entry in installed), *(entry[0] for entry in created)]:
                    os.close(open_fd)
    except OSError:
        raise NimbusError("INTERNAL_ERROR", "Artifact write failed; no successful proposal was reported.", 3) from None


def write_new_file(path: str | Path, data: bytes, *, workspace: str | Path | None = None) -> Path:
    """Create one regular file without overwriting; identical existing content is accepted (idempotent)."""
    target = safe_path(path, workspace)
    if not _COMPONENT.fullmatch(target.name):
        raise NimbusError("UNSAFE_PATH", "The output file name must be a plain name.")
    try:
        with directory_fd(target.parent) as fd:
            try:
                handle = os.open(target.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            except FileExistsError:
                try:
                    same = read_at(fd, target.name, len(data) + 1) == data
                except NimbusError:
                    same = False
                if same:
                    return target
                raise NimbusError("OUTPUT_CONFLICT", "The output file already exists with different content.") from None
            with os.fdopen(handle, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
    except OSError:
        raise NimbusError("INTERNAL_ERROR", "The output file could not be written.", 3) from None
    return target
