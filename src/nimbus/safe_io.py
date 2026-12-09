# SPDX-License-Identifier: Apache-2.0
"""Bounded, non-evaluating input and workspace path handling (POSIX)."""
import errno
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from nimbus.errors import NimbusError

# C0, DEL, C1 and every Unicode format character (category Cf, Unicode 16), which includes the bidi controls
# U+061C, U+200E/F, U+202A-E and U+2066-9. Cf only grows between Unicode versions; tests check the superset.
_CONTROL = re.compile(
    "[\x00-\x1f\x7f-\x9f\xad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e"
    "\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\U000110bd\U000110cd"
    "\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]")


def has_control(text: str) -> bool:
    """True when `text` holds a C0/DEL/C1 control, a bidi control or any other Unicode format character."""
    return _CONTROL.search(text) is not None


def scrub(text: str) -> str:
    """`text` with every character `has_control` detects replaced by `?` (for display of untrusted text)."""
    return _CONTROL.sub("?", text)


def safe_path(path: str | Path, workspace: str | Path | None = None) -> Path:
    """`path` inside the workspace boundary, refusing traversal, backslashes, control characters and symlinks.

    The boundary is resolved once (`os.path.realpath`, so `--workspace ..` works); every component from the
    boundary down to the candidate must then not be a symlink.
    """
    for value in (path, workspace):
        if value is not None and ("\\" in str(value) or has_control(str(value))):
            raise NimbusError("UNSAFE_PATH", "Control characters and backslashes are not allowed in paths.")
    candidate = Path(path)
    if ".." in candidate.parts:
        raise NimbusError("UNSAFE_PATH", "Parent traversal is not allowed.")
    boundary = Path(os.path.realpath(workspace if workspace is not None else Path.cwd()))
    candidate = candidate if candidate.is_absolute() else boundary / candidate
    if not candidate.is_relative_to(boundary):
        raise NimbusError("UNSAFE_PATH", "Path is outside the selected workspace.")
    part = boundary
    for name in candidate.relative_to(boundary).parts:
        part = part / name
        if part.is_symlink():
            raise NimbusError("UNSAFE_PATH", "Symlink paths are not allowed.")
    return candidate


def not_found(error: OSError) -> bool:
    """A missing file or directory (as opposed to an unsafe or unreadable one)."""
    return error.errno == errno.ENOENT


@contextmanager
def directory_fd(path: Path, *, create: bool = False) -> Iterator[int]:
    """Walk from / with no-follow directory handles; never traverse a symlink."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_at(fd: int, name: str, limit: int) -> bytes:
    if Path(name).name != name or "\\" in name or has_control(name):
        raise NimbusError("UNSAFE_PATH", "Unsafe input filename.")
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise NimbusError("UNSAFE_PATH", "Input must be a regular file with no hard links.")
        if info.st_size > limit:
            raise NimbusError("INPUT_TOO_LARGE", "Input exceeds the configured size limit.")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise NimbusError("INPUT_TOO_LARGE", "Input exceeds the configured size limit.")
        return data


def read_bytes(path: str | Path, limit: int, workspace: str | Path | None = None) -> bytes:
    candidate = safe_path(path, workspace)
    try:
        with directory_fd(candidate.parent) as fd:
            return read_at(fd, candidate.name, limit)
    except OSError as error:
        if not_found(error):
            raise NimbusError("INPUT_NOT_FOUND", "The selected input file does not exist.") from None
        raise NimbusError("UNSAFE_PATH", "Cannot safely read the selected input file.") from None


def decode_text(raw: bytes, code: str) -> str:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        raise NimbusError(code, "Input must be valid UTF-8.") from None
    if "\x00" in text:
        raise NimbusError(code, "Embedded NUL bytes are not allowed.")
    return text


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise NimbusError("INVALID_JSON", "Duplicate JSON object keys are not allowed.")
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise NimbusError("INVALID_JSON", "Non-finite JSON values are not allowed.")


def parse_json(raw: bytes) -> object:
    """Strict UTF-8 JSON: no duplicate keys, NaN/Infinity or unbounded nesting."""
    text = decode_text(raw, "INVALID_JSON")
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_constant)
    except (ValueError, RecursionError):
        raise NimbusError("INVALID_JSON", "Input is not valid bounded JSON.") from None
