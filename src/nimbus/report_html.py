# SPDX-License-Identifier: Apache-2.0
"""Self-contained `report.html`: a read-only report viewer with the report embedded (D62: there is no server).

The page is `web/index.html` with its stylesheet and script inlined, the mascot as a data URI, the report data in
one JSON block and a `Content-Security-Policy` meta tag that allows exactly the inlined script and style (by
sha256) and nothing else, so the file works offline and cannot load or send anything. Data is escaped so no input
can close the data block or the page's own markup. The output is deterministic for equal inputs and at most
`MAX_HTML_BYTES`.
"""
import base64
import json
import os
import re
from collections.abc import Mapping
from hashlib import sha256
from importlib import resources
from pathlib import Path

from nimbus import __version__
from nimbus.errors import NimbusError
from nimbus.hints import HINTS
from nimbus.rules.registry import RULES
from nimbus.safe_io import decode_text, directory_fd, parse_json, read_at, safe_path

MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_ARTIFACTS = 256
MAX_HTML_BYTES = 50 * 1024 * 1024  # the embedded data and the whole page; more is INPUT_TOO_LARGE
_TOO_LARGE = "The report and its artifacts exceed the 50 MiB limit of report.html."
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_STYLESHEET = '<link rel="stylesheet" href="app.css">'
_SCRIPT = '<script src="app.js" defer></script>'
_LOGO = '"nimbus.svg"'
_ESCAPES = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026"}


def asset(name: str) -> str:
    """One bundled front-end file as text (`serve` and the HTML report share these)."""
    try:
        return resources.files("nimbus.web").joinpath(name).read_text(encoding="utf-8")
    except (OSError, ModuleNotFoundError):
        raise NimbusError("INTERNAL_ERROR", "The bundled web front end is missing.", 3) from None


def rule_catalog() -> list[dict[str, object]]:
    """The same rows as `nimbus rules` (JSON)."""
    return [{"rule_id": rule.rule_id, "title": rule.title, "check_ids": sorted(rule.check_ids)}
            for rule in sorted(RULES, key=lambda r: r.rule_id)]


def data_json(value: object) -> str:
    """JSON that is safe inside a `<script>` element and in a JS string context."""
    text = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    return "".join(_ESCAPES.get(char, char) for char in text)


def _hash(text: str) -> str:
    return "sha256-" + base64.b64encode(sha256(text.encode("utf-8")).digest()).decode("ascii")


def _inline(index: str, marker: str) -> None:
    if index.count(marker) != 1:
        raise NimbusError("INTERNAL_ERROR", "The bundled web page does not match the report template.", 3)


def render_html(report_json: bytes, files: Mapping[str, str], *, report_path: str | None = None) -> str:
    """Render the report (bytes of `report.json`) and its artifact texts into one HTML document.

    `report_path` is the report as the user would name it on the command line; the Verify tab prints it in the
    `nimbus verify-plan` / `nimbus confirm` commands (default `report.json`)."""
    if len(report_json) + sum(len(text) for text in files.values()) > MAX_HTML_BYTES:
        raise NimbusError("INPUT_TOO_LARGE", _TOO_LARGE)
    report = parse_json(report_json)
    if not isinstance(report, dict):
        raise NimbusError("INVALID_REPORT", "The report must be a JSON object.")
    index, style, script = asset("index.html"), asset("app.css"), asset("app.js")
    for marker in (_STYLESHEET, _SCRIPT, _LOGO):
        _inline(index, marker)
    if "</script" in script.lower() or "</style" in style.lower() or "<!--" in script:
        raise NimbusError("INTERNAL_ERROR", "The bundled web assets cannot be inlined safely.", 3)
    logo = base64.b64encode(asset("nimbus.svg").encode("utf-8")).decode("ascii")
    data: dict[str, object] = {
        "version": __version__, "report": report,
        "files": {name: files[name] for name in sorted(files)},
        "hints": HINTS, "rules": rule_catalog(),
    }
    if report_path is not None:
        data["report_path"] = report_path
    blob = data_json(data)  # ASCII, so its length is its size in bytes
    policy = (f"default-src 'none'; script-src '{_hash(script)}'; style-src '{_hash(style)}'; img-src data:; "
              "base-uri 'none'; form-action 'none'")
    meta = f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
    page = (index.replace(_LOGO, f'"data:image/svg+xml;base64,{logo}"')
            .replace(_STYLESHEET, f"<style>{style}</style>").replace(_SCRIPT, ""))
    head = page.find("<head>")
    if head < 0:
        raise NimbusError("INTERNAL_ERROR", "The bundled web page has no head element.", 3)
    page = page[:head + 6] + meta + page[head + 6:]
    opening, closing = '<script type="application/json" id="nimbus-data">', f"</script><script>{script}</script>"
    if len(blob) + len((page + opening + closing).encode("utf-8")) > MAX_HTML_BYTES:
        raise NimbusError("INPUT_TOO_LARGE", _TOO_LARGE)
    block = opening + blob + closing
    tail = page.rfind("</body>")
    return (page + block) if tail < 0 else page[:tail] + block + page[tail:]


def artifact_names(report: Mapping[str, object]) -> list[str]:
    """Names the report itself lists (its artifacts and each result's), validated as plain 1-3 component paths."""
    candidates: list[object] = []
    artifacts = report.get("artifacts")
    if isinstance(artifacts, list):
        candidates.extend(artifacts)
    results = report.get("results")
    if isinstance(results, list):
        for result in results:
            listed = result.get("artifacts") if isinstance(result, dict) else None
            if isinstance(listed, list):
                candidates.extend(listed)
    names: set[str] = set()
    for item in candidates:
        if item == "report.html":  # the page itself is never embedded in a page
            continue
        if isinstance(item, str) and 1 <= len(parts := item.split("/")) <= 3 \
                and all(_NAME.fullmatch(part) for part in parts):
            names.add(item)
        if len(names) >= MAX_ARTIFACTS:
            break
    return sorted(names)


def _read_artifact(root_fd: int, name: str) -> str | None:
    *folders, leaf = name.split("/")
    fds = [root_fd]
    try:
        for folder in folders:
            fds.append(os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        return decode_text(read_at(fds[-1], leaf, MAX_ARTIFACT_BYTES), "INVALID_REPORT")
    except (OSError, NimbusError):
        return None
    finally:
        for fd in fds[1:]:
            os.close(fd)


def read_run_files(report_dir: Path, report: Mapping[str, object], workspace: Path | None) -> dict[str, str]:
    """UTF-8 text of the artifacts the report lists, read from its directory; unreadable ones are left out.

    More than `MAX_HTML_BYTES` of text in total is `INPUT_TOO_LARGE` (it could not be embedded anyway)."""
    directory = safe_path(report_dir, workspace)
    contents: dict[str, str] = {}
    total = 0
    try:
        with directory_fd(directory) as fd:
            for name in artifact_names(report):
                text = _read_artifact(fd, name)
                if text is not None:
                    total += len(text)
                    if total > MAX_HTML_BYTES:
                        raise NimbusError("INPUT_TOO_LARGE", _TOO_LARGE)
                    contents[name] = text
    except OSError:
        raise NimbusError("UNSAFE_PATH", "Cannot safely read the selected report directory.") from None
    return contents
