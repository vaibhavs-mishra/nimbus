# SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import json
import os
import re
from pathlib import Path

import pytest

from nimbus import __version__
from nimbus.deliver import run_fix
from nimbus.errors import NimbusError
from nimbus.hints import HINTS
from nimbus.report_html import (
    MAX_HTML_BYTES,
    artifact_names,
    read_run_files,
    render_html,
    rule_catalog,
)

DATA = re.compile(r'<script type="application/json" id="nimbus-data">(.*?)</script>', re.DOTALL)
WEB = Path(__file__).resolve().parents[2] / "src" / "nimbus" / "web"
HOSTILE = ['</script><script>alert(1)</script>', "<img src=x onerror=alert(1)>", 'say "hi" & <b>', "line\u2028sep\u2029end",
           "<!-- x -->", "\\u003c"]
# Markup sinks, code evaluation and every network or navigation API: the viewer only reads its embedded data.
FORBIDDEN = [
    r"\.innerHTML\b", r"\bouterHTML\b", r"\binsertAdjacentHTML\b", r"\bcreateContextualFragment\b", r"\beval\s*\(",
    r"\bnew\s+Function\b", r"\bFunction\s*\(", r"\bdocument\s*\.\s*write(ln)?\b", r"\b(setTimeout|setInterval)\s*\(\s*[\"'`]",
    r"\bsetAttribute\s*\(\s*[\"']on", r"\bsetAttribute\s*\(\s*[\"']style[\"']", r"\bsrcdoc\b", r"\bfetch\s*\(",
    r"\bXMLHttpRequest\b", r"\bWebSocket\b", r"\bEventSource\b", r"\bsendBeacon\b", r"\bimportScripts\b",
    r"\bimport\s*\(", r"\bwindow\.open\b", r"\blocation\s*(\.href\s*)?=", r"\bpostMessage\b", r"\bserviceWorker\b",
]


@pytest.fixture
def run(workspace):
    report, _ = run_fix(Path("fixtures/ocsf/real_v06.json"), Path("fixtures/terraform/real_v06"), Path("out"),
                        state=Path("fixtures/state/real_v06.json"), workspace=workspace)
    raw = (workspace / "out/report.json").read_bytes()
    files = read_run_files(workspace / "out", json.loads(raw), workspace)
    return raw, files


def blob(html):
    found = DATA.findall(html)
    assert len(found) == 1
    return found[0]


def test_data_block_round_trips(run):
    raw, files = run
    html = render_html(raw, files)
    data = json.loads(blob(html))
    assert set(data) == {"version", "report", "files", "hints", "rules"}
    assert data["version"] == __version__ and data["report"] == json.loads(raw) and data["files"] == files
    assert data["hints"] == HINTS and data["rules"] == rule_catalog()
    assert {"nimbus.patch", "pr.md", "NEXT_STEPS.md", "tiers/safe.patch", "tiers/all.patch"} <= set(files)
    assert "report.json" not in files
    named = json.loads(blob(render_html(raw, files, report_path="out dir/report.json")))
    assert named["report_path"] == "out dir/report.json"  # printed in the Verify commands


def test_hostile_strings_are_escaped(run):
    raw, files = run
    report = json.loads(raw)
    for index, text in enumerate(HOSTILE):
        report["results"][index]["message"] = text
        report["results"][index]["finding"]["resource_name"] = text
    report["caveats"].append(HOSTILE[0])
    files = {**files, "pr.md": "\n".join(HOSTILE), "tf/<x>&.tf": HOSTILE[0]}
    html = render_html(json.dumps(report).encode(), files)
    inside = blob(html)
    assert "<" not in inside and ">" not in inside and "&" not in inside
    assert "\u2028" not in html and "\u2029" not in html and inside.isascii()
    for text in HOSTILE[:3]:
        assert text not in html
    assert html.count("</script>") == 2 and html.count("<script") == 2
    data = json.loads(inside)
    assert data["files"]["pr.md"] == "\n".join(HOSTILE) and data["files"]["tf/<x>&.tf"] == HOSTILE[0]
    for index, text in enumerate(HOSTILE):
        assert data["report"]["results"][index]["message"] == text
        assert data["report"]["results"][index]["finding"]["resource_name"] == text
    assert data["report"]["caveats"][-1] == HOSTILE[0]


def test_csp_hashes_match_the_inlined_bytes(run):
    html = render_html(*run)
    meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', html)
    assert meta and html.index(meta.group(0)) < html.index("<style>") < html.index('id="nimbus-data"')

    def digest(text):
        return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()

    style = re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    script = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(style) == 1 and len(script) == 1
    assert meta.group(1) == (f"default-src 'none'; script-src '{digest(script[0])}'; "
                             f"style-src '{digest(style[0])}'; img-src data:; base-uri 'none'; form-action 'none'")
    assert "unsafe-inline" not in html and "unsafe-eval" not in html
    assert script[0].strip() and style[0].strip()
    assert html.index(script[0]) > html.index('id="nimbus-data"')


def test_page_is_self_contained_and_deterministic(run):
    raw, files = run
    first, second = render_html(raw, files), render_html(raw, dict(reversed(list(files.items()))))
    assert first == second
    assert 'rel="stylesheet"' not in first and 'src="app.js"' not in first and 'href="app.css"' not in first
    assert not re.search(r'(?:src|href|action)="(?!data:|#)', first)
    assert first.lstrip().lower().startswith("<!doctype html>")
    assert first.count("data:image/svg+xml;base64,") == 1  # the mascot, embedded once
    page = DATA.sub("", first)  # the report data may name URLs (e.g. SQS queue URLs); the page itself never does
    assert re.search(r"(?i)\b(?:https?|wss?|ftp)://|//[a-z0-9.-]+\.[a-z]{2,}/", page) is None


def test_viewer_script_uses_no_markup_sinks_or_network():
    script = (WEB / "app.js").read_text(encoding="utf-8")
    for pattern in FORBIDDEN:
        assert re.search(pattern, script) is None, pattern
    page = (WEB / "index.html").read_text(encoding="utf-8")
    assert re.search(r"\son[a-z]+\s*=", page, re.IGNORECASE) is None
    assert "javascript:" not in (page + script).lower()


def test_size_cap_is_input_too_large(run):
    raw, _ = run
    for files in ({"big.txt": "x" * (MAX_HTML_BYTES + 1)},
                  {"lt.txt": "<" * (MAX_HTML_BYTES // 5)}):  # under the cap as text, over it once escaped
        with pytest.raises(NimbusError) as caught:
            render_html(raw, files)
        assert caught.value.code == "INPUT_TOO_LARGE"


def test_read_run_files_caps_the_total(workspace):
    out = workspace / "out"
    out.mkdir()
    names = [f"part{i}.txt" for i in range(MAX_HTML_BYTES // (4 * 1024 * 1024) + 1)]
    for name in names:
        (out / name).write_bytes(b"x" * (4 * 1024 * 1024))
    with pytest.raises(NimbusError) as caught:
        read_run_files(out, {"artifacts": names}, workspace)
    assert caught.value.code == "INPUT_TOO_LARGE"


def test_invalid_report_is_refused():
    for raw in (b"[]", b"not json", b'"x"'):
        with pytest.raises(NimbusError):
            render_html(raw, {})


def test_artifact_names_are_plain_relative_paths():
    report = {"artifacts": ["a.patch", "tiers/safe.patch", "x/y/z.md", "w/x/y/z.md", "../up", "/abs", ".hidden", "a b",
                            "..", "dir//x", "", 3, None, "ok-1_2.tf", "a\\b", "line\nbreak"],
              "results": [{"artifacts": ["a.patch", "extra.md", "x/..", {"no": 1}]}, "junk", {"artifacts": "str"}]}
    assert artifact_names(report) == ["a.patch", "extra.md", "ok-1_2.tf", "tiers/safe.patch", "x/y/z.md"]
    assert artifact_names({"artifacts": "x", "results": 3}) == []
    assert len(artifact_names({"artifacts": [f"f{i}" for i in range(1000)]})) == 256


def test_read_run_files_enforces_the_read_rules(workspace):
    out = workspace / "out"
    (out / "tiers").mkdir(parents=True)
    (out / "ok.txt").write_text("fine")
    (out / "tiers" / "safe.patch").write_text("patch")
    (out / "big.txt").write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    (out / "edge.txt").write_bytes(b"x" * (4 * 1024 * 1024))
    (out / "binary.bin").write_bytes(b"\xff\xfe")
    (out / "nul.txt").write_bytes(b"a\x00b")
    (out / "sym.txt").symlink_to(out / "ok.txt")
    (out / "linked").symlink_to(out / "tiers")
    os.link(out / "ok.txt", out / "hard.txt")
    (out / "ok.txt").write_text("fine")
    (out / "subdir").mkdir()
    (out / "empty.txt").write_text("")
    report = {"artifacts": ["ok.txt", "tiers/safe.patch", "big.txt", "edge.txt", "binary.bin", "nul.txt", "sym.txt",
                            "linked/safe.patch", "hard.txt", "missing.txt", "subdir", "empty.txt", "../outside.txt"]}
    files = read_run_files(out, report, workspace)
    assert set(files) == {"tiers/safe.patch", "edge.txt", "empty.txt"}  # ok.txt is hard-linked, so it is skipped too
    assert files["tiers/safe.patch"] == "patch" and len(files["edge.txt"]) == 4 * 1024 * 1024


def test_read_run_files_refuses_directories_outside_the_workspace(workspace, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    with pytest.raises(NimbusError) as caught:
        read_run_files(outside, {"artifacts": ["a.txt"]}, workspace)
    assert caught.value.code == "UNSAFE_PATH"
    with pytest.raises(NimbusError):
        read_run_files(Path("../x"), {"artifacts": []}, workspace)
    (workspace / "real").mkdir()
    (workspace / "real" / "a.txt").write_text("a")
    (workspace / "alias").symlink_to(workspace / "real")
    with pytest.raises(NimbusError):
        read_run_files(workspace / "alias", {"artifacts": ["a.txt"]}, workspace)
