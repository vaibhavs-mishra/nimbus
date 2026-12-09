#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the Nimbus website and docs: stage sources, run `mkdocs build --strict`, run post-checks.

Usage: python scripts/build_site.py [--out _site]

Source files are never modified; everything is staged under build/site-src. No network access, no shell.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from site_boundary import (
    SAMPLES,
    file_tree,
    post_checks,
    publication_inputs,
    require_exact,
)

ROOT = Path(__file__).resolve().parent.parent
STAGE = ROOT / "build" / "site-src"
MEDIA_REL = "demo/media"


def fail(message: str) -> None:
    print(f"build_site: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_mkdocs() -> None:
    if importlib.util.find_spec("mkdocs") is None:
        fail("mkdocs is not installed; run: pip install -e '.[docs]'")


def stage_sources() -> tuple[set[str], dict[str, Path]]:
    """Copy the reviewed public inputs, returning the stage inventory and sample sources."""
    if STAGE.parent.is_symlink() or STAGE.is_symlink():
        fail("build/site-src and its parent must not be symbolic links")
    sources, fixture_sources = publication_inputs(ROOT)
    if STAGE.exists():
        shutil.rmtree(STAGE)
    for destination, source in sources.items():
        target = STAGE / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return set(sources), fixture_sources


def parse_srt(path: Path) -> list[tuple[str, str]]:
    cues: list[tuple[str, str]] = []
    for block in re.split(r"\n\s*\n", path.read_text(encoding="utf-8").strip().replace("\r\n", "\n")):
        lines = block.strip().split("\n")
        if len(lines) < 3 or "-->" not in lines[1]:
            continue
        start = lines[1].split("-->")[0].strip()
        h, m, s = start.split(",")[0].split(":")
        stamp = f"{int(h) * 60 + int(m)}:{int(s):02d}"
        cues.append((stamp, " ".join(lines[2:]).strip()))
    return cues


def transcript_html(srt: Path) -> str:
    cues = parse_srt(srt)
    if not cues:
        fail(f"no caption cues for the transcript: {srt.relative_to(STAGE)}")
    items = "".join(f'<li><span class="tele">{t}</span> {html.escape(text)}</li>' for t, text in cues)
    return f'<ol class="transcript">{items}</ol>'


def fill_markers(version: str, rules: int, checks: int, issued: str, srt: Path) -> None:
    """Fill the generated blocks in the staged marketing pages."""
    from nimbus.rules.registry import catalog_markdown

    rules_page = STAGE / "rules.md"
    text = rules_page.read_text(encoding="utf-8")
    block = re.compile(r"<!-- rules:start -->.*?<!-- rules:end -->", re.S)
    if not block.search(text):
        fail("rules.md has no <!-- rules:start --> ... <!-- rules:end --> block")
    rules_page.write_text(
        block.sub(lambda _m: "<!-- rules:start -->\n\n" + catalog_markdown().rstrip() + "\n\n<!-- rules:end -->", text),
        encoding="utf-8",
    )
    index = STAGE / "index.md"
    text = index.read_text(encoding="utf-8")
    if "<!-- transcript -->" not in text:
        fail("index.md has no <!-- transcript --> marker")
    index.write_text(text.replace("<!-- transcript -->", transcript_html(srt)), encoding="utf-8")
    values = {"[[VERSION]]": version, "[[RULES]]": str(rules), "[[CHECKS]]": str(checks), "[[ISSUED]]": issued}
    for page in STAGE.glob("*.md"):
        text = page.read_text(encoding="utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        page.write_text(text, encoding="utf-8")


def issued_date() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    moment = dt.datetime.fromtimestamp(int(epoch), dt.UTC) if epoch else dt.datetime.now(dt.UTC)
    return moment.strftime("%Y-%m-%d")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="_site", help="output directory (default: _site)")
    args = parser.parse_args()
    require_mkdocs()
    out = (ROOT / args.out).resolve()
    if ROOT not in out.parents:
        fail(f"--out must be inside the repository: {out}")
    for name in ("build/site-src", "website/pages", "website/theme", "docs/screenshots", "schema", "fixtures"):
        protected = ROOT / name
        if out == protected or out in protected.parents or protected in out.parents:
            fail(f"--out must not overlap a site input or staging directory: {name}")

    sys.path.insert(0, str(ROOT / "src"))
    import nimbus
    from nimbus.rules.registry import RULES, SUPPORTED_CHECKS
    from site_sample import stage_sample

    marker = out / ".nimbus-site-output"
    if out.exists() and (marker.is_symlink() or not marker.is_file()):
        fail(f"refusing to replace an existing directory not created by this build: {out}")
    issued = issued_date()
    try:
        staged, fixture_sources = stage_sources()
        fill_markers(
            nimbus.__version__, len(RULES), len(SUPPORTED_CHECKS), issued,
            STAGE / MEDIA_REL / "nimbus-demo.srt",
        )
        stage_sample(STAGE, fixture_sources)
        require_exact(file_tree(STAGE), staged | SAMPLES, "staged site")
    except (OSError, ValueError) as error:
        fail(str(error))
    if out.exists():
        shutil.rmtree(out)

    env = dict(
        os.environ,
        NIMBUS_VERSION=nimbus.__version__,
        NIMBUS_RULES=str(len(RULES)),
        NIMBUS_CHECKS=str(len(SUPPORTED_CHECKS)),
        NIMBUS_ISSUED=issued,
    )
    cmd = [sys.executable, "-m", "mkdocs", "build", "--strict", "-f", "mkdocs.yml", "-d", str(out)]
    result = subprocess.run(cmd, cwd=ROOT, env=env, check=False)  # noqa: S603 - fixed argument list, no shell
    if result.returncode != 0:
        fail("mkdocs build --strict failed")
    try:
        problems = post_checks(out, staged)
    except (OSError, ValueError) as error:
        fail(str(error))
    if problems:
        fail("\n".join(problems))
    marker.touch()
    print(f"build_site: ok -> {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
