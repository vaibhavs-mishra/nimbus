# SPDX-License-Identifier: Apache-2.0
"""Exact input and output boundaries for the public Nimbus site."""

from __future__ import annotations

import gzip
import json
import os
import posixpath
import re
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree

SITE_URL = "https://vaibhavs-mishra.github.io/nimbus/"
SITE_ORIGIN = urlsplit(SITE_URL).netloc
SITE_BASE = urlsplit(SITE_URL).path
# Maintainer-only documentation is never part of the site; the inventory is refused if it lists any.
INTERNAL_PREFIX = "docs/" + "internal/"
PAGES = "website/pages/"
THEME = "website/theme/"

MARKDOWN = {
    "index.md", "demo.md", "how-it-works.md", "safety.md", "rules.md", "install.md", "about.md",
    "docs/index.md", "docs/first-proposal.md", "docs/inputs.md", "docs/review-output.md",
    "docs/plan-and-rescan.md", "docs/interfaces.md", "docs/commands.md", "docs/configuration.md",
    "docs/troubleshooting.md",
    "docs/architecture.md", "docs/data-contract.md", "docs/rules.md", "docs/testing.md",
    "docs/security-model.md", "docs/decisions.md",
}
# Repository documentation published as-is under /docs/<name>/ (maintainer-only documentation is never staged).
REPO_DOCS = {
    "docs/architecture.md", "docs/data-contract.md", "docs/rules.md", "docs/testing.md",
    "docs/security-model.md", "docs/decisions.md",
}
SHARED_ASSETS = {
    "docs/screenshots/report-dark.png", "docs/screenshots/report-mobile.png", "docs/screenshots/report-patch.png",
    "schema/report-1.0.0.schema.json", "schema/plan-verdict.schema.json", "schema/confirm-verdict.schema.json",
}
FIXTURES = {
    "fixtures/ocsf/s3_public_access_fail.json", "fixtures/terraform/insecure/main.tf",
    "fixtures/plans/create_only.json",
}
SAMPLES = {
    "samples/s3/finding.json", "samples/s3/infra/main.tf", "samples/s3/report.json",
    "samples/s3/nimbus.patch", "samples/s3/plan.json",
}
REQUIRED_ASSETS = {
    "demo/media/nimbus-demo.mp4", "demo/media/nimbus-demo-poster.jpg",
    "demo/media/nimbus-demo.srt", "demo/media/nimbus-demo.vtt", "robots.txt",
}
MKDOCS_FILES = {
    "404.html", "sitemap.xml", "sitemap.xml.gz", "search/search_index.json",
    "search/lunr.js", "search/main.js", "search/worker.js",
}
PUBLIC_ASSET_SUFFIXES = {".css", ".js", ".woff2", ".svg", ".png", ".jpg", ".txt", ".mp4", ".srt", ".vtt"}
EXACT_PATH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
MAX_FILE_BYTES = 50 * 1024 * 1024
OFFSITE_CSS = re.compile(r"""(?:url\(\s*|@import\s+)["']?\s*(?:https?:|//)""", re.I)


def _raise_walk_error(error: OSError) -> None:
    raise error


def file_tree(root: Path) -> set[str]:
    """List regular files without following links, including ignored/hidden entries."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"expected a real directory: {root}")
    files = set()
    for directory, dirs, names in os.walk(root, onerror=_raise_walk_error):
        parent = Path(directory)
        for name in dirs + names:
            path = parent / name
            if path.is_symlink():
                raise ValueError(f"symbolic link is not allowed: {path}")
        for name in names:
            path = parent / name
            if not path.is_file():
                raise ValueError(f"not a regular file: {path}")
            files.add(path.relative_to(root).as_posix())
    return files


def require_exact(actual: set[str], expected: set[str], label: str) -> None:
    problems = [f"{label}: missing {name}" for name in sorted(expected - actual)]
    problems += [f"{label}: unlisted {name}" for name in sorted(actual - expected)]
    if problems:
        raise ValueError("\n".join(problems))


def _source(root: Path, name: str) -> Path:
    path = root
    for part in name.split("/"):
        path /= part
        if path.is_symlink():
            raise ValueError(f"symbolic link in publication input: {path.relative_to(root)}")
    if not path.is_file():
        raise ValueError(f"missing or not a regular publication input: {name}")
    return path


def _route_output(markdown: str) -> str:
    path = PurePosixPath(markdown)
    if path.stem != "index":
        path = path.with_suffix("") / "index.md"
    return path.with_suffix(".html").as_posix()


INDEXED_PAGES = {_route_output(name) for name in MARKDOWN}


def _output_paths(staged: set[str]) -> set[str]:
    files = MKDOCS_FILES.copy()
    for name in sorted(staged):
        destination = _route_output(name) if name in MARKDOWN else name
        if destination in files:
            raise ValueError(f"duplicate rendered destination: {destination}")
        files.add(destination)
    for name in sorted(files):
        for parent in PurePosixPath(name).parents:
            if parent.as_posix() in files:
                raise ValueError(f"rendered path {parent} would be both file and directory")
    return files


def publication_inputs(root: Path) -> tuple[dict[str, Path], dict[str, Path]]:
    """Return staged destinations and the separately approved sample transformation inputs."""
    inventory = _source(root, "scripts/site-public-files.txt")
    staged: dict[str, Path] = {}
    fixtures: dict[str, Path] = {}
    pages, templates = set(), set()
    seen = set()
    for line, name in enumerate(inventory.read_text(encoding="utf-8").splitlines(), 1):
        if name.startswith(INTERNAL_PREFIX):
            raise ValueError(f"{inventory.name}:{line}: maintainer-only documentation is not part of the site: {name}")
        if not EXACT_PATH.fullmatch(name):
            raise ValueError(f"{inventory.name}:{line}: expected one exact repository-relative filename")
        if name in seen:
            raise ValueError(f"{inventory.name}:{line}: duplicate input {name}")
        seen.add(name)
        source = _source(root, name)
        if name in FIXTURES:
            fixtures[name] = source
            continue
        if name.startswith(THEME) and source.suffix == ".html":
            templates.add(name.removeprefix(THEME))
            continue
        if name in SHARED_ASSETS | REPO_DOCS:
            destination = name
        elif name.startswith(PAGES):
            destination = name.removeprefix(PAGES)
            if (destination not in MARKDOWN | REQUIRED_ASSETS
                    and source.suffix not in PUBLIC_ASSET_SUFFIXES):
                raise ValueError(f"file is outside the public page and asset types: {name}")
            pages.add(destination)
        else:
            raise ValueError(f"file is outside the publication boundary: {name}")
        if destination in staged or destination.startswith("samples/"):
            raise ValueError(f"duplicate or reserved staging destination: {destination}")
        staged[destination] = source

    require_exact(file_tree(root / PAGES), pages, PAGES.rstrip("/"))
    require_exact(file_tree(root / THEME), templates, THEME.rstrip("/"))
    require_exact(set(fixtures), FIXTURES, "sample fixture inputs")
    required = MARKDOWN | SHARED_ASSETS | REQUIRED_ASSETS
    require_exact(set(staged) & required, required, "public sources")
    _output_paths(set(staged) | SAMPLES)  # Reject collisions before staging or invoking MkDocs.
    return staged, fixtures


class _Document(HTMLParser):
    def __init__(self, text: str) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.links: list[tuple[str, str, str]] = []
        self.errors: list[str] = []
        self.feed(text)
        self.close()
        for style in re.findall(r"<style\b[^>]*>(.*?)</style>", text, re.S | re.I):
            if OFFSITE_CSS.search(style):
                self.errors.append("off-site resource in <style>")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "base":
            self.errors.append("<base> changes how links resolve under /nimbus/")
        for attr, value in attrs:
            if value is None:
                continue
            if attr == "id" or (tag == "a" and attr == "name"):
                self.ids.add(value)
            elif attr in {"href", "src", "poster", "data-src", "xlink:href"} or (tag, attr) == ("object", "data"):
                self.links.append((tag, attr, value))
            elif attr in {"srcset", "imagesrcset"}:
                # The first token of each candidate is its URL, possibly including a data URL comma.
                while value := value.lstrip(" ,\t\r\n\f"):
                    url, *tail = value.split(None, 1)
                    self.links.append((tag, attr, url.rstrip(",")))
                    value = tail[0] if tail else ""
                    if not url.endswith(","):
                        value = value.partition(",")[2]
            elif attr == "style" and OFFSITE_CSS.search(value):
                self.errors.append(f"off-site resource in <{tag} style>")


def _route(file: str) -> str:
    return file[:-len("index.html")] if file == "index.html" or file.endswith("/index.html") else file


def _resolve(url: str, source: str, files: set[str], documents: dict[str, _Document], *,
             navigation: bool = False) -> str | None:
    """Resolve a rendered link like the deployed browser, never by opening an arbitrary path."""
    parsed = urlsplit(urljoin(SITE_URL + _route(source), url.replace("\\", "/")))
    if parsed.netloc != SITE_ORIGIN or parsed.scheme not in {"http", "https"}:
        if navigation and parsed.scheme in {"http", "https", "mailto", "tel"}:
            return None
        if not navigation and parsed.scheme in {"data", "blob"}:
            return None
        raise ValueError(f"off-site resource or unsupported link: {url!r}")
    path = unquote(parsed.path)
    normalized = posixpath.normpath(path)
    if normalized == SITE_BASE.rstrip("/"):
        destination = "index.html"
    elif normalized.startswith(SITE_BASE):
        destination = normalized.removeprefix(SITE_BASE)
        index = destination + "/index.html"
        if path.endswith("/") or (destination not in files and index in files):
            destination = index
    else:
        raise ValueError(f"link leaves the /nimbus/ site: {url!r}")
    if destination not in files:
        raise ValueError(f"missing link target: {url!r} ({destination})")
    if (fragment := unquote(parsed.fragment)) and destination in documents:
        if fragment not in documents[destination].ids:
            raise ValueError(f"missing fragment: {url!r} in {destination}")
    return destination


def _check_indexes(out: Path, files: set[str], documents: dict[str, _Document]) -> list[str]:
    problems = []
    try:
        sitemap = (out / "sitemap.xml").read_bytes()
        if gzip.decompress((out / "sitemap.xml.gz").read_bytes()) != sitemap:
            raise ValueError("sitemap.xml.gz does not match sitemap.xml")
        root = ElementTree.fromstring(sitemap)
        locations = [node.text or "" for node in root.findall("{*}url/{*}loc")]
        expected = {SITE_URL + _route(page) for page in INDEXED_PAGES}
        require_exact(set(locations), expected, "sitemap.xml locations")
    except (OSError, ValueError, EOFError, ElementTree.ParseError) as error:
        problems.append(f"sitemap: {error}")

    try:
        index = json.loads((out / "search/search_index.json").read_text(encoding="utf-8"))
        entries = index.get("docs") if isinstance(index, dict) else None
        if not isinstance(entries, list):
            raise ValueError("expected a docs list")
        locations = set()
        for entry in entries:
            url = entry.get("location") if isinstance(entry, dict) else None
            if not isinstance(url, str):
                raise ValueError("expected a string location")
            destination = _resolve(url, "index.html", files, documents)
            if destination not in INDEXED_PAGES:
                raise ValueError(f"unlisted page location: {url!r}")
            if not urlsplit(url).fragment:
                locations.add(url)
        require_exact(locations, {_route(page) for page in INDEXED_PAGES}, "search page locations")
    except (OSError, ValueError) as error:
        problems.append(f"search index: {error}")
    return problems


def post_checks(out: Path, staged: set[str]) -> list[str]:
    files = file_tree(out)
    require_exact(files, _output_paths(staged | SAMPLES), "rendered site")
    problems = []
    documents = {}
    for rel in sorted(files):
        path = out / rel
        if path.stat().st_size > MAX_FILE_BYTES:
            problems.append(f"{rel}: larger than 50 MB")
        elif path.suffix == ".html":
            documents[rel] = _Document(path.read_text(encoding="utf-8"))
        elif path.suffix == ".css" and OFFSITE_CSS.search(path.read_text(encoding="utf-8")):
            problems.append(f"{rel}: off-site resource in CSS")

    for rel, document in documents.items():
        problems.extend(f"{rel}: {error}" for error in document.errors)
        for tag, attr, url in document.links:
            try:
                _resolve(url, rel, files, documents, navigation=attr == "href" and tag in {"a", "area"})
            except ValueError as error:
                problems.append(f"{rel}: <{tag} {attr}>: {error}")
    problems.extend(_check_indexes(out, files, documents))
    return problems
