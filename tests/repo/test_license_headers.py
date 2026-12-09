# SPDX-License-Identifier: Apache-2.0
"""Every source file carries the SPDX identifier on its first line (after a shebang), and `NOTICE` ships."""
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PYTHON = "# SPDX-License-Identifier: Apache-2.0"
RUST = "// SPDX-License-Identifier: Apache-2.0"


def sources() -> list[tuple[Path, str]]:
    found = [(path, PYTHON) for folder in ("src", "tests", "scripts") for path in sorted((ROOT / folder).rglob("*.py"))]
    found += [(path, RUST) for path in sorted((ROOT / "tui").rglob("*.rs")) if "target" not in path.relative_to(ROOT).parts]
    return found


def test_source_tree_is_found():
    kinds = {header for _, header in sources()}
    assert kinds == {PYTHON, RUST}
    assert len(sources()) > 100


@pytest.mark.parametrize(("path", "header"), sources(), ids=lambda value: value.name if isinstance(value, Path) else "")
def test_source_file_starts_with_the_spdx_identifier(path, header):
    lines = path.read_text(encoding="utf-8").splitlines()
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    assert lines and lines[0] == header, f"{path.relative_to(ROOT)} must start with `{header}`"


def test_notice_names_the_project_the_copyright_and_the_license():
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert notice.startswith("Nimbus\n")
    assert "Copyright 2026 Vaibhav Shankar Mishra" in notice
    assert "Apache License, Version 2.0" in notice
    assert "NOTICE" in tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["license-files"]
