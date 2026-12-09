# SPDX-License-Identifier: Apache-2.0
import re
from pathlib import Path

from nimbus.hints import HINTS

SRC = Path(__file__).resolve().parents[2] / "src" / "nimbus"
# Upper-case literals that are enum values, env names or verdicts rather than reason codes.
NOT_CODES = {
    "CHECKPOINT_DISABLE", "CLIENT_IMPACT", "ENCRYPT_DECRYPT", "IN_PLACE", "LITERAL_NAME",
    "MAINTENANCE_WINDOW", "MIGRATION_GUIDE", "NOT_LITERAL", "NOT_RUN", "NO_CHANGE", "NOT_IN_RESCAN",
    "RESCAN_FAIL", "RESCAN_OTHER", "RESCAN_PASS", "STATE_ID", "SYMMETRIC_DEFAULT", "TF_IN_AUTOMATION",
    # Prowler CSV column names (inputs.py)
    "ACCOUNT_UID", "CHECK_ID", "CHECK_TITLE", "FINDING_UID", "RESOURCE_NAME", "RESOURCE_UID",
    # lark token name (tf_eval.py)
    "STRING_CHARS",
}
LITERAL = re.compile(r'"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)"')
ERROR = re.compile(r'NimbusError\(\s*"([A-Z][A-Z_]+)"')


def _codes() -> set[str]:
    found: set[str] = set()
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        found.update(ERROR.findall(text))
        found.update(LITERAL.findall(text))
    return found - NOT_CODES


def test_every_reason_code_has_a_hint():
    missing = sorted(_codes() - set(HINTS))
    assert not missing, missing


def test_every_hint_belongs_to_a_live_reason_code():
    stale = sorted(set(HINTS) - _codes())  # e.g. the HTTP codes of the removed `nimbus serve`
    assert not stale, stale


def test_hints_are_short_plain_sentences():
    for code, text in HINTS.items():
        assert 1 <= len(text) <= 200, code
        assert text.isascii() and text.isprintable(), code


def test_required_codes_and_verbatim_texts():
    for code in ("EXCLUDED_BY_FILTER", "ACCEPTED_BY_EXCEPTION", "PARAMETER_REQUIRED", "INVALID_CONFIG",
                 "INPUT_TOO_LARGE", "NOT_EVALUATED"):
        assert code in HINTS
    assert HINTS["STATE_REQUIRED"] == (
        "This check cannot be matched by name. Run `terraform show -json > state.json` and pass --state.")


SITE = "https://vaibhavs-mishra.github.io/nimbus/docs/"


def test_configuration_hints_cite_the_configuration_page():
    for code in ("INVALID_CONFIG", "PARAMETER_REQUIRED"):
        assert f"{SITE}configuration/" in HINTS[code], code


def test_hints_cite_published_site_pages_never_repository_doc_paths():
    assert not [code for code, text in HINTS.items() if re.search(r"\bdocs/\d", text)]
    pages = {"configuration/", "data-contract/"}
    for code, text in HINTS.items():
        for url in re.findall(r"https://\S+", text):
            assert url.rstrip(").,").removeprefix(SITE) in pages, (code, url)


def test_plan_verdict_hints_say_what_the_code_means():
    assert "different action" in HINTS["UNEXPECTED_ACTION"]
    assert "unrecognize" not in HINTS["UNEXPECTED_ACTION"]
    destructive = HINTS["DESTRUCTIVE_ACTION"]
    assert "forgets" in destructive and "unknown action" in destructive and "replaces" in destructive
