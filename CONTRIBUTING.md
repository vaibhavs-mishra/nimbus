# Contributing to Nimbus

Thank you for helping. Nimbus turns Prowler findings and a Terraform root into reviewable, print-only remediation
proposals. Contributions of rules, fixtures, tests, documentation and bug fixes are welcome.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
```

Python 3.11 or newer. The terminal UI needs a Rust toolchain (`rustup`). No AWS credentials, Terraform CLI or
network access are needed or used.

## Tests and checks

```bash
pytest -q                                   # Python suite (tests/{core,rules,cli,real,repo})
ruff check
mypy
cargo fmt --manifest-path tui/Cargo.toml --check
cargo clippy --manifest-path tui/Cargo.toml --all-targets -- -D warnings
NIMBUS_BIN="$(command -v nimbus)" cargo test --manifest-path tui/Cargo.toml
```

Documentation site: `pip install '.[docs]' && python scripts/build_site.py --out _site` builds it with strict link
checking.

Golden outputs under `fixtures/expected/` must stay byte-identical unless the change is intended and explained.

## Safety rules (never relax)

Nimbus never runs terraform, git, gh or AWS commands, never uses `shell=True`, needs no AWS credentials, never
modifies user Terraform (fixes are patch hunks only), and delivery is print-only. See
[docs/security-model.md](docs/security-model.md) and [AGENTS.md](AGENTS.md).

## Adding a rule

1. One module under `src/nimbus/rules/` and one line in `rules/registry.py`.
2. Allowlist entries in [`src/nimbus/impact.py`](src/nimbus/impact.py) (`IN_PLACE`, `CREATABLE`) **with a
   provider-source citation** (terraform-provider-aws file and lines). Force-new attributes are never patched.
3. A section in [docs/rules.md](docs/rules.md), fixtures, and tests (patch text, already-compliant, non-literal,
   `ignore_changes`, `count`, state match, convergence).
4. Update every documented rule/check count (`tests/repo/test_catalog_docs.py` enforces README and docs),
   `CHANGELOG.md`, and add a row to [docs/decisions.md](docs/decisions.md) when a contract changes.

Admission test (D33, amended by D44; see [docs/decisions.md](docs/decisions.md)): a fix is admitted only if it needs
no user choice. A rule whose fix needs a choice (for example a KMS key ARN or retention period) is admitted only when
the choice is an explicit `nimbus.toml` parameter (a missing one refuses with `PARAMETER_REQUIRED`, never a
default), the fix stays one scalar literal, and recurring cost or key-access effects are disclosed in the notes and
classed `CLIENT_IMPACT`.

## Good first contributions

Rule candidates are listed in [docs/rules.md](docs/rules.md) under "Candidates after 1.0"; each must be vetted
against the provider and Prowler source before it is added. Issues labelled
[`good first issue`](https://github.com/vaibhavs-mishra/nimbus/labels/good%20first%20issue) are a good place to
start, as are documentation fixes and new refusal-path tests.

## Pull requests

1. Fork the repository and create a branch.
2. Make one logical change per pull request, with a short imperative commit subject (72 characters or fewer).
3. Run the checks listed in the pull request template and say honestly which ones you ran.
4. Open the pull request and fill in the template.

Report security issues privately as described in [SECURITY.md](SECURITY.md), not in a public issue.
