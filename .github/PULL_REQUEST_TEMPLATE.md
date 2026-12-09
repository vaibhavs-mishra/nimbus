## What and why

## Checklist

- [ ] Tests added or updated; `pytest -q` (and the TUI checks if `tui/` changed) pass locally
- [ ] `ruff check` and `mypy` pass
- [ ] Documented counts (rules/checks) and docs updated; `CHANGELOG.md` entry added
- [ ] New allowlist entries in `impact.py` carry provider-source citations
- [ ] Goldens in `fixtures/expected/` unchanged, or the change is intended and explained
- [ ] No command execution, no AWS credentials, no modification of user Terraform
