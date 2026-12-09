# Changelog

All notable changes to Nimbus are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-10

First public release. Earlier versions were not published.

### Added

- A rule catalog of 55 rules covering 67 Prowler checks. Each rule is classified as a **drop-in** fix (`ADDITIVE` or
  `IN_PLACE`) or, when no drop-in exists, a **migration guide** (`MIGRATION`); ambiguous or unsafe cases are refused
  with a stable reason code. See [docs/rules.md](docs/rules.md).
- `nimbus fix`: one command from Prowler findings (OCSF JSON, CSV or ASFF) and a Terraform root to `nimbus.patch`,
  disruption tiers, generated files, migration guides, `summary.md`, `pr.md`, `NEXT_STEPS.md`, `report.json` and an
  optional `report.html`. `nimbus analyze` is the low-level, contract-stable command.
- `nimbus verify-plan` (check a Terraform plan JSON you produced against the report), `nimbus confirm` (compare a
  rescan you produced with the report by exact `finding_uid`), `nimbus report`, `nimbus rules`, `nimbus hints` and
  `nimbus schema`.
- `nimbus.toml` policy: filters, dated exceptions, rule parameters (such as a customer KMS key ARN) and defaults.
- Read-only evaluation of Terraform variables, locals and tfvars for matching and compliance checks.
- `nimbus-tui`, a terminal interface that renders the CLI's JSON; `report.html`, a static, offline report viewer;
  and a composite GitHub Action. TUI binaries are attached to GitHub Releases.
- Report schema **1.0.0**, published under `schema/` together with the plan and confirm verdict schemas. Reports
  with any other schema version are refused. See the compatibility policy in [docs/data-contract.md](docs/data-contract.md).

### Safety model

- Delivery is print-only: Nimbus never runs git, GitHub, Terraform or any printed command, and finding text never
  reaches a command.
- Nimbus needs no AWS credentials and makes no network request; user Terraform sources are never modified (fixes
  are patch hunks only).
- Every patch is re-applied in memory and re-parsed before it is written; a mismatch is an `INTERNAL_ERROR` and no
  patch.
- State and plan JSON are read for identifier fields only; paths are contained in the workspace and symlinks are
  refused. See [docs/security-model.md](docs/security-model.md).

[Unreleased]: https://github.com/vaibhavs-mishra/nimbus/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/vaibhavs-mishra/nimbus/releases/tag/v1.0.0
