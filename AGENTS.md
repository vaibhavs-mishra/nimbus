# AGENTS.md — Nimbus Engineering Instructions

You are maintaining **Nimbus**, a local-first, offline cloud security remediation assistant. Read `README.md`,
`docs/architecture.md`, `docs/data-contract.md`, `docs/rules.md`, `docs/testing.md`, `docs/security-model.md` and
`docs/decisions.md` before coding. Order of authority: (1) safety and this file, (2) the exact data, rule and test
contracts (`docs/data-contract.md`, `docs/rules.md`, `docs/testing.md`), (3) convenience.

## Mission and limits

Maintain a **rule catalog with drop-in / migration classification** and the shortest safe path from a finding to a
deliverable fix: Prowler-shaped OCSF Detection Finding
batch → supported check with `status_code == "FAIL"` (55 rules, 67 checks; `docs/rules.md`) →
exactly matched Terraform target (literal name, optional read-only state id/ARN, or singleton) → either a
**drop-in** patch (`ADDITIVE` or `IN_PLACE`) or, when none exists, a **migration guide** (`MIGRATION`) →
`nimbus.patch` (also split into cumulative disruption tiers), generated files, guides, `summary.md`, `pr.md`,
`NEXT_STEPS.md` and `report.json`. No live AWS account is needed. `nimbus fix` is the one-command entry point
(`deliver.py`); `analyze` stays the contract-stable low-level command.

**Drop-in invariant.** Once applied, a Nimbus patch makes `terraform plan` show only `create` of new sibling
resources or in-place `update` of existing ones; never `delete`, `forget` or replace for an existing address.
If no such fix exists (ForceNew attribute, legacy/inline or shared structure, shared module), emit **no patch**
and a deterministic migration guide (ordered steps, HCL with the real addresses, `import`/`moved`/
`removed { lifecycle { destroy = false } }` blocks).

**ForceNew rule.** Every `SetAttribute` must be in `nimbus/impact.py::IN_PLACE` for its resource type and
every `NewResource` type in `impact.CREATABLE`; anything else is `INTERNAL_ERROR`. Attributes that force
replacement (`impact.FORCE_NEW`, cited from terraform-provider-aws source) are never patched. Adding an
allowlist entry requires a provider-source citation.

**Growth and parameters (D33, amended by D44).** A new rule's fix must be a fixed scalar literal that needs no user
choice, is in place or a new sibling, is not ForceNew and costs nothing recurring. The one exception: when the choice
is an explicit `nimbus.toml` parameter (customer KMS key ARN, retention days) the rule is admitted, stays one scalar
literal, discloses recurring cost or key-access effects in its notes and is `CLIENT_IMPACT`. A missing parameter is
`PARAMETER_REQUIRED`; never invent a default key. Filters and exceptions in `nimbus.toml` produce `NO_CHANGE`
results (`EXCLUDED_BY_FILTER`, `ACCEPTED_BY_EXCEPTION`), never silent drops (D45). Variables, locals and tfvars are
read-only inputs for matching and compliance reads: never rewrite an expression, and say when a compliant value was
resolved from one (D46).

**Delivery is print-only.** `nimbus fix` writes files and prints shell-quoted command text (apply; branch and
commit; branch, commit and `gh pr create`). It never runs git, GitHub, Terraform or any printed command, and
untrusted finding text never reaches a command: recipes are built only from validated paths and git ref names.
Before writing it re-applies every patch to the original sources in memory (`deliver.apply_patch`, no
subprocess) and re-analyzes the full patch; a mismatch is `INTERNAL_ERROR` and no patch.

Never label a patch as an applied or verified cloud fix. Use lifecycle states `PROPOSED`, `NO_CHANGE` or
`REFUSED` only (a migration is `PROPOSED` with `impact = MIGRATION`). `VALIDATED_SYNTAX` / `validation.syntax`
is an orthogonal flag, **not** a remote remediation status. `nimbus verify-plan` checks a plan the user
produced and `nimbus confirm` compares a rescan the user produced with the report by exact `finding_uid`;
neither is cloud verification, and `confirm` never says "fixed" or "verified".

## Mandatory security boundaries

- **Never** execute `terraform apply`, `destroy`, `plan`, `init` or `validate` on user input, arbitrary commands
  from findings, AWS write APIs, GitHub writes, or shell snippets embedded in input.
- **Never** use AWS credentials in Nimbus, its tests or CI. Validation on a real account is a maintainer-run manual procedure outside this repository.
- **Never** modify, reformat, or delete user-supplied Terraform sources. In-place fixes exist only as hunks in
  `nimbus.patch`; all artifacts go to a separate output directory, never inside the Terraform root.
- Reject suspicious paths, path traversal, symlinks, hard links and paths escaping the workspace (current
  directory). Module paths must be literal `./`/`../` sources that stay inside the analyzed root, with no hidden
  components. Never unzip or persist uploads. The `report.html` viewer is static: no server, no network, a CSP that
  pins its inline script and style by hash, and its script never uses `innerHTML`/`eval` (dynamic text through
  `textContent`). Never echo `nimbus.toml` or tfvars
  values in reports, messages or logs; the only exception is the validated `reason` of an `ACCEPTED_BY_EXCEPTION`
  result (an exception's `resource` is never echoed, not even in the expired-exception caveat).
- The website and docs make no third-party requests (self-hosted fonts, no analytics, no CDNs).
- Treat findings JSON, Terraform code, state JSON and plan JSON as untrusted. Limits: findings JSON ≤ 25 MiB and
  ≤ 20 000 events; state/plan/report JSON ≤ 50 MiB; each `.tf` ≤ 1 MiB; total `.tf` ≤ 5 MiB across the root and
  followed modules. No reads of `.terraform/`, remote modules or vendored code.
- State and plan JSON are **read-only** inputs; keep only identifier fields (state: `address`, `mode`, `type`,
  `index`, `values.id`, `values.arn`; plan: addresses, actions, `replace_paths`, `action_reason`, importing).
  Never log, echo or store any other value.
- Do not use `shell=True`. The only Terraform invocation is the optional, allowlisted `terraform fmt -check` on
  generated files in a temp dir; any provider initialization/validation is a manual, opt-in step in isolated
  copies, documented with warnings.
- Do not let an OCSF `status` of `New` substitute for `status_code == "FAIL"`. `PASS` and `MANUAL` are never
  eligible.
- Respect suppression: a `status == "Suppressed"` FAIL gets no patch.
- Do not infer or invent resource matches from similar names, ARN fragments, prefixes or fuzzy matching.
- No LLM in the runtime decision path; generation is rule-based and deterministic.

## Engineering standards

- Python 3.11+; typed interfaces; small pure modules; Pydantic models for serialized reports. Minimal deps.
- Use `python-hcl2` (lark trees with positions) to read HCL; never regex as an HCL parser. Rules return only
  edit operations (`NewResource`, `SetAttribute`, `MigrationGuide`); they never format diffs or touch files.
- In-place edits go through `hcl_patch.py` only: minimal position-based splices, refusal of non-literal values,
  `dynamic`/repeated/one-line blocks, `count`/`for_each` and `lifecycle.ignore_changes`, and the **re-parse
  proof** (patched tree == original + exactly the intended values, else `INTERNAL_ERROR` and no patch).
- Check id: `metadata.event_code`, falling back to `finding_info.analytic.uid`; contradictory values refuse.
- Idempotency and conflicts: deduplicate identical edits; refuse conflicting ones (`CONFLICTING_EDITS`); refuse
  generated address/file collisions; existing configuration is updated in place or refused as each rule
  specifies; an already-compliant configuration is `NO_CHANGE` / `CONFIG_ALREADY_COMPLIANT`.
- Patch a module directory only if it is instantiated exactly once; otherwise a `SHARED_MODULE` guide.
- Informative structured errors with stable reason codes and JSON keys; no fake success.
- Tests cover failure paths, not only the happy path. Fixtures are synthetic **Prowler-shaped** examples, not
  proof of OCSF conformance or of any cloud remediation.
- No extra checks, account scanning, cloud auto-deploy, auth backend, queue or enterprise features without the
  user's explicit request.

## Required repository structure

```text
nimbus/
  README.md  AGENTS.md  CHANGELOG.md  pyproject.toml  LICENSE
  src/nimbus/__init__.py
  src/nimbus/models.py            # report schema 1.0.0
  src/nimbus/ocsf_adapter.py      # batch adapter
  src/nimbus/terraform_reader.py  # root + local modules
  src/nimbus/state_reader.py      # read-only state, identifiers only
  src/nimbus/config.py            # nimbus.toml: Policy, filters, exceptions, parameters
  src/nimbus/inputs.py            # OCSF / CSV / ASFF files and directories
  src/nimbus/tf_eval.py           # read-only var/local/tfvars resolution
  src/nimbus/hints.py             # reason code -> what to do
  src/nimbus/hcl_tree.py          # read-only helpers over python-hcl2 lark trees
  src/nimbus/json_fields.py       # typed readers for untrusted JSON; failures are one NimbusError code
  src/nimbus/schemas.py           # JSON Schemas generated from the pydantic models
  src/nimbus/report_html.py       # self-contained report.html
  src/nimbus/web/                 # report.html template: index.html, app.css, app.js, nimbus.svg (no build step)
  schema/                           # published JSON Schemas
  src/nimbus/impact.py            # IN_PLACE / FORCE_NEW / CREATABLE
  src/nimbus/hcl_patch.py         # in-place edits + re-parse proof
  src/nimbus/engine.py            # orchestration, validation, merge
  src/nimbus/render.py            # patch, summary, artifact writes
  src/nimbus/plan_verify.py       # verify-plan
  src/nimbus/deliver.py           # fix: tiers, self-check, pr.md, NEXT_STEPS.md
  src/nimbus/rescan.py            # confirm
  src/nimbus/safe_io.py  src/nimbus/validation.py
  src/nimbus/rules/base.py  src/nimbus/rules/registry.py
  src/nimbus/rules/{s3_public_access,s3_common,s3_kms,s3_versioning,s3_tls,rds,cloudtrail,dynamodb,
                      iam_password,ebs_default,kms,ec2_imds,ebs_volume,...}.py   # one module per rule family
  src/nimbus/cli.py
  tests/core/test_{ocsf_adapter,inputs,terraform_reader,modules,tf_eval,state_reader,hcl_patch,engine,config,
                   hints,estate,properties}.py
  tests/rules/test_{s3_public_access_block,s3,rds,rds_extras,cloudtrail_dynamodb,dynamodb_cloudtrail_logs,
                    account,account_defaults,state_only,edge_services,datastores,load_balancers,ami_subnet,
                    cognito,sns_codebuild,cluster_tags,kms_parameters,rule_hardening}.py   # one file per rule family
  tests/cli/test_{cli,cli_surface,hostile_input,e2e,deliver,plan_verify,rescan,report_html}.py
  tests/real/test_real_scan_{baseline,account_settings,fast_path}.py   # sanitized real Prowler scans
  tests/repo/test_{schema,catalog_docs,packaging,license_headers}.py   # repository contracts
  fixtures/{ocsf,terraform,state,plans,expected}/...
  docs/{architecture,data-contract,rules,testing,security-model,decisions}.md
  scripts/build_site.py             # stages and builds the website + docs (mkdocs)
  scripts/mascot_svg.py             # mascot SVGs from tui/src/mascot.rs
  website/                          # site theme and marketing pages (not runtime)
```

New rules: one module under `rules/`, one line in `rules/registry.py`, allowlist entries in `impact.py` with
citations, a section in `docs/rules.md`, fixtures and tests. Record contract changes in `docs/decisions.md` (a new row) and
`CHANGELOG.md`; never silently diverge from contracts.

## Development process

1. Tests and data models first; wire the CLI before the UI.
2. Deterministic golden outputs and safe refusal cases.
3. At each milestone run `pytest -q`, share exact commands and honest results, and record the commands you ran and their results in the pull request.
4. Never claim tests or Terraform checks passed without executing them. If a tool is missing, say so.
5. If behind schedule, cut UI polish and optional Terraform tooling, **not** parser correctness, the drop-in
   invariant or safety checks.
6. Stop for unresolved security/scope contradictions; otherwise make the smallest spec-conforming choice and
   record it.

## Demonstration (must work without AWS)

```bash
pip install -e '.[dev]'
pytest -q
nimbus rules
# exit codes 0 / 0 / 2
nimbus analyze --findings fixtures/ocsf/s3_public_access_fail.json --terraform-dir fixtures/terraform/insecure --output-dir .nimbus-output
nimbus analyze --findings fixtures/ocsf/s3_public_access_pass.json --terraform-dir fixtures/terraform/insecure --output-dir .nimbus-pass
nimbus analyze --findings fixtures/ocsf/s3_public_access_fail.json --terraform-dir fixtures/terraform/ambiguous --output-dir .nimbus-ambiguous
nimbus analyze --findings fixtures/ocsf/s3_public_access_suppressed.json --terraform-dir fixtures/terraform/insecure --output-dir .nimbus-suppressed
# batch estate with state
nimbus analyze --findings fixtures/ocsf/estate.json --terraform-dir fixtures/terraform/estate --state fixtures/state/estate.json --output-dir .nimbus-estate
# the fast path on the same estate (exit 2); `--json` prints the analyze report
nimbus fix --findings fixtures/ocsf/estate.json --terraform-dir fixtures/terraform/estate --state fixtures/state/estate.json --output-dir .nimbus-fix
# check a (synthetic) plan JSON against a report
nimbus verify-plan --report .nimbus-output/report.json --plan fixtures/plans/create_only.json
nimbus verify-plan --report .nimbus-output/report.json --plan fixtures/plans/replace_forced.json
# a shareable, offline report file
nimbus report --report .nimbus-fix/report.json --output .nimbus-fix/report.html
```

Expected: the FAIL run proposes an additive fix (exit 0); PASS proposes nothing (exit 0, `NO_ELIGIBLE_FINDINGS`);
the ambiguous run refuses to pick a bucket (exit 2, `AMBIGUOUS_RESOURCE`); the suppressed FAIL generates no
patch (exit 0). The estate run exits 2 (`PARTIALLY_REFUSED`): 18 drop-in results, 3 migrations, 1 refused
(`NO_MATCHING_RESOURCE`), 1 unsupported finding skipped; patch, generated files, guides and summary are still
written. `verify-plan` gives PASS (exit 0) for `create_only.json` and FAIL `DESTRUCTIVE_ACTION` (exit 2) for
`replace_forced.json`. Exit codes are specified in `docs/data-contract.md`.
