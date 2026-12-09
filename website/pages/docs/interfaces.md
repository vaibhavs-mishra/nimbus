---
title: Choose a review interface
description: Review a bundle in the CLI summary, the static report.html or the terminal UI, or generate it in CI with the GitHub Action.
---

# Choose a review interface

Start with `review/` from the [first proposal](first-proposal.md). Nimbus has three surfaces (the CLI, the terminal UI and the static `report.html`) and a GitHub Action for CI. They show the same report. None of them uploads files or deploys changes.

### The CLI

`nimbus fix` prints a summary, writes the patch, `pr.md` and `NEXT_STEPS.md`, and prints delivery recipes without running them. `nimbus analyze`, `verify-plan` and `confirm` print JSON on stdout (`--json` is accepted for uniformity). Every command reports an error as one `CODE: message` line on stderr. `nimbus hints` prints advice for each reason code, and `nimbus hints --json` prints the same advice as one JSON object. See the [command reference](commands.md).

### A static report.html

```sh
nimbus fix --findings finding.json --terraform-dir infra --output-dir review-html --html
nimbus report --report review/report.json --output review.html
```

`--html` on `nimbus fix` or `nimbus analyze` writes `report.html` into the output directory. `nimbus report` writes one for an existing `report.json`, reading the artifacts next to it. The file opens from disk in a browser; it needs no server or network connection and sets a strict content security policy. Neither command overwrites an existing output file. Review the content for sensitive identifiers, source, and patch text before sharing.

<figure><img src="../screenshots/report-dark.png" width="1365" height="768" loading="lazy" alt="The report.html file in the dark theme, showing the findings table."><figcaption>report.html, findings tab, dark theme.</figcaption></figure>
<figure><img src="../screenshots/report-patch.png" width="1365" height="768" loading="lazy" alt="The patch tab of report.html, showing the proposed diff split by risk."><figcaption>The patch tab.</figcaption></figure>
<figure><img src="../screenshots/report-mobile.png" width="390" height="844" loading="lazy" alt="report.html on a narrow phone-sized screen."><figcaption>The same file on a narrow screen.</figcaption></figure>

### A terminal review

With the [terminal binary](../install.md) installed on PATH, open a finished bundle from the workspace in an interactive terminal:

```sh
nimbus-tui --open review
```

This browses findings and available patches, guides, and delivery recipes. Add `--plan` to verify a saved plan against the proposal, or `--rescan` to compare a later Prowler export. To start an analysis from the TUI, keep the Nimbus CLI on PATH and pass the inputs:

```sh
nimbus-tui --findings finding.json --terraform-dir infra --html
```

Options:

- Inputs: `--findings` (repeatable; JSON-OCSF, CSV, ASFF or a directory), `--terraform-dir`, `--state`, repeatable `--var-file`, `--config`.
- Filters: `--min-severity`, repeatable `--include-check`, `--exclude-check`, `--region`, `--account`.
- Delivery recipes: `--branch` and `--base` change the printed git and `gh pr create` recipes. Nothing runs them.
- Output and checks: `--html` also writes `report.html`; `--output-dir` (a rerun never reuses an existing directory and writes to `<dir>-2`, `<dir>-3`, and so on); `--plan`, `--rescan`; `--open DIR`.
- Behavior: `--timeout SECONDS` limits each Nimbus command (default `120`, then SIGTERM, and SIGKILL 5 seconds later); `--theme` (`auto`, `dark`, `light`, `mono`); `--nimbus-bin`; `--demo`.

The tabs are Findings, Patch, PR, Next, Verify and Catalog. The PR tab shows the pull request text, copy actions place text on your clipboard, and path fields complete with Tab. Review any copied text before sharing or running it. Run `nimbus-tui --help` for the installed list.

### A GitHub Actions review

In a job with a checked-out workspace containing `finding.json` and `infra/main.tf` from the first proposal, add these steps (omit the checkout step if the job already checked out the workspace):

```yaml
steps:
  - uses: actions/checkout@v4
  - name: Generate a Nimbus proposal
    id: nimbus
    uses: vaibhavs-mishra/nimbus@v1.0.0
    with:
      findings: finding.json
      terraform-dir: infra
      html: 'true'
      upload-artifact: 'false'
```

Expect a `PROPOSED` report under `.nimbus-action/` with the sample input. Nimbus analysis does not call AWS. The Action installs Nimbus from hash-pinned requirements into its own virtual environment under the runner's temporary directory, so the job's Python, `PATH` and packages are not changed; installing dependencies and the optional artifact upload can use the network.

Inputs. Only `findings` and `terraform-dir` are required. List inputs take one value per line.

| Input | Meaning |
| --- | --- |
| `findings` | Findings files or a Prowler output directory, one path per line. |
| `terraform-dir` | Root Terraform directory (read only). |
| `state`, `config`, `var-file` | Optional state export, `nimbus.toml`, and `.tfvars` files (one per line). |
| `max-disruption` | `none`, `maintenance` or `client` (default `client`). |
| `min-severity`, `include-check`, `exclude-check`, `region`, `account` | Filters, as for `nimbus fix`. |
| `branch`, `base` | Branch names used in the printed git and `gh pr create` recipes. |
| `html` | `'true'` also writes `report.html` (default `'false'`). |
| `output-dir` | Fresh output directory (default `.nimbus-action`). |
| `fail-on-refusal` | `'true'` fails the step when a finding is refused. |
| `upload-artifact`, `artifact-name` | Upload the output directory as an artifact (default on, named `nimbus-output`). |
| `python-version` | Python for the Action's own environment (default `3.12`). |

Outputs: `status` (`PROPOSED`, `NO_CHANGE` or `REFUSED`), `exit-code`, `output-dir`, `report-path`, `patch-path`, `pr-path` and `next-steps-path`. Paths are empty when the file was not written. Read one with `${{ steps.nimbus.outputs.status }}`.

By default the Action uploads the output directory as `nimbus-output` when a report exists; the example opts out. Upload only if the artifacts are appropriate for that workflow's audience. Also review content intended for the job summary. A refusal with a report normally warns without failing the step; set `fail-on-refusal: 'true'` to make it fail. Internal failures and failures without a report fail regardless.

Next, [look up command options and exit codes](commands.md).
