# Security policy

## Reporting a vulnerability

Report vulnerabilities privately. Please do not open a public issue, pull request or discussion.

1. Email **nimbus-iac@voidey.world**. This mailbox is monitored by the maintainer.
2. Or use GitHub private vulnerability reporting: the repository's Security tab → "Report a vulnerability".

Include the Nimbus version (`nimbus --version`), the command you ran, and a minimal reproduction with sanitized
findings and Terraform. Never send credentials, real account ids or secrets from tfvars files.

## Versioning and support

Nimbus follows [semantic versioning](https://semver.org/). The public API is:

- the CLI commands and their flags, and the exit codes;
- the report and plan-verdict JSON schemas;
- the `nimbus.toml` keys;
- the reason codes;
- the GitHub Action inputs and outputs.

Breaking changes to the public API happen only in a major release.

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |
| < 1.0 | No |

Response timeline:

- We acknowledge a report within 7 days.
- Critical and high severity issues are fixed within 30 days of the acknowledgement.
- Medium and low severity issues are fixed in the next minor release.

We coordinate the disclosure date with the reporter and credit the reporter in the release notes unless they ask
not to be named.

## In scope

- Path containment: reads or writes outside the workspace, symlink or hard-link escapes.
- Command execution: any path by which Nimbus runs a process, shell, Terraform, git or GitHub command from untrusted input.
- Secret echo: values from findings, state, plan, `nimbus.toml` or tfvars files appearing in reports, logs or output.
- Cross-site scripting in `report.html`, the self-contained HTML report (CSP, escaping of finding and plan text).
- Report or patch content that could mislead a user into an unsafe change (for example a patch that overwrites user expressions).
- The GitHub Action, the release workflow and the container image build in this repository.

## Out of scope

- Findings produced by third-party scanners being wrong.
- Issues requiring an attacker who already controls your machine or workspace files you chose to analyze, except where Nimbus violates its documented limits.

See the [safety guide](https://vaibhavs-mishra.github.io/nimbus/safety/) for the operating limits.
