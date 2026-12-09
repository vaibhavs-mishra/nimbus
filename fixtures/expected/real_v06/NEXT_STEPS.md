# Nimbus next steps

Nimbus generated these files offline. It does not run git, GitHub, Terraform or AWS commands;
every command below is for you to run, from the directory where you ran `nimbus fix`.
**Nothing has been applied to AWS.**

## Generated files

- `out/nimbus.patch`: the patch for `--max-disruption client`.
- `out/pr.md`: a pull request description (`gh pr create --body-file`).
- `out/summary.md` and `out/report.json`: the table and the full report.

## Pick one patch

Each tier patch applies to your original sources on its own (tiers are cumulative: apply **one**).

| Patch | Fixes | Includes disruption up to |
|---|---|---|
| `out/tiers/safe.patch` | 12 | NONE |
| `out/tiers/all.patch` | 18 | CLIENT_IMPACT |

Start with the first one if you want zero-risk changes first. After you apply it and rescan,
run `nimbus fix` on the rescan to get the remaining fixes.
The recipes below use `out/nimbus.patch` (`--max-disruption client`); substitute the tier patch you picked, or rerun with another `--max-disruption`.

## Recipe A: apply the patch and check the plan

Works in or outside a git repository. `tfplan` and `plan.json` can contain secrets: do not commit
them. They are written to `out`, whose `.gitignore` makes git ignore everything in it.

```sh
# once, if the root is not initialized yet: terraform -chdir=fixtures/terraform/real_v06 init
git -C fixtures/terraform/real_v06 apply --check "$PWD"/out/nimbus.patch
git -C fixtures/terraform/real_v06 apply "$PWD"/out/nimbus.patch
terraform -chdir=fixtures/terraform/real_v06 plan -out="$PWD"/out/tfplan
terraform -chdir=fixtures/terraform/real_v06 show -json "$PWD"/out/tfplan > out/plan.json
nimbus verify-plan --report out/report.json --plan out/plan.json
```

## Recipe B: the same on a local branch, committed

```sh
git -C fixtures/terraform/real_v06 switch -c nimbus/fixes
# once, if the root is not initialized yet: terraform -chdir=fixtures/terraform/real_v06 init
git -C fixtures/terraform/real_v06 apply --check "$PWD"/out/nimbus.patch
git -C fixtures/terraform/real_v06 apply "$PWD"/out/nimbus.patch
terraform -chdir=fixtures/terraform/real_v06 plan -out="$PWD"/out/tfplan
terraform -chdir=fixtures/terraform/real_v06 show -json "$PWD"/out/tfplan > out/plan.json
nimbus verify-plan --report out/report.json --plan out/plan.json
git -C fixtures/terraform/real_v06 add -- main.tf nimbus_ec2_ami_bpa.tf nimbus_s3_tls.tf nimbus_s3_versioning.tf
git -C fixtures/terraform/real_v06 commit -m 'Nimbus: 18 drop-in Terraform fixes'
```

## Recipe C: branch, commit, push and open a pull request

Needs `git` access to `origin` and an authenticated `gh`; the base branch is a flag of `nimbus fix`.

```sh
git -C fixtures/terraform/real_v06 switch -c nimbus/fixes
# once, if the root is not initialized yet: terraform -chdir=fixtures/terraform/real_v06 init
git -C fixtures/terraform/real_v06 apply --check "$PWD"/out/nimbus.patch
git -C fixtures/terraform/real_v06 apply "$PWD"/out/nimbus.patch
terraform -chdir=fixtures/terraform/real_v06 plan -out="$PWD"/out/tfplan
terraform -chdir=fixtures/terraform/real_v06 show -json "$PWD"/out/tfplan > out/plan.json
nimbus verify-plan --report out/report.json --plan out/plan.json
git -C fixtures/terraform/real_v06 add -- main.tf nimbus_ec2_ami_bpa.tf nimbus_s3_tls.tf nimbus_s3_versioning.tf
git -C fixtures/terraform/real_v06 commit -m 'Nimbus: 18 drop-in Terraform fixes'
git -C fixtures/terraform/real_v06 push -u origin nimbus/fixes
(cd fixtures/terraform/real_v06 && gh pr create --base main --title 'Nimbus: 18 drop-in Terraform fixes' --body-file "$OLDPWD"/out/pr.md)
```

## After you apply: confirm with a rescan

Apply with your usual Terraform workflow, run the same Prowler scan again (OCSF JSON, CSV, ASFF or
the Prowler output directory), then point `RESCAN_JSON` at it:

```sh
RESCAN_JSON=path/to/rescan.json
nimbus confirm --report out/report.json --rescan "$RESCAN_JSON"
```

`confirm` compares two files you produced. It is not a cloud verification.
