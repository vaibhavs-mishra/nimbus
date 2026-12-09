---
title: Troubleshoot a refusal or warning
description: Find the reason code and choose a safe next action without guessing a resource match.
---

# Troubleshoot a refusal or warning

Start with the run's `report.json` (or the JSON verdict for `verify-plan` and `confirm`). If a refusal prevented file output, look at the terminal; `fix --json` and `analyze` expose the report on stdout. Read the top-level `reason_code`, then `results[].reason_code` for individual findings in a batch. `nimbus hints` also prints short suggestions by reason code.

| Symptom | Why | What to do |
| --- | --- | --- |
| `NO_ELIGIBLE_FINDINGS` | No supported, unsuppressed FAIL was eligible. This is `NO_CHANGE`, not an execution failure or proof of compliance. | Confirm the scan's scope, result, suppression status, and [check ID](../rules.md). If the report instead says `EXCLUDED_BY_FILTER`, check [policy settings](configuration.md). |
| `NO_MATCHING_RESOURCE` | The rule could not tie the finding to a Terraform declaration. | Check that the root manages this exact resource. If the name is computed and the rule supports state matching, provide a current private state export for that root and environment. Do not substitute a similar name. |
| `AMBIGUOUS_RESOURCE` | There is more than one possible match, or Nimbus cannot establish a unique owner. | Narrow the workspace or finding scope, or pass matching state when supported. If it still cannot choose uniquely, identify ownership and review manually. |
| `STATE_REQUIRED` | The rule needs a runtime ID or ARN to match. | Pass `--state state.json` with your own matching `terraform show -json` state export, not raw state or a plan. |
| `NON_LITERAL_ATTRIBUTE` | Changing the value would require rewriting a Terraform expression. | Review the variable, local, or module input that supplies the setting; make any approved change in your own workflow. |
| `PARAMETER_REQUIRED` | The rule needs an explicit operator choice, such as a customer-managed KMS key. | Set the named [parameter](configuration.md) only after verifying access and costs. |
| `UNSAFE_PATH` | The input or output path could not be safely accessed in the workspace. | Use regular workspace-local files and directories without links or `..`; keep the output separate from the Terraform root. |
| `OUTPUT_CONFLICT` | The output location would conflict with existing files. | Keep the existing run and choose a fresh sibling directory, such as `--output-dir review-next`. |
| `INPUT_NOT_FOUND` | A file or directory named on the command line does not exist. | Check the path, which is relative to the workspace, and run the command again. |
| `PARTIALLY_REFUSED` | Some findings got proposals and others were refused; exit `2` can coexist with usable artifacts. | Inspect each refusal in `report.json` and separately review the patch or guides. Do not treat the batch as fully handled. |
| `DESTRUCTIVE_ACTION` | The saved plan contains a delete, replacement, forget, or unrecognized action. | Stop before deployment. Inspect the offending addresses and actions, reconcile the plan with the approved change, and review a new saved plan. |

For example, after `OUTPUT_CONFLICT` on the first proposal, rerun with a fresh directory:

```sh
nimbus fix --findings finding.json --terraform-dir infra --output-dir review-next
```

Expect the same synthetic proposal in the new output, with the old output left intact. A missing or ambiguous match is different: choosing by resemblance can patch the wrong resource and leave the actual failure untouched. Next, [correct the inputs](inputs.md) or [review the available output](review-output.md).
