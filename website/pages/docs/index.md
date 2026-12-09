---
title: Nimbus operator manual
description: Choose a task and learn what you need to review a Terraform proposal locally.
---

# Nimbus operator manual

Nimbus is for AWS teams using Prowler and Terraform. It reads supported findings and Terraform source, then proposes a patch or a migration guide when it can identify the target and a supported change. It can also refuse to make a proposal. It does not scan AWS, edit your Terraform source, or deploy anything.

To run the examples locally, you need an [installed CLI](../install.md) and a writable workspace. Use the synthetic files provided here or bring your own Prowler export and Terraform root. AWS credentials and Terraform are not needed for the first proposal.

| What brought you here? | Start here |
| --- | --- |
| I'm evaluating Nimbus | [Explore a sample proposal](../demo.md) without installing anything. |
| I have Nimbus installed | [Generate a first proposal](first-proposal.md) and inspect the patch and report. |
| My run refused something | [Troubleshoot the reason code](troubleshooting.md). |
| I need a flag | [Look up a CLI command](commands.md). |
| I need the design or the contracts | [Data contract](data-contract.md), [architecture](architecture.md) or the [security model](security-model.md). |
