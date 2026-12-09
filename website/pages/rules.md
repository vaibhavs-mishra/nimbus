---
template: broadcast.html
title: Rules
bar: Rule catalog
rules_filter: true
description: "The Nimbus rule catalog: every rule and the Prowler checks it handles."
---

# Rules

Nimbus has [[RULES]] rules covering [[CHECKS]] Prowler checks. Copy the check ID from your Prowler export or `results[].finding.check_id` in a Nimbus report and filter the catalog to see which rule handles it. For example, `s3_bucket_level_public_access_block` maps to `S3-PAB`, the rule used in the [sample proposal](demo.md).

A catalog match is not a promise of a patch: the finding also has to be eligible and the Terraform target supported. See [prepare your inputs](docs/inputs.md) or [look up a refusal](docs/troubleshooting.md).

<label for="rules-filter">Filter by rule, title or check ID, for example <code>S3-PAB</code>:</label>
<input id="rules-filter" class="filter" type="search" autocomplete="off" spellcheck="false" placeholder="S3-PAB">
<p id="rules-filter-status" class="filter-status" aria-live="polite"></p>

<!-- rules:start -->
<!-- rules:end -->
