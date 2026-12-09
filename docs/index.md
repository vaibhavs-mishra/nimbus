# Nimbus documentation

These documents describe how Nimbus works: its design, contracts, rules, tests and security model. They are the
reference for users and contributors.

- [Architecture](architecture.md): the pipeline, component boundaries, patch design and interfaces.
- [Data contract](data-contract.md): inputs, the report JSON, CLI behaviour, exit codes, `nimbus.toml` and the compatibility policy.
- [Rule catalog](rules.md): every supported Prowler check, how it matches Terraform, what it changes and when it refuses.
- [Testing](testing.md): the test layout, acceptance matrix and golden data.
- [Security model](security-model.md): trust boundaries, threats, mitigations and limitations.
- [Decisions](decisions.md): the design decisions behind current behaviour.

Guides, command reference and installation instructions are on the
[Nimbus site](https://vaibhavs-mishra.github.io/nimbus/).
