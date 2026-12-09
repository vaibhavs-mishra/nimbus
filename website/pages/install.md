---
template: broadcast.html
title: Install
bar: Install Nimbus
description: Install the Nimbus CLI from PyPI, the terminal UI from GitHub Releases, or the GitHub Action by tag.
---

# Install

Nimbus requires Python 3.11 or newer on Linux or macOS, or on Windows through WSL. You can also inspect the [sample proposal](demo.md) and read the [operator manual](docs/index.md) without installing anything.

## CLI

```bash
pipx install nimbus-iac
nimbus --version
```

`nimbus --version` prints the installed version. With plain `pip`, use a virtual environment: `python -m pip install nimbus-iac`. Each GitHub Release also carries the wheel (`nimbus_iac-<version>-py3-none-any.whl`) and the source distribution.

Once the CLI is on your path, [make your first proposal](docs/first-proposal.md).

## Terminal UI

Each [GitHub Release](https://github.com/vaibhavs-mishra/nimbus/releases) attaches `nimbus-tui` tarballs named `nimbus-tui-v<version>-<target>.tar.gz`:

| Target | Platform |
| --- | --- |
| `x86_64-unknown-linux-gnu` | Linux x86-64 (glibc) |
| `x86_64-unknown-linux-musl` | Linux x86-64 (static) |
| `aarch64-apple-darwin` | macOS on Apple Silicon |
| `x86_64-apple-darwin` | macOS on Intel |

The release also lists a `SHA256SUMS` file. Download it next to the tarball, then verify and unpack:

```bash
sha256sum --check --ignore-missing SHA256SUMS   # on macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf nimbus-tui-v<version>-<target>.tar.gz
```

The terminal UI calls the Nimbus CLI for analysis, so install the CLI too. See [review interfaces](docs/interfaces.md).

## GitHub Action

Pin the Action by release tag in a workflow:

```yaml
- uses: vaibhavs-mishra/nimbus@v1.0.0
```

See [review interfaces](docs/interfaces.md) for a complete job and the inputs.

## Docker

There is no published image. To run Nimbus in a container, build one locally from the repository's `Dockerfile`.
