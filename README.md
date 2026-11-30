# pkg-sentinel (`safe-install`)

**Pre-install supply-chain security watchdog for npm and PyPI packages.**

[![Rust](https://img.shields.io/badge/Rust-1.78%2B-orange.svg)](https://www.rust-lang.org/)
[![Ecosystems](https://img.shields.io/badge/Ecosystems-npm%20%7C%20PyPI-blue.svg)](#supported-ecosystems)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## Overview

`pkg-sentinel` provides the `safe-install` CLI—a behavioral security checkpoint that sits in front of package installation. Instead of blindly running `npm install` or `pip install` (which can trigger arbitrary lifecycle scripts or `setup.py` execution before you inspect the package), `safe-install` acquires the package into an isolated `0700` directory without executing code, validates archive safety, runs six static security analyzers, computes an explainable `0–100` risk score, prompts for explicit approval, re-verifies artifact SHA-256 integrity immediately before installation, and records a tamper-evident hash-chained audit log.

---

## Security Workflow

```mermaid
flowchart LR
    Req["safe-install pkg@ver"] --> Reg["Registry Metadata\nnpm / PyPI"]
    Reg --> Acq["Isolated 0700 TempDir\nSHA-256 / SHA-1 / SRI verify"]
    Acq --> Arch["Streaming Archive Check\nno traversal, symlinks, or bombs"]
    Arch --> Scan["6 Static Analyzers\nlifecycle, network, secrets,\nobfuscation, typosquat, deps"]
    Scan --> Risk["Explainable Risk Score\n0-100 + correlation rules"]
    Risk --> Gate["Interactive / Policy Approval\n[1] Approve [2] Reject [3] Details [4] Export"]
    Gate -->|"Re-verify SHA-256"| Inst["Fail-Closed Installer\nnpm --ignore-scripts / pip .whl only"]
    Gate --> Audit["Hash-Chained Audit Log\naudit.jsonl"]
```

---

## Key Capabilities

- **Zero-Execution Static Inspection:** Archives (`.tgz`, `.tar.gz`, `.whl`, `.zip`) are inspected in memory with strict entry-count and decompression-bomb byte caps; path traversals (`..`), absolute paths, and symlinks/hardlinks are rejected.
- **Six Independent Analyzers:**
  - **Lifecycle Scripts:** Inspects npm `preinstall`/`install`/`postinstall`/`prepare`/`prepublish`/`prepublishOnly` and Python `setup.py`/`pyproject.toml`.
  - **Network Activity:** Detects remote download-and-execute pipelines, raw sockets, hardcoded IP URLs, HTTP/WebSocket clients, and DNS lookups.
  - **Sensitive Data Access:** Flags `~/.ssh`, `.aws/credentials`, `.git-credentials`, `.npmrc`, `.env`, browser credential stores, and `process.env`/`os.environ` harvesting—without ever reading host secrets.
  - **Obfuscation:** Flags encoded shell commands, `eval`/`new Function`/`exec`, Base64 decode chains, hex/unicode escape clusters, and `String.fromCharCode` builders, with comment and data-URI false-positive filtering.
  - **Typosquatting:** Checks Damerau-Levenshtein distance (`<= 2`), homoglyphs (`0->o`, `1->l`, Cyrillic confusables), and prefix/suffix squashes against a versioned dataset of popular npm and PyPI packages.
  - **Dependencies & Intelligence:** Inspects direct and transitive dependency metadata for lifecycle hooks, mutable git/HTTP specs, unresolved nodes, native binaries, and confirmed malicious IOCs (distinct from heuristics).
- **Explainable Risk Scoring (`0–100`):** Deduplicates repeated rules per file, correlates combined capabilities (e.g., `Secrets + Network`), and classifies into `LOW` (`0–19`), `MODERATE` (`20–39`), `ELEVATED` (`40–59`), `HIGH` (`60–79`), and `CRITICAL` (`80–100`).
- **Fail-Closed Controlled Installation:** Re-computes SHA-256 right before package-manager invocation (TOCTOU guard), passes `--ignore-scripts` (and `--offline` when dependency-free) to `npm`, and installs PyPI packages only from verified `.whl` archives with `--no-deps --no-index`.
- **Tamper-Evident Audit Log:** Appends SHA-256 hash-chained records to `audit.jsonl` verifiable via `safe-install audit`.

---

## Supported Ecosystems

| Ecosystem | Acquisition & Metadata | Static Inspection | Controlled Install |
|---|---|---|---|
| **npm** | Packument JSON, version/tag resolution, `shasum` + `sha512` SRI, transitive tree | `package.json` scripts, JS/TS/shell files, `.node` native binaries | `npm install --ignore-scripts --no-audit --no-fund <tarball>` (`--offline` when zero runtime deps) |
| **PyPI** | JSON API, prefers `.whl` over `.tar.gz`, SHA-256 verification, `requires_dist` | `.whl` / `setup.py` / `pyproject.toml` / `.dist-info/METADATA` | `python3 -m pip install --no-deps --no-index <wheel>` (refuses implicit `sdist` execution) |

---

## Installation & Build

```bash
git clone https://github.com/your-org/pkg-sentinel.git
cd pkg-sentinel
cargo build --release

# Install `safe-install` to ~/.cargo/bin
cargo install --path .
```

---

## Usage Examples

```bash
# Inspect, review risk report, and interactively approve/reject an npm package
safe-install lodash

# Install a pinned version non-interactively (only if risk <= MODERATE)
safe-install lodash@4.17.21 --yes

# Scan a PyPI package without installing
safe-install scan requests --ecosystem pypi

# Export a JSON security report
safe-install scan chalk --json --output chalk-report.json

# View stored report by scan ID, inspect audit history, or verify audit log hash chain
safe-install report <scan-id>
safe-install history
safe-install audit
safe-install config
```

---

## CLI Reference

| Command | Description |
|---|---|
| `safe-install <package>` | Acquire, scan, prompt for approval, verify SHA-256, and install |
| `safe-install <package>@<version>` | Target a specific package version or tag |
| `safe-install scan <package>` | Static scan + report only (never installs) |
| `safe-install audit` | Verify the SHA-256 hash chain of `audit.jsonl` |
| `safe-install report <scan-id>` | Display or export a saved scan report |
| `safe-install history` | List recorded approval, rejection, and install decisions |
| `safe-install config` | Show effective configuration and thresholds |
| `safe-install version` | Print CLI version |

Flags: `--yes`, `--dry-run`, `--json`, `--verbose`, `--strict`, `--no-cache`, `--ecosystem <npm|pypi>`, `--output <path>`, `--config <path>`, `--allow-risk <level>`, `--deny-risk <level>`, `--npm-registry <url>`, `--pypi-registry <url>`, `--allow-unverified-transitive`.

---

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md), and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detailed security guarantees and limitations.

## License

[MIT](LICENSE)
