# pkg-sentinel Architecture

## 1. Purpose

**pkg-sentinel** (`safe-install`) is a pre-install supply-chain security watchdog written in Rust. It intercepts package installation requests across **npm** and **PyPI**, acquires package metadata and archives safely without executing any package code, performs multi-module static behavioral analysis, computes an explainable 0–100 risk score, requires explicit developer approval, verifies artifact SHA-256 integrity immediately before installation, and records a tamper-evident hash-chained audit trail.

---

## 2. Pipeline Architecture

```mermaid
flowchart TB
    CLI["CLI (safe-install)\ninstall | scan | audit | report | history | config"] --> Config["Config & Policy Engine\n(thresholds, allow/deny risk, registry URL)"]
    CLI --> Acq["Acquisition Engine\n(npm & PyPI registry client + isolated TempDir)"]
    Acq -->|"SHA-256 + SRI verify"| Archive["Archive Inspector\n(.tgz / .whl / .zip — traversal & bomb guards)"]
    Archive --> Scanner["Static Security Scanning Engine"]

    subgraph Scanner
        LC["Lifecycle Analyzer\n(package.json, setup.py, pyproject.toml)"]
        NET["Network Analyzer\n(HTTP/HTTPS, TCP, DNS, WebSocket, curl/wget)"]
        SEC["Sensitive Data Analyzer\n(~/.ssh, .env, AWS/Git creds, env exfil)"]
        OBF["Obfuscation Analyzer\n(Base64, hex, unicode, eval/exec)"]
        TYPO["Typosquatting Engine\n(Damerau-Levenshtein, homoglyphs)"]
        DEP["Dependency Analyzer\n(transitive graph, risky hooks, IOCs)"]
    end

    Scanner --> Risk["Explainable Risk Scoring Engine\n(0-100, deduplicated, correlation rules)"]
    Risk --> Report["Reporting Engine\n(Terminal UI + JSON export)"]
    Report --> Approval["Interactive / Policy Approval Gate\n(Approve | Reject | Details | Export)"]
    Approval -->|"Re-verify SHA-256 (TOCTOU guard)"| Installer["Fail-Closed Installer\n(npm --ignore-scripts / pip --no-deps --no-index)"]
    Approval --> Audit["Tamper-Evident Audit Log\n(SHA-256 hash-chained JSONL)"]
    Installer --> Audit
```

---

## 3. Core Modules (`src/`)

- `cli/`: `clap` parser supporting `safe-install <pkg>`, `<pkg>@<ver>`, `scan`, `audit`, `report`, `history`, `config`, `version`.
- `config/`: Policy & threshold configuration (`low/moderate/elevated/high/critical`, `--allow-risk`, `--deny-risk`, `--strict`, `--ecosystem`, custom registry URLs for testing).
- `acquisition/`: Downloads metadata and tarballs/wheels into `0700` isolated temporary directories without executing code; supports `file://` / local HTTP mock registries cleanly for offline deterministic tests.
- `archive/`: Streaming in-memory `.tar.gz`/`.tgz` and `.whl`/`.zip` inspection with path-traversal rejection, symlink/hardlink rejection, entry count limits, and decompression-bomb byte limits.
- `ecosystems/`: `npm` and `pypi` registry clients, metadata parsers, and version resolution.
- `scanner/`: Six independent static analyzers (`lifecycle`, `network`, `secrets`, `obfuscation`, `typosquatting`, `dependencies`) + `ScanContext`.
- `risk/`: Deduplicated, correlation-aware scoring (`0–100`) distinguishing confirmed intelligence matches from heuristic signals.
- `approval/`: Interactive `[1] Approve [2] Reject [3] View details [4] Export` gate and strict non-interactive `--yes` / policy enforcement.
- `installer/`: Fail-closed installation engine verifying artifact SHA-256 immediately before execution, forcing `--ignore-scripts` (npm) or wheel-only `--no-deps --no-index` (PyPI) by default.
- `reporting/`: Human-readable terminal reports and JSON report export.
- `audit/`: Hash-chained (`prev_hash` -> `entry_hash`) JSONL audit log and chain verifier (`safe-install audit`).
