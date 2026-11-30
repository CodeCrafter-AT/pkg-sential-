# pkg-sentinel Development Plan

- **Phase 1 — Research & Architecture:** Environment inspection, architecture, threat model, detection rules, controlled installation policy.
- **Phase 2 — Core CLI & Config:** Cargo crate setup, `clap` CLI (`safe-install`), TOML/CLI configuration, `thiserror` error hierarchy, `tracing` logging.
- **Phase 3 — Safe Acquisition & Archive Validation:** npm & PyPI registry clients, `0700` isolated `TempDir`, SHA-256/SRI verification, traversal-safe & decompression-bomb-safe `.tgz`/`.whl`/`.zip` inspection.
- **Phase 4 — Static Scanning Engine:** Independent `lifecycle`, `network`, `secrets`, `obfuscation`, `typosquatting`, and `dependencies` analyzers.
- **Phase 5 — Explainable Risk Engine:** Deduplicated `0–100` scoring, correlation boosts, configurable thresholds, structured findings.
- **Phase 6 — Interactive Approval & Fail-Closed Installer:** `[1..4]` approval prompt, `--yes` / `--allow-risk` / `--deny-risk` policy enforcement, TOCTOU SHA-256 re-verification, `npm --ignore-scripts` & `pip --no-deps --no-index`.
- **Phase 7 — Reporting & Tamper-Evident Audit Log:** Terminal security report, JSON export, SHA-256 hash-chained `audit.jsonl`, `safe-install audit` / `report` / `history`.
- **Phase 8 — Security Validation:** Comprehensive fixtures (benign, malicious postinstall, network, SSH, env exfil, base64, typosquat, transitive, malformed/traversal/bomb/hash-mismatch, false positives) tested via safe mock registries without executing malicious payloads.
- **Phase 9 — Documentation & Release:** `README.md`, release binary build (`cargo build --release`), `clippy`, `rustfmt`, full test verification.
