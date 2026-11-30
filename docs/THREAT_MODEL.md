# Threat Model — pkg-sentinel

## 1. Assets Protected
1. Developer workstation credentials (`~/.ssh`, `~/.aws`, `~/.npmrc`, `~/.git-credentials`, `.env`, browser credential stores).
2. Shell & process environment variables (`GITHUB_TOKEN`, `NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`, CI secrets).
3. Local filesystem integrity and persistence vectors (`~/.bashrc`, LaunchAgents, cron, git hooks).
4. Project `node_modules` / Python virtual environments and build integrity.
5. Audit log integrity (detecting post-hoc tampering of approval/rejection records).

---

## 2. Adversary Capabilities & Attack Vectors

| Threat | Mechanism | pkg-sentinel Mitigation |
|---|---|---|
| **Malicious Lifecycle Scripts** | `preinstall` / `postinstall` / `setup.py` runs arbitrary shell commands during `npm install` or `pip install`. | Never executes scripts during scan; detects risky hooks; installs npm with `--ignore-scripts` by default and refuses unverified PyPI sdist execution. |
| **Credential Theft + Exfiltration** | Package reads `~/.ssh/id_rsa`, `.env`, or `process.env` and POSTs to an attacker server. | `secrets` + `network` analyzers detect both independently and apply high-severity correlation boost when combined. |
| **Payload Obfuscation** | Attackers hide URLs/commands in Base64, hex (`\x..`), `fromCharCode`, or `eval`/`new Function`. | `obfuscation` analyzer flags encoded payloads and dynamic evaluation sinks with contextual false-positive filtering. |
| **Typosquatting / Combo-squatting** | Attacker publishes `loadsh`, `reqeusts`, or `express-js` hoping for a typo. | `typosquatting` engine checks Damerau-Levenshtein distance, transpositions, homoglyphs, and prefix/suffix variations against a versioned popular-package dataset. |
| **Transitive Supply-Chain Poisoning** | Benign top-level package pulls in a malicious dependency with `postinstall`. | `dependencies` analyzer resolves & inspects transitive dependency metadata and flags risky hooks/indicators. |
| **Archive Slip / Decompression Bomb** | Malicious `.tgz`/`.whl` contains `../../.ssh/authorized_keys`, symlinks, or 10 GB gzip bomb. | `archive` validator inspects streaming entries in memory, rejects `..`/absolute paths/symlinks, and enforces per-file & total decompressed byte caps. |
| **TOCTOU / Artifact Substitution** | File on disk is swapped or registry returns different version between scan and install. | Computes SHA-256 on download, preserves isolated `0700` artifact, and re-verifies SHA-256 immediately before installation (fail-closed on mismatch). |
| **Audit Log Tampering** | Attacker modifies local log to hide malicious approval. | Each JSONL record stores `prev_hash` and `entry_hash = SHA-256(prev_hash \|\| payload)` verified by `safe-install audit`. |

---

## 3. Explicit Out-of-Scope / Residual Risks
- **Runtime-only dynamic attacks** triggered *later* when application code imports and executes an approved library without lifecycle scripts cannot be completely prevented by static analysis alone (though static network/secret/obfuscation scanning surfaces suspicious modules before approval).
- **Zero-day compiled native binaries** (`.node` / `.so` / `.dylib`) inside packages are flagged by file-type inspection if unexpected, but deep binary decompilation is out of scope for v0.1.0.
- **Transitive npm registry resolution:** If an npm package has transitive dependencies and `--offline` single-tarball installation cannot satisfy them locally, `npm install` would contact the registry unless all transitive tarballs are resolved and pre-verified. `pkg-sentinel` explicitly reports this boundary and enforces `--ignore-scripts` on `npm install`.
