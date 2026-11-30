# Detection Rules & Risk Scoring Reference

## 1. Scoring Scale & Thresholds

| Score Range | Classification | Default Interactive Action | Default `--yes` / Non-Interactive Policy |
|---|---|---|---|
| `0 – 19` | `LOW` | Prompt `[1..4]` | Allowed with `--yes` |
| `20 – 39` | `MODERATE` | Prompt `[1..4]` | Allowed with `--yes` |
| `40 – 59` | `ELEVATED` | Prompt `[1..4]` | Blocked unless `--allow-risk elevated` |
| `60 – 79` | `HIGH` | Prompt with prominent warning | Blocked unless `--allow-risk high` |
| `80 – 100` | `CRITICAL` | Strongly warns; blocked under `--strict` | Blocked unless explicitly overridden (`--allow-risk critical`) |

---

## 2. Rule Categories & Deduplication

1. **Lifecycle Hooks (`LC-*`)**: Detects `preinstall`, `install`, `postinstall`, `prepare`, `prepublish`, `prepublishOnly` and Python `setup.py` / `pyproject.toml` build hooks. Distinguishes benign build commands (`tsc`, `vite build`) from shell download/exec chains (`curl | sh`, `node -e`, `bash -c`).
2. **Network Activity (`NET-*`)**: Detects `fetch`, `http(s).request`, `axios`, `net.connect`, `dgram`, `dns.lookup`, `WebSocket`, Python `urllib`/`requests`/`socket`, shell `curl`/`wget`/`nc`, and embedded IP URLs.
3. **Sensitive Data Access (`SEC-*`)**: Detects `~/.ssh`, `id_rsa`, `id_ed25519`, `.env`, `.aws/credentials`, `AWS_SECRET_ACCESS_KEY`, `.git-credentials`, `.npmrc`, browser login DB paths, and broad `process.env` / `os.environ` harvesting.
4. **Obfuscation (`OBF-*`)**: Detects `eval(`, `new Function(`, `exec(`, Base64 decode chains (`atob`, `Buffer.from(..., 'base64')`, `b64decode`), hex escapes (`\x..` clusters), `String.fromCharCode` chains, and encoded shell flags.
5. **Typosquatting (`TYPO-*`)**: Checks Damerau-Levenshtein distance (`<= 2`), homoglyph normalization, character swaps, and prefix/suffix variants against a versioned popular npm & PyPI dataset.
6. **Dependencies & Intelligence (`DEP-*`)**: Detects suspicious git/URL/wildcard specs, high dependency fan-out, transitive lifecycle scripts, and confirmed malicious package indicators (`confirmed_malicious: true`).

### Anti-Double-Counting & Correlation
- Multiple matches of the exact same `rule_id` in the same file contribute the rule's score **once** (preserving up to 5 evidence lines), preventing a benign library with 30 `fetch()` calls from hitting `CRITICAL`.
- **Correlation Boost:** When `SEC-*` (credential/env access) co-occurs with `NET-*` (outbound network) or `LC-*` (install hook), the risk engine adds an explicit correlation finding (`CORR-EXFIL-CHAIN` / `CORR-HOOK-NET`) explaining the combined threat.
