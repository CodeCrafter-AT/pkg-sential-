# Security Boundaries & Controlled Installation Policy

## 1. Zero-Execution Static Inspection Guarantee
During `safe-install scan` and the pre-approval phase of `safe-install <pkg>`:
- No downloaded JavaScript, TypeScript, shell script, Python `setup.py`, or PEP 517 build backend is ever executed.
- Archives are never extracted to the project workspace during scanning; entries are read from compressed streams in memory with strict size and count limits.
- Host environment variables and `~/.ssh` / credential files are never read by the scanner.

## 2. Controlled Installation & Fail-Closed Guarantees
1. **Isolated Acquisition:** Artifacts download into a private `0700` `TempDir`.
2. **Cryptographic Pinning:** `safe-install` computes SHA-256 of the downloaded archive and verifies against registry `dist.shasum` (npm SHA-1) / `dist.integrity` (npm SRI SHA-512) / PyPI `digests.sha256` when provided.
3. **TOCTOU Verification:** Immediately before calling the package manager, `safe-install` re-reads the exact artifact file, recalculates SHA-256, and aborts (`fail-closed`) if the digest changed.
4. **Lifecycle Script Policy:**
   - **npm:** Always runs `npm install --ignore-scripts --no-audit --no-fund <verified-tarball-path>` by default. Post-approval lifecycle script execution requires explicit opt-in (`--run-scripts` / policy override) and is clearly warned.
   - **PyPI:** Only installs verified `.whl` binary/pure-Python wheels using `pip install --no-deps --no-index <verified-wheel-path>`. Source distributions (`.tar.gz` / `.zip` with `setup.py`) are scanned statically and **refused for automatic installation** unless explicitly converted/built in an isolated environment, preventing implicit `setup.py` code execution.
5. **Transitive Dependency Honesty:** If an npm package declares runtime dependencies not resolved to local verified tarballs, `safe-install` clearly reports that `npm` would resolve transitive packages from the registry (still with `--ignore-scripts` enforced), and under `--strict` refuses unverified transitive registry fetches unless `--allow-unverified-transitive` is explicitly acknowledged.
