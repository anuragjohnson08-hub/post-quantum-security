# Post-Quantum Security & Anti-Tamper System

[![CI](https://github.com/anuragjohnson08-hub/post-quantum-security/actions/workflows/ci.yml/badge.svg)](https://github.com/anuragjohnson08-hub/post-quantum-security/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-orange.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)

A lightweight, modular **hybrid post-quantum security stack** designed to run cleanly on low-spec machines (e.g., Windows 10, Intel Core i3 8th Gen, 4 GB RAM, integrated graphics) as well as Linux/macOS servers.

It provides **hybrid post-quantum cryptography** (`X25519+ML-KEM-768` & `Ed25519+ML-DSA-65`), **tamper-evident hash-chained audit logging**, **Encrypt-then-Sign `.pqcblob` archives**, a **read-only Zero-Trust log viewer**, and **local presence-based auto-lock**.

---

## What Is This?

A drop-in, MIT-licensed Python security toolkit made of four independent, composable modules:

1. **`crypto_core.py`** — Dual signing + KEM key management (`HYBRID`, `PQC`, `FALLBACK_CLASSICAL`), at-rest Scrypt + AES-256-GCM keypair protection, artifact signing/verification (`.sig` manifests), and Encrypt-then-Sign package encryption.
2. **`audit_logger.py`** — Thread-safe, append-only SQLite audit log with a canonical SHA-256 hash chain, batched encrypted `.pqcblob` exports, retryable upload tracking, and a pluggable `CloudSyncAdapter`.
3. **`viewer_app.py`** — Read-only Zero-Trust log viewer (CLI + hardened local Web UI) that decrypts blobs with an analyst's key, verifies optional pinned sender signatures **before** decrypting, and validates the hash chain across blob boundaries.
4. **`presence_guard.py`** — Lightweight local webcam monitor (320×240 @ 5 FPS) with yaw/pitch gaze estimation and blink/micro-movement liveness checks that clears in-memory session tokens and locks unattended Windows workstations.

Plus **`doctor.py`** (environment/PQC capability diagnostic), **`pyproject.toml`**, and a **47-test `unittest` suite** under `tests/`.

---

## Why Is This?

- **Harvest Now, Decrypt Later (HNDL):** Classical public-key encryption (RSA, X25519, ECDH) can be recorded today and decrypted later once cryptographically relevant quantum computers exist. Hybrid `X25519+ML-KEM-768` protects sensitive audit logs now while remaining secure even if a new flaw is found in either algorithm alone.
- **Silent Tampering & Spoofing:** Plain log files and unsigned build folders can be edited, deleted, or spoofed silently. Combining `.sig` manifests, canonical SHA-256 hash chaining (including `event_type`), and Encrypt-then-Sign `.pqcblob` packaging makes any single-byte edit, deletion, or injected blob immediately detectable.
- **Plaintext Key Risk:** Dev-style keys on disk are often stolen as-is. Optional Scrypt (`N=32768, r=8, p=1`) + AES-256-GCM encryption protects private keys at rest without requiring external infrastructure.
- **Walk-Away Exposure:** Even the strongest cryptography cannot protect an unlocked, unattended PC. `presence_guard.py` locks the screen and purges in-memory session tokens automatically.
- **Low-Spec Friendly:** No Node.js, no heavy SIEM, no C-compiler toolchain required when using `cryptography 50.x+` (which ships native FIPS 203/204 wheels).

---

## How Does It Work?

```text
  [App / Build Output]
          │
          ▼  sign-folder / verify-or-exit (Ed25519 + ML-DSA-65, key_id, SHA-256 manifest)
     artifacts.sig  ◄── verifies integrity at startup (exits non-zero if tampered)

  [App Security Events]
          │
          ▼  log_event() under RLock → SHA-256([prev_hash, ts, event_type, event_json])
   logs/audit_cache.db (SQLite WAL, 0600 perms)
          │
          ▼  batch_and_encrypt() → X25519+ML-KEM-768 → salted HKDF-SHA256 → AES-256-GCM (AAD)
          │                      → optional Encrypt-then-Sign (Ed25519+ML-DSA-65)
   logs/batch_*.pqcblob ──► CloudSyncAdapter (LocalMockSync / your S3, R2, Supabase adapter)
          │
          ▼  viewer_app.py (--key + optional --signer-pub)
  Verify package sig → Decrypt → Verify cross-blob hash chain from genesis → [VALID] / [TAMPERED]
```

- **Fail-Closed Crypto:** If a requested PQC/hybrid backend is missing, runtime sign/verify/encrypt/decrypt raise an error instead of silently downgrading.
- **Dual Keys & `key_id`:** Signing keys and KEM encryption keys are strictly separated (never reused across primitives) and fingerprinted with a deterministic 16-hex SHA-256 `key_id`.
- **Zero-Trust Viewer:** Read-only HTTP server with CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Host` validation, XSS-escaped rendering, and `405 Method Not Allowed` on `POST`/`PUT`/`DELETE`/`PATCH`.

---

## Can Anyone Implement It in Their Project?

**Yes — anyone can adopt it freely under the MIT License**, with a few clear boundaries:

- **What you *can* do immediately:** Import any module (`crypto_core`, `audit_logger`, `viewer_app`, `presence_guard`) directly into a Python project, or shell out to its CLIs from *any* language (Node.js, Go, Rust, C#, PowerShell, Bash, CI/CD pipelines).
- **What it *cannot* replace on its own:** It does **not** terminate TLS 1.3 on your web server/CDN, manage hardware keys (TPM 2.0 / HSM / FIDO2), handle PKI certificate revocation/IdP auth, ship a production cloud database adapter (only `LocalMockSync` is included — you implement `CloudSyncAdapter` for S3/R2/Supabase), or protect against a compromised OS kernel / local administrator.

---

## What Types of Projects It Supports vs. Does NOT Support

| ✅ Well-Supported Projects | ❌ Not Designed For (Use Dedicated Tools) |
|---|---|
| Python desktop apps, CLI tools, and local automation scripts | High-frequency, ultra-low-latency trading or real-time game loops |
| Internal security tools, compliance/audit pipelines, and forensics dashboards | Public web/CDN TLS 1.3 termination (use Cloudflare/Envoy/Nginx with `X25519MLKEM768`) |
| Build artifact / release-folder integrity gates (`verify-or-exit` at startup) | Full SIEM / distributed log ingestion at millions of events/sec (use OpenTelemetry + Elastic/Splunk/S3 Object Lock) |
| Low-spec Windows 10 kiosks, POS terminals, and developer workstations | Hardware key custody, CA/PKI, or user SSO/MFA (use TPM 2.0, HSM, YubiKey, OIDC/Entra/Okta) |
| Hybrid PQC prototypes, hackathons, capstone projects, and research demos | Pure browser-only/JS apps or mobile-native apps without a Python backend/CLI |
| Air-gapped or intermittently connected tools (offline SQLite + retryable `.pqcblob` sync) | Multi-tenant SaaS auth/RBAC or OS-level sandboxing / antivirus |

---

## How to Implement It in Your Project (and What Difference It Makes)

| Integration Step | How to Add It | Real-World Difference |
|---|---|---|
| **1. Gate app startup on integrity** | Run `python crypto_core.py verify-or-exit dist --sig release.sig --pub dev_public.json` before starting your app (or call `verify_artifact_or_exit()`). | Stops your app from launching if even one byte, filename, or symlink was tampered with. |
| **2. Log tamper-evident events** | Instantiate `AuditLogger(log_dir="logs")`, call `log_event("action", {...})`, and run `start_background_batcher(...)` with a public-only bundle (`dev_public.json`). | Turns editable plain-text logs into an atomic, hash-chained audit trail sealed into quantum-resistant `.pqcblob` archives. |
| **3. Authenticate log archives** | Pass `--sign-key` to `audit_logger.py batch` and pin `--signer-pub` in `viewer_app.py`. | Prevents attackers who know the public encryption key from injecting fake `.pqcblob` files — forged blobs are rejected **before** decryption. |
| **4. Plug in cloud storage** | Subclass `CloudSyncAdapter` (`upload`, `download`, `list_blobs`) for S3, R2, Azure Blob, or Supabase and pass it to `batch_and_encrypt()` / `sync_pending_blobs()`. | Gives you zero-trust off-machine backups where even the cloud provider cannot read log contents. |
| **5. Protect keys at rest** | Generate keys with `--encrypt-key` (or `--passphrase-env VAR`) and export public-only bundles via `export-public`. | Eliminates plaintext private keys on disk and ensures signing/encryption consumers only ever receive public material. |
| **6. Guard unattended Windows PCs** | Run `python presence_guard.py --headless --timeout 7` alongside sensitive local consoles (test first with `--dry-run`). | Automatically clears in-memory tokens and locks the workstation when a user steps away. |

---

## Project Structure

```
post-quantum-security/
├── crypto_core.py        # Hybrid/PQC/Classical core, Scrypt key encryption, EtS packages, .sig manifests
├── audit_logger.py       # Atomic hash-chained SQLite + encrypted .pqcblob batches + CloudSyncAdapter
├── viewer_app.py         # Read-only Zero-Trust log viewer (CLI + hardened local Web UI)
├── presence_guard.py     # Local look-away auto-lock (OpenCV + MediaPipe, --dry-run supported)
├── doctor.py             # Environment & native FIPS 203/204 capability diagnostic
├── pyproject.toml        # Package metadata + optional dependency groups (pqc, vision, dev)
├── requirements.txt      # Core + optional Python dependencies
├── tests/                # 47 stdlib unittest tests (crypto, hybrid, Scrypt, audit, viewer, presence)
├── keys/                 # Generated dev keypairs (gitignored)
├── artifacts/            # Build outputs to sign/verify
├── signatures/           # .sig manifests
└── logs/
    ├── audit_cache.db    # Local SQLite cache (0600 on POSIX)
    ├── *.pqcblob         # Encrypted (+ optionally signed) log batches
    └── mock_cloud/       # LocalMockSync destination
```

---

## Windows 10 Setup (Step-by-Step)

### 1. Prerequisites
- Windows 10 (64-bit), Python 3.10+ from [python.org](https://www.python.org/downloads/windows/)
- Git for Windows (optional, for cloning)
- Webcam for `presence_guard.py`

### 2. Create & Activate Virtual Environment
```cmd
cd post-quantum-security
python -m venv .venv
.venv\Scripts\activate
```

### 3. Install Dependencies
```cmd
pip install --upgrade pip
pip install -r requirements.txt
```
> **Note:** `cryptography` (50.x+) provides **native ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204)** with zero C-binary builds! `liboqs-python` is only an optional secondary backend on older `cryptography` versions. Run `python doctor.py` to verify your active backend.

### 4. Verify Installation
```cmd
python doctor.py
python crypto_core.py status
python crypto_core.py --help
python presence_guard.py --help
python audit_logger.py --help
python viewer_app.py --help
```

---

## Quick-Test Commands

### 1. `crypto_core.py` — Generate keypair, encrypt at rest, sign, verify
```cmd
# Generate a Hybrid (X25519+ML-KEM-768 & Ed25519+ML-DSA-65) keypair + public bundle
python crypto_core.py generate-keypair --out keys/dev_keypair.json --pub-out keys/dev_public.json

# Recommended: protect private keys at rest with Scrypt + AES-256-GCM
python crypto_core.py generate-keypair --out keys/dev_keypair.json --pub-out keys/dev_public.json --encrypt-key

# Explicit modes: auto (default -> hybrid when PQC available), hybrid, pqc, fallback
python crypto_core.py generate-keypair --mode pqc --out keys/pqc_keypair.json --pub-out keys/pqc_public.json

# Or export a public-key-only bundle later (no private keys inside)
python crypto_core.py export-public --key keys/dev_keypair.json --out keys/dev_public.json

# Generate with system-specific entropy (hostname, MAC, processor, user mixed with CSPRNG)
python crypto_core.py generate-keypair --out keys/dev_keypair.json --pub-out keys/dev_public.json --system-entropy

# Sign a folder (creates signatures\demo.sig; prompts if key is encrypted)
mkdir artifacts\demo
echo hello world > artifacts\demo\file.txt
python crypto_core.py sign-folder artifacts\demo --key keys/dev_keypair.json --out signatures\demo.sig

# Verify the artifact using the separate public key bundle (recommended)
python crypto_core.py verify-folder artifacts\demo --sig signatures\demo.sig --pub keys/dev_public.json

# Startup integration: exit non-zero if tampered
python crypto_core.py verify-or-exit artifacts\demo --sig signatures\demo.sig --pub keys/dev_public.json
```

### 2. `presence_guard.py` — Presence auto-lock
```cmd
# Headless dry-run test (no webcam window, logs locks without locking OS)
python presence_guard.py --headless --dry-run --timeout 7 --fps 5

# Interactive test (opens 320x240 preview window, press 'q' to quit)
python presence_guard.py --timeout 10 --fps 5

# Disable liveness checks (face presence only)
python presence_guard.py --no-liveness --timeout 5
```
> **Expected:** After looking away / leaving frame for > N seconds, Windows locks via `LockWorkStation()`.  
> **Log:** `presence_guard.log` records `[AWAY]`, `[RETURN]`, `[LOCK]` events.

### 3. `audit_logger.py` — Hash-chained audit log + Hybrid encryption
```cmd
# Log a test event (Windows cmd.exe requires escaped double quotes)
python audit_logger.py log session_start "{\"token_id\": \"abc123\"}"

# Verify the hash chain
python audit_logger.py verify

# Batch + encrypt pending entries (optional --sign-key for Encrypt-then-Sign authentication)
python audit_logger.py batch --pub keys/dev_public.json --sign-key keys/dev_keypair.json --mock-sync

# Retry uploading encrypted-but-unsynced local blobs without re-encrypting
python audit_logger.py sync

# List recent entries (E=encrypted, S=synced)
python audit_logger.py entries --limit 10
```
> **Output:** `logs/audit_cache.db` + `logs/batch_*.pqcblob` + `logs/mock_cloud/` (LocalMockSync)

### 4. `viewer_app.py` — Zero-Trust log viewer
```cmd
# List blobs with cross-blob chain status (optionally pin --signer-pub to enforce signed blobs)
python viewer_app.py --blob-dir logs --key keys/dev_keypair.json --signer-pub keys/dev_public.json list

# Verify all blobs end-to-end, print entries with [VALID]/[TAMPERED] badges
python viewer_app.py --blob-dir logs --key keys/dev_keypair.json verify

# Show full detail of one blob
python viewer_app.py --blob-dir logs --key keys/dev_keypair.json show batch_20241217_120000_000000_5_abcdef.pqcblob

# Start local Web UI (http://127.0.0.1:8080)
python viewer_app.py --serve --blob-dir logs --key keys/dev_keypair.json
```
> **Web UI:** High-contrast black/orange/white, Glass cards, event search filter, mode/signed badges, CSP/XSS hardening.  
> **Read-only:** Write HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`) return `405 Method Not Allowed`.

### 5. Run Automated Tests
```cmd
python -m unittest discover -s tests -v
```
> Runs with Python's built-in `unittest` (no `pytest`, `liboqs`, `opencv`, or `mediapipe` required for core tests).

---

## Security Model

### What This System Protects Against

| Threat | Mitigation |
|--------|------------|
| **Post-quantum or classical KEM break** | **Hybrid `X25519+ML-KEM-768`** (default) combining both shared secrets via HKDF-SHA256 with random 32-byte salt and full header/ciphertext binding |
| **Post-quantum or classical signature forgery** | **Hybrid `Ed25519+ML-DSA-65`** (default); verification requires **both** signatures valid |
| **Silent cryptographic downgrade** | Runtime sign/verify/encrypt/decrypt fail closed if the requested backend/mode is unavailable |
| **Private key theft at rest** | Optional **Scrypt (`N=32768, r=8, p=1`) + AES-256-GCM** encrypted keypair JSON with AAD (`--encrypt-key` / `--passphrase-env`) and `0600` file permissions |
| **Forged / injected `.pqcblob` files** | Optional **Encrypt-then-Sign** package signatures verified against pinned `--signer-pub` **before** decryption |
| **Build/artifact tampering** | `.sig` manifest with SHA-256 per file + `key_id` fingerprint + Hybrid/PQC signature; rejects symlinks and detects extra `.sig` files inside artifact dirs |
| **Audit log tampering / deletion / type spoofing** | Canonical SHA-256 hash chain covering `prev_hash`, `timestamp`, `event_type`, and `event_json`, verified across blob boundaries from genesis |
| **Unauthorized log reading / header tampering** | Log batches encrypted with Hybrid/PQC KEM + salted HKDF-SHA256 + AES-256-GCM with header fields bound as AAD |
| **Walk-away / unattended access** | `presence_guard.py` locks workstation after configurable away timeout (default 7 s) with yaw/pitch pose check and liveness (blink/micro-movement) |
| **In-memory session theft on lock** | `SessionTokenStore.clear_all()` invoked on every lock event |

### What Requires Separate Hardware / Server Controls

| Control | Why It's Out of Scope |
|---------|----------------------|
| **Private key storage in production** | Use `--encrypt-key` (Scrypt + AES-256-GCM) locally; production systems should store private keys in **TPM 2.0**, **FIDO2**, or **HSM** (e.g., YubiKey, Windows Hello) — never export private keys to disk |
| **GitHub / CI signing** | Use **GitHub Codespaces / Actions with OIDC** + **FIDO2/Passkeys** for commit/tag signing; this system only verifies local artifacts |
| **Hybrid TLS at CDN / edge** | Deploy **TLS 1.3 with X25519MLKEM768** (hybrid KEM) at your CDN / load balancer (Cloudflare, AWS CloudFront, etc.) — this repo does not terminate TLS |
| **Client-side code copying** | If an attacker has local admin, they can copy `viewer_app.py` and the analyst's key. Mitigate with **device encryption (BitLocker)**, **WDAC / AppLocker**, and **hardware-bound keys** |
| **Centralized log aggregation / SIEM** | `CloudSyncAdapter` is a pluggable interface. Implement `S3SyncAdapter`, `R2SyncAdapter`, or `SupabaseSyncAdapter` for production cloud storage. This repo ships only `LocalMockSync` |
| **Revocation of analyst keys** | Key revocation is a PKI / identity provider concern (e.g., short-lived certs, SPIFFE, or FIDO2 credential revocation). This system assumes the analyst's current private key is valid |

---

## Design Decisions & Rationale

| Decision | Rationale |
|----------|-----------|
| **Native `cryptography` FIPS 203/204 + Hybrid default** | `cryptography` 50.x+ provides pre-built ML-KEM-768 and ML-DSA-65 wheels with no C compiler needed; `HYBRID` (`X25519+ML-KEM-768` & `Ed25519+ML-DSA-65`) protects against breaks in either classical or PQC math; `liboqs-python` remains optional |
| **320×240 @ 5 FPS for presence** | Keeps CPU < 5% and RAM < 100 MB on i3-8th Gen + 4 GB; MediaPipe Face Mesh `refine_landmarks=False` is the lightest viable model |
| **SHA-256 hash chain (not Merkle tree)** | Simpler, append-only, O(1) verification per entry; covers `prev_hash`, `timestamp`, `event_type`, and `event_json` with cross-blob linking |
| **SQLite cache + batch encryption** | Decouples high-frequency logging from PQC encryption; batches only `encrypted=0` entries (no duplicates) and retries unsynced blobs via `sync_pending_blobs()` |
| **Analyst-individual keys (no master password)** | Zero-trust: compromise of one analyst's key doesn't expose other analysts' logs; `key_id` identifies keys cleanly |
| **Built-in `http.server` for Web UI** | Zero extra dependencies; works on bare Windows 10 Python install; no Node.js, no heavy frameworks |

---

## Production Hardening Checklist

- [ ] Replace dev keypairs with **TPM/FIDO2/HSM**-bound keys
- [ ] Implement a real `CloudSyncAdapter` (S3, R2, Supabase, Azure Blob) with server-side encryption
- [ ] Deploy **hybrid TLS 1.3 (X25519MLKEM768)** at your edge/CDN
- [ ] Enable **BitLocker** + **WDAC** on the Windows 10 device
- [ ] Shorten `presence_guard.py` timeout for high-security zones (e.g., 3 s)
- [ ] Rotate analyst keys periodically; integrate with your IdP (Entra ID, Okta, etc.)
- [ ] Add **log integrity monitoring** (alert on `verify_chain()` → `valid=False`)
- [ ] Run `crypto_core.py verify-or-exit` at application startup in your protected app

---

## Feedback & Contributing

- **Found a bug or idea?** Open an issue using the [Bug Report or Feature Request template](https://github.com/anuragjohnson08-hub/post-quantum-security/issues/new/choose).
- **Want to contribute?** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Found a security vulnerability?** Report it privately via [SECURITY.md](SECURITY.md).

---

## License

MIT — use freely, audit thoroughly, deploy responsibly.
