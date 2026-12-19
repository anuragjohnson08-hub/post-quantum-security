# Post-Quantum Security & Anti-Tamper System

A lightweight, modular security stack for low-spec Windows 10 PCs (Intel Core i3 8th Gen, 4 GB RAM, integrated graphics).  
Implements post-quantum cryptography, presence-based auto-lock, tamper-evident audit logging, and a zero-trust log viewer.

---

## Project Structure

```
post-quantum-security/
├── crypto_core.py        # PQC primitives (ML-KEM-768, ML-DSA-65, AES-256-GCM)
├── presence_guard.py     # Local look-away auto-lock (OpenCV + MediaPipe)
├── audit_logger.py       # Hash-chained SQLite + encrypted .pqcblob batches
├── viewer_app.py         # Read-only Zero-Trust log viewer (CLI + local Web UI)
├── requirements.txt      # Python dependencies
├── keys/                 # Generated dev keypairs (gitignored)
├── artifacts/            # Build outputs to sign/verify
├── signatures/           # .sig manifests
└── logs/
    ├── audit_cache.db    # Local SQLite cache
    ├── *.pqcblob         # Encrypted log batches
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
> **Note:** `liboqs-python` provides ML-KEM-768 / ML-DSA-65. If its C binaries are unavailable on Windows, `crypto_core.py` **automatically falls back** to X25519 / Ed25519 (via `cryptography`) with a clear mode indicator. No manual intervention needed.

### 4. Verify Installation
```cmd
python crypto_core.py --help
python presence_guard.py --help
python audit_logger.py --help
python viewer_app.py --help
```

---

## Quick-Test Commands

### 1. `crypto_core.py` — Generate keypair, sign, verify
```cmd
# Generate a dev-machine signing keypair (PQC if liboqs available, else Ed25519)
python crypto_core.py generate-keypair --out keys/dev_keypair.json

# Generate with system-specific entropy (hostname, MAC, processor, user mixed in)
python crypto_core.py generate-keypair --out keys/dev_keypair.json --system-entropy

# Sign a folder (creates artifacts/demo.sig)
mkdir artifacts\demo
echo "hello world" > artifacts\demo\file.txt
python crypto_core.py sign-folder artifacts\demo --key keys/dev_keypair.json --out signatures\demo.sig

# Verify the artifact
python crypto_core.py verify-folder artifacts\demo --sig signatures\demo.sig

# Startup integration: exit non-zero if tampered
python crypto_core.py verify-or-exit artifacts\demo --sig signatures\demo.sig
```

### 2. `presence_guard.py` — Presence auto-lock
```cmd
# Headless test (no webcam window, 5 FPS, 7 s timeout)
python presence_guard.py --headless --timeout 7 --fps 5

# Interactive test (opens 320x240 preview window, press 'q' to quit)
python presence_guard.py --timeout 10 --fps 5

# Disable liveness checks (face presence only)
python presence_guard.py --no-liveness --timeout 5
```
> **Expected:** After looking away / leaving frame for > N seconds, Windows locks via `LockWorkStation()`.  
> **Log:** `presence_guard.log` records `[AWAY]`, `[RETURN]`, `[LOCK]` events.

### 3. `audit_logger.py` — Hash-chained audit log + encryption
```cmd
# Log a test event
python audit_logger.py log session_start '{"token_id": "abc123"}'

# Verify the hash chain
python audit_logger.py verify

# Batch + encrypt pending entries (uses dev_keypair.json public key)
python audit_logger.py batch --pub keys/dev_keypair.json --mock-sync

# List recent entries (E=encrypted, S=synced)
python audit_logger.py entries --limit 10
```
> **Output:** `logs/audit_cache.db` + `logs/batch_*.pqcblob` + `logs/mock_cloud/` (LocalMockSync)

### 4. `viewer_app.py` — Zero-Trust log viewer
```cmd
# List blobs with chain status
python viewer_app.py --blob-dir logs --key keys/dev_keypair.json list

# Verify all blobs, print entries with [VALID]/[TAMPERED] badges
python viewer_app.py --blob-dir logs --key keys/dev_keypair.json verify

# Show full detail of one blob
python viewer_app.py --blob-dir logs --key keys/dev_keypair.json show batch_20241217_120000_5.pqcblob

# Start local Web UI (http://127.0.0.1:8080)
python viewer_app.py --serve --blob-dir logs --key keys/dev_keypair.json
```
> **Web UI:** High-contrast black/orange/white, Glass cards, hash-chain badges per entry.  
> **Read-only:** No write/delete endpoints exist.

---

## Security Model

### What This System Protects Against

| Threat | Mitigation |
|--------|------------|
| **Post-quantum key exchange compromise** | ML-KEM-768 (FIPS 203) for key encapsulation; fallback to X25519 if liboqs unavailable |
| **Post-quantum signature forgery** | ML-DSA-65 (FIPS 204) for signing artifacts; fallback to Ed25519 |
| **Build/artifact tampering** | `.sig` manifest with SHA-256 per file + ML-DSA-65 signature; any single-byte change invalidates |
| **Audit log tampering / deletion** | SHA-256 hash chain (`entry_hash = SHA256(prev_hash + timestamp + event_json)`); broken chain detected at exact entry |
| **Unauthorized log reading** | Log batches encrypted with ML-KEM-768 + AES-256-GCM; only analyst's individual private key can decrypt |
| **Walk-away / unattended access** | `presence_guard.py` locks workstation after configurable away timeout (default 7 s) with liveness (blink/micro-movement) |
| **In-memory session theft on lock** | `SessionTokenStore.clear_all()` invoked on every lock event |

### What Requires Separate Hardware / Server Controls

| Control | Why It's Out of Scope |
|---------|----------------------|
| **Private key storage in production** | Dev keypairs are plaintext JSON. Production must use **TPM 2.0**, **FIDO2**, or **HSM** (e.g., YubiKey, Windows Hello) — never export private keys to disk |
| **GitHub / CI signing** | Use **GitHub Codespaces / Actions with OIDC** + **FIDO2/Passkeys** for commit/tag signing; this system only verifies local artifacts |
| **Hybrid TLS at CDN / edge** | Deploy **TLS 1.3 with X25519MLKEM768** (hybrid KEM) at your CDN / load balancer (Cloudflare, AWS CloudFront, etc.) — this repo does not terminate TLS |
| **Client-side code copying** | If an attacker has local admin, they can copy `viewer_app.py` and the analyst's key. Mitigate with **device encryption (BitLocker)**, **WDAC / AppLocker**, and **hardware-bound keys** |
| **Centralized log aggregation / SIEM** | `CloudSyncAdapter` is a pluggable interface. Implement `S3SyncAdapter`, `R2SyncAdapter`, or `SupabaseSyncAdapter` for production cloud storage. This repo ships only `LocalMockSync` |
| **Revocation of analyst keys** | Key revocation is a PKI / identity provider concern (e.g., short-lived certs, SPIFFE, or FIDO2 credential revocation). This system assumes the analyst's current private key is valid |

---

## Design Decisions & Rationale

| Decision | Rationale |
|----------|-----------|
| **liboqs-python with graceful fallback** | Windows wheels for liboqs are not always available; fallback to battle-tested `cryptography` (X25519/Ed25519/AES-GCM) keeps the system functional on any Windows 10 box |
| **320×240 @ 5 FPS for presence** | Keeps CPU < 5% and RAM < 100 MB on i3-8th Gen + 4 GB; MediaPipe Face Mesh `refine_landmarks=False` is the lightest viable model |
| **SHA-256 hash chain (not Merkle tree)** | Simpler, append-only, O(1) verification per entry; sufficient for linear audit logs |
| **SQLite cache + batch encryption** | Decouples high-frequency logging from expensive PQC encryption; failed uploads stay retryable (`synced=0` filter) |
| **Analyst-individual keys (no master password)** | Zero-trust: compromise of one analyst's key doesn't expose other analysts' logs; revocation is per-analyst |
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

## License

MIT — use freely, audit thoroughly, deploy responsibly.
