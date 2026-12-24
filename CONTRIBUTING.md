# Contributing

Thank you for testing and helping improve **post-quantum-security**! Bug reports, cryptographic critiques, real-world Windows/Linux/macOS test reports, and pull requests are all welcome.

## Development Setup

```bash
git clone https://github.com/anuragjohnson08-hub/post-quantum-security.git
cd post-quantum-security
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install "cryptography>=41.0.0"
python doctor.py
```

Optional dependencies for live webcam testing (`presence_guard.py`):

```bash
pip install opencv-python mediapipe
```

## Running Tests & Checks

```bash
python doctor.py
python crypto_core.py status
python -m py_compile crypto_core.py audit_logger.py viewer_app.py presence_guard.py doctor.py
python -m unittest discover -s tests -v
```

Please keep core modules **lightweight and zero-extra-dependency** (stdlib + `cryptography`) so the stack keeps working on low-spec 4 GB RAM machines.

## High-Value Areas for Feedback & Contributions

- **Live Windows 10 testing:** Verify `presence_guard.py` yaw/pitch thresholds and blink detection on real webcams (`--dry-run` first).
- **Cloud sync adapters:** Implement `CloudSyncAdapter` subclasses (e.g., S3, Cloudflare R2, Supabase, Azure Blob).
- **Cross-platform locking:** Optional Linux (`loginctl lock-session`) and macOS screen-lock backends in `presence_guard.py`.
- **Key lifecycle:** Key rotation helpers, external pinned `chain_head` verification (to detect tail truncation), and optional `liboqs-python` CI matrix.
- **Cryptography review:** Edge cases in hybrid combiners, AAD binding, Scrypt parameters, and Encrypt-then-Sign verification.

## Security & PR Guidelines

- Enable the local pre-commit guard: `git config core.hooksPath .githooks` (blocks accidentally staging keys, `.pqcblob`, `.sig`, `.db`, or syntax errors).
- Never commit real keys, `.pqcblob` files, `.sig` files, `.db` files, or passphrases (covered by `.gitignore` and CI's `Secret & Artifact Guard`).
- Keep changes focused, preserve fail-closed behavior (no silent cryptographic downgrades), and add `unittest` coverage for any bug fix or new feature.
- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
