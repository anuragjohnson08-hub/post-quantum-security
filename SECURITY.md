# Security Policy

## Reporting a Vulnerability

If you discover a cryptographic flaw, bypass, injection/XSS issue, path traversal, or other security vulnerability in **post-quantum-security**, please **do not** open a public GitHub issue.

Instead, report it privately using **GitHub Private Vulnerability Reporting**:
https://github.com/anuragjohnson08-hub/post-quantum-security/security/advisories/new

Please include:
- The affected module (`crypto_core.py`, `audit_logger.py`, `viewer_app.py`, or `presence_guard.py`)
- Output of `python doctor.py` (never include private keys, passphrases, or sensitive logs)
- Minimal reproduction steps or proof of concept
- Impact assessment and any suggested fix

## Supported Versions

| Version / Branch | Security Updates |
|---|---|
| `main` (latest) | Supported |
| Older commits / tags | Upgrade to latest `main` |

## Scope & Honest Limitations

This project is a **lightweight, modular toolkit** — not a FIPS-validated module or professionally audited HSM replacement. The following are explicitly out of scope and documented in `README.md`:
- Hardware key custody (TPM 2.0 / HSM / FIDO2) — local files rely on Scrypt + AES-256-GCM passphrase encryption or dev plaintext JSON.
- Network TLS termination (`X25519MLKEM768` belongs at your CDN/reverse proxy).
- Compromise of the host OS kernel or a local administrator account.
- Revocation infrastructure / PKI / IdP authentication.
- `LocalMockSync` is for local testing only; implement a real `CloudSyncAdapter` for production off-host storage.
