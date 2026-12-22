#!/usr/bin/env python3
"""
doctor.py - Environment & Post-Quantum Capability Diagnostic
=============================================================

Checks Python version, native FIPS 203/204 PQC support in `cryptography`,
optional `liboqs-python`, OpenCV/MediaPipe for `presence_guard.py`, and
test runner availability. Exits 0 when core crypto + logging stack is ready.
"""

from __future__ import annotations

import platform
import ssl
import sys

import crypto_core


def _check_import(module_name: str) -> tuple[bool, str]:
    try:
        mod = __import__(module_name)
        return True, getattr(mod, "__version__", "installed")
    except Exception as exc:
        return False, str(exc)


def main() -> int:
    print("=== Post-Quantum Security Environment Doctor ===")
    print(f"Python       : {sys.version.split()[0]} ({platform.system()} {platform.machine()})")
    print(f"OpenSSL      : {ssl.OPENSSL_VERSION}")

    crypto_ok, crypto_ver = _check_import("cryptography")
    print(f"cryptography : {'OK' if crypto_ok else 'MISSING'} ({crypto_ver})")
    print(f"PQC backend  : {crypto_core.pqc_backend()}")
    print(f"Default mode : {crypto_core.crypto_mode()}")
    print(
        "  Native ML-KEM-768 / ML-DSA-65 : "
        f"{'YES' if crypto_core._CRYPTO_PQC_AVAILABLE else 'no'}"
    )
    print(
        "  liboqs-python (optional)      : "
        f"{'YES' if crypto_core._LIBOQS_AVAILABLE else 'no'}"
    )

    for label, mod_name, role in (
        ("opencv-python", "cv2", "presence_guard.py webcam"),
        ("mediapipe", "mediapipe", "presence_guard.py face mesh"),
        ("pytest", "pytest", "optional test runner (unittest built-in)"),
    ):
        ok, info = _check_import(mod_name)
        status = f"OK ({info})" if ok else "not installed"
        print(f"  {label:<14}: {status} — {role}")

    if not crypto_ok:
        print("\n[FAIL] cryptography package is required.")
        return 1

    print("\n[OK] Core security stack is ready.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
