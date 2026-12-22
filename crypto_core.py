#!/usr/bin/env python3
"""
crypto_core.py - Post-Quantum & Hybrid Cryptography Core
=========================================================

Part of: Post-Quantum Security & Anti-Tamper System

Implemented primitives & backends
---------------------------------
* **Primary PQC backend (native, zero C-binary builds):**
  `cryptography` package (`mlkem.MLKEM768`, `mldsa.MLDSA65`) when available
  (e.g., `cryptography` 50.x+).
* **Secondary PQC backend (optional):**
  `liboqs-python` (Open Quantum Safe) using safe context managers.
* **Classical primitives (`cryptography`):**
  X25519 (KEM), Ed25519 (signatures), HKDF-SHA256, Scrypt, AES-256-GCM.

Supported modes
---------------
* `HYBRID` (default when PQC backend is available):
  - Key Encapsulation: **X25519 + ML-KEM-768** combined via HKDF-SHA256 with
    per-package random 32-byte salt and full header/ciphertext binding.
  - Digital Signatures: **Ed25519 + ML-DSA-65** (verification requires BOTH).
* `PQC`:
  - Key Encapsulation: **ML-KEM-768** (FIPS 203)
  - Digital Signatures: **ML-DSA-65** (FIPS 204)
* `FALLBACK_CLASSICAL`:
  - Key Encapsulation: **X25519**
  - Digital Signatures: **Ed25519**

At-rest key protection
----------------------
Private keys can be encrypted on disk using **Scrypt + AES-256-GCM** with AAD
(`--encrypt-key` for interactive prompt or `--passphrase-env VAR` for CI/env).
Unencrypted plaintext JSON remains supported for dev testing with a warning.

CLI
---
  python crypto_core.py status
  python crypto_core.py generate-keypair [--out keys/dev_keypair.json] [--pub-out keys/dev_public.json] [--mode auto|hybrid|pqc|fallback] [--encrypt-key | --passphrase-env VAR] [--system-entropy]
  python crypto_core.py export-public --key keys/dev_keypair.json --out keys/dev_public.json [--passphrase-env VAR]
  python crypto_core.py sign-folder <folder> --key keys/dev_keypair.json [--out artifact.sig] [--passphrase-env VAR]
  python crypto_core.py verify-folder <folder> --sig artifact.sig [--pub keys/dev_public.json]
  python crypto_core.py verify-or-exit <folder> --sig artifact.sig [--pub keys/dev_public.json]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import json
import os
import platform
import stat
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
from cryptography.exceptions import InvalidTag as _CryptoInvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# ---------------------------------------------------------------------------
# PQC backend detection: prefer native cryptography ML-KEM / ML-DSA,
# fall back to liboqs-python if installed.
# ---------------------------------------------------------------------------
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _crypto_mldsa
    from cryptography.hazmat.primitives.asymmetric import mlkem as _crypto_mlkem

    _CRYPTO_PQC_AVAILABLE = hasattr(_crypto_mlkem, "MLKEM768PrivateKey") and hasattr(
        _crypto_mldsa, "MLDSA65PrivateKey"
    )
except Exception:  # pragma: no cover - depends on cryptography version
    _crypto_mldsa = None  # type: ignore
    _crypto_mlkem = None  # type: ignore
    _CRYPTO_PQC_AVAILABLE = False

try:
    import oqs  # type: ignore

    _LIBOQS_SIG_OK = "ML-DSA-65" in oqs.get_enabled_sig_mechanisms()
    _LIBOQS_KEM_OK = "ML-KEM-768" in oqs.get_enabled_kem_mechanisms()
    _LIBOQS_AVAILABLE = bool(_LIBOQS_SIG_OK and _LIBOQS_KEM_OK)
except Exception:  # pragma: no cover - depends on C binaries / wheels
    oqs = None  # type: ignore
    _LIBOQS_AVAILABLE = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
KEM_ALG_PQC = "ML-KEM-768"          # FIPS 203
SIG_ALG_PQC = "ML-DSA-65"           # FIPS 204
KEM_ALG_FALLBACK = "X25519"
SIG_ALG_FALLBACK = "Ed25519"
KEM_ALG_HYBRID = f"{KEM_ALG_FALLBACK}+{KEM_ALG_PQC}"
SIG_ALG_HYBRID = f"{SIG_ALG_FALLBACK}+{SIG_ALG_PQC}"

MODE_HYBRID = "HYBRID"
MODE_PQC = "PQC"
MODE_FALLBACK = "FALLBACK_CLASSICAL"
VALID_MODES = (MODE_HYBRID, MODE_PQC, MODE_FALLBACK)

BACKEND_CRYPTOGRAPHY = "cryptography"
BACKEND_LIBOQS = "liboqs"
BACKEND_NONE = "none"

AES_KEY_BYTES = 32
AES_NONCE_BYTES = 12
AESGCM_TAG_BYTES = 16
HKDF_SALT_BYTES = 32

SCRYPT_N = 2**15      # 32768 (~32 MB RAM, responsive on 4 GB / i3 8th Gen)
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_SALT_BYTES = 16
ENCRYPTED_KEYPAIR_FORMAT = "pqc-keypair-encrypted-v1"

LATEST_AAD_VERSION = 2
SIG_FILE_EXTENSION = ".sig"

DEV_WARNING = (
    "WARNING: Private keys are stored as plaintext on disk. "
    "Use --encrypt-key (Scrypt + AES-256-GCM) for at-rest protection, or "
    "hardware-backed storage (TPM / FIDO2 / HSM) in production."
)


# ---------------------------------------------------------------------------
# Mode / backend detection
# ---------------------------------------------------------------------------
def pqc_backend() -> str:
    """Return active PQC backend: 'cryptography', 'liboqs', or 'none'."""
    if _CRYPTO_PQC_AVAILABLE:
        return BACKEND_CRYPTOGRAPHY
    if _LIBOQS_AVAILABLE:
        return BACKEND_LIBOQS
    return BACKEND_NONE


def pqc_available() -> bool:
    return pqc_backend() != BACKEND_NONE


def crypto_mode() -> str:
    """Return default crypto mode: MODE_HYBRID if PQC backend exists, else MODE_FALLBACK."""
    return MODE_HYBRID if pqc_available() else MODE_FALLBACK


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------
def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    if not isinstance(s, str):
        raise ValueError("Base64 value must be a string")
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ValueError(f"Invalid base64 data: {exc}") from exc


def _chmod_owner_only(path: Path) -> None:
    """Best-effort chmod 0600 for private key files on POSIX systems."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _resolve_passphrase(
    passphrase_env: Optional[str] = None,
    prompt_encrypt: bool = False,
    prompt_decrypt: bool = False,
) -> Optional[str]:
    if passphrase_env:
        val = os.environ.get(passphrase_env)
        if not val:
            raise ValueError(f"Environment variable {passphrase_env!r} is unset or empty")
        return val
    if prompt_encrypt:
        p1 = getpass.getpass("Enter passphrase to encrypt private key: ")
        p2 = getpass.getpass("Confirm passphrase: ")
        if not p1:
            raise ValueError("Passphrase cannot be empty")
        if p1 != p2:
            raise ValueError("Passphrases do not match")
        return p1
    if prompt_decrypt:
        p = getpass.getpass("Enter passphrase to unlock private key: ")
        if not p:
            raise ValueError("Passphrase cannot be empty")
        return p
    return None


# ---------------------------------------------------------------------------
# At-rest keypair encryption (Scrypt + AES-256-GCM)
# ---------------------------------------------------------------------------
def is_encrypted_keypair_data(data: Dict[str, Any]) -> bool:
    return isinstance(data, dict) and data.get("format") == ENCRYPTED_KEYPAIR_FORMAT


def is_encrypted_keypair_file(path: str | Path) -> bool:
    p = Path(path)
    if not p.exists():
        return False
    try:
        return is_encrypted_keypair_data(json.loads(p.read_text(encoding="utf-8")))
    except Exception:
        return False


def _scrypt_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    kdf = Scrypt(salt=salt, length=AES_KEY_BYTES, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_keypair_dict(data: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    """Encrypt secret key fields of a Keypair dict using Scrypt + AES-256-GCM."""
    if not passphrase:
        raise ValueError("Passphrase must be non-empty to encrypt keypair")
    secret_fields = {
        k: data[k]
        for k in (
            "private_key_b64",
            "kem_private_key_b64",
            "classical_private_key_b64",
            "classical_kem_private_key_b64",
        )
        if data.get(k) is not None
    }
    if not secret_fields:
        raise ValueError("Keypair has no private keys to encrypt")

    salt = os.urandom(SCRYPT_SALT_BYTES)
    kdf_params = {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dklen": AES_KEY_BYTES}
    enc_key = _scrypt_key(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)

    header = {
        "format": ENCRYPTED_KEYPAIR_FORMAT,
        "kdf": "scrypt",
        "kdf_params": kdf_params,
        "salt_b64": _b64e(salt),
        "key_id": data.get("key_id"),
        "mode": data.get("mode"),
        "algorithm": data.get("algorithm"),
        "kem_algorithm": data.get("kem_algorithm"),
        "classical_algorithm": data.get("classical_algorithm"),
        "classical_kem_algorithm": data.get("classical_kem_algorithm"),
        "pqc_backend": data.get("pqc_backend"),
        "public_key_b64": data.get("public_key_b64"),
        "kem_public_key_b64": data.get("kem_public_key_b64"),
        "classical_public_key_b64": data.get("classical_public_key_b64"),
        "classical_kem_public_key_b64": data.get("classical_kem_public_key_b64"),
        "created_at": data.get("created_at", _iso_now()),
    }
    # Drop None fields for clean JSON and canonical AAD.
    header = {k: v for k, v in header.items() if v is not None}
    aad = _canonical_json(header)
    nonce, ciphertext, tag = aes_gcm_encrypt(
        enc_key, _canonical_json(secret_fields), aad=aad
    )
    envelope = dict(header)
    envelope["nonce_b64"] = _b64e(nonce)
    envelope["ciphertext_b64"] = _b64e(ciphertext)
    envelope["tag_b64"] = _b64e(tag)
    return envelope


def decrypt_keypair_dict(envelope: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    """Decrypt an encrypted keypair JSON envelope into a full Keypair dict."""
    if not is_encrypted_keypair_data(envelope):
        raise ValueError("Not an encrypted keypair envelope")
    if not passphrase:
        raise ValueError("Keypair is encrypted; provide a passphrase to unlock it")
    if envelope.get("kdf") != "scrypt":
        raise ValueError(f"Unsupported keypair KDF: {envelope.get('kdf')!r}")

    params = envelope.get("kdf_params") or {}
    n = int(params["n"])
    r = int(params["r"])
    p = int(params["p"])
    salt = _b64d(envelope["salt_b64"])
    nonce = _b64d(envelope["nonce_b64"])
    ciphertext = _b64d(envelope["ciphertext_b64"])
    tag = _b64d(envelope["tag_b64"])

    header = {
        k: v
        for k, v in envelope.items()
        if k not in ("nonce_b64", "ciphertext_b64", "tag_b64") and v is not None
    }
    aad = _canonical_json(header)
    enc_key = _scrypt_key(passphrase, salt, n, r, p)
    try:
        plain_bytes = aes_gcm_decrypt(enc_key, nonce, ciphertext, tag, aad=aad)
    except _CryptoInvalidTag as exc:
        raise ValueError("Incorrect passphrase or tampered encrypted keypair file") from exc

    secrets = json.loads(plain_bytes.decode("utf-8"))
    out = {
        k: v
        for k, v in envelope.items()
        if k
        not in (
            "format",
            "kdf",
            "kdf_params",
            "salt_b64",
            "nonce_b64",
            "ciphertext_b64",
            "tag_b64",
        )
    }
    out.update(secrets)
    return out


# ---------------------------------------------------------------------------
# Keypair container (signing + KEM + optional hybrid companions)
# ---------------------------------------------------------------------------
@dataclass
class Keypair:
    algorithm: str
    mode: str
    public_key_b64: str
    private_key_b64: Optional[str]
    created_at: str
    kem_algorithm: Optional[str] = None
    kem_public_key_b64: Optional[str] = None
    kem_private_key_b64: Optional[str] = None
    classical_algorithm: Optional[str] = None
    classical_public_key_b64: Optional[str] = None
    classical_private_key_b64: Optional[str] = None
    classical_kem_algorithm: Optional[str] = None
    classical_kem_public_key_b64: Optional[str] = None
    classical_kem_private_key_b64: Optional[str] = None
    pqc_backend: Optional[str] = None
    key_id: Optional[str] = None

    def __post_init__(self) -> None:
        if self.key_id is None:
            self.key_id = self.compute_key_id()

    def compute_key_id(self) -> str:
        """Deterministic 16-hex-char SHA-256 fingerprint of public key material."""
        pub_material = {
            "algorithm": self.algorithm,
            "classical_algorithm": self.classical_algorithm,
            "classical_kem_algorithm": self.classical_kem_algorithm,
            "classical_kem_public_key_b64": self.classical_kem_public_key_b64,
            "classical_public_key_b64": self.classical_public_key_b64,
            "kem_algorithm": self.kem_algorithm,
            "kem_public_key_b64": self.kem_public_key_b64,
            "mode": self.mode,
            "public_key_b64": self.public_key_b64,
        }
        return hashlib.sha256(_canonical_json(pub_material)).hexdigest()[:16]

    def has_private_keys(self) -> bool:
        return any(
            (
                self.private_key_b64,
                self.kem_private_key_b64,
                self.classical_private_key_b64,
                self.classical_kem_private_key_b64,
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        fields = {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "mode": self.mode,
            "pqc_backend": self.pqc_backend,
            "public_key_b64": self.public_key_b64,
            "private_key_b64": self.private_key_b64,
            "kem_algorithm": self.kem_algorithm,
            "kem_public_key_b64": self.kem_public_key_b64,
            "kem_private_key_b64": self.kem_private_key_b64,
            "classical_algorithm": self.classical_algorithm,
            "classical_public_key_b64": self.classical_public_key_b64,
            "classical_private_key_b64": self.classical_private_key_b64,
            "classical_kem_algorithm": self.classical_kem_algorithm,
            "classical_kem_public_key_b64": self.classical_kem_public_key_b64,
            "classical_kem_private_key_b64": self.classical_kem_private_key_b64,
            "created_at": self.created_at,
        }
        return {k: v for k, v in fields.items() if v is not None}

    def to_public_dict(self) -> Dict[str, Any]:
        """Return a shareable dict containing ONLY public keys (no secrets)."""
        fields = {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "mode": self.mode,
            "pqc_backend": self.pqc_backend,
            "public_key_b64": self.public_key_b64,
            "kem_algorithm": self.kem_algorithm,
            "kem_public_key_b64": self.kem_public_key_b64,
            "classical_algorithm": self.classical_algorithm,
            "classical_public_key_b64": self.classical_public_key_b64,
            "classical_kem_algorithm": self.classical_kem_algorithm,
            "classical_kem_public_key_b64": self.classical_kem_public_key_b64,
            "created_at": self.created_at,
        }
        return {k: v for k, v in fields.items() if v is not None}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Keypair":
        if not isinstance(d, dict):
            raise ValueError("Keypair JSON must be an object")
        return cls(
            algorithm=d["algorithm"],
            mode=d["mode"],
            public_key_b64=d["public_key_b64"],
            private_key_b64=d.get("private_key_b64"),
            created_at=d.get("created_at", _iso_now()),
            kem_algorithm=d.get("kem_algorithm"),
            kem_public_key_b64=d.get("kem_public_key_b64"),
            kem_private_key_b64=d.get("kem_private_key_b64"),
            classical_algorithm=d.get("classical_algorithm"),
            classical_public_key_b64=d.get("classical_public_key_b64"),
            classical_private_key_b64=d.get("classical_private_key_b64"),
            classical_kem_algorithm=d.get("classical_kem_algorithm"),
            classical_kem_public_key_b64=d.get("classical_kem_public_key_b64"),
            classical_kem_private_key_b64=d.get("classical_kem_private_key_b64"),
            pqc_backend=d.get("pqc_backend"),
            key_id=d.get("key_id"),
        )

    def save(self, path: str | Path, passphrase: Optional[str] = None) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_dict()
        if passphrase and self.has_private_keys():
            payload = encrypt_keypair_dict(payload, passphrase)
            path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            _chmod_owner_only(path)
            print(
                f"Encrypted keypair (Scrypt + AES-256-GCM) written to: {path.resolve()}"
            )
            return

        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        if self.has_private_keys():
            _chmod_owner_only(path)
            print(DEV_WARNING, file=sys.stderr)
        print(f"Keypair written to: {path.resolve()}")

    def save_public(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_public_dict(), indent=2) + "\n", encoding="utf-8"
        )
        print(f"Public key bundle written to: {path.resolve()}")

    @classmethod
    def load(cls, path: str | Path, passphrase: Optional[str] = None) -> "Keypair":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Keypair file not found: {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if is_encrypted_keypair_data(raw):
            if not passphrase:
                raise ValueError(
                    f"Keypair file {path} is encrypted. "
                    "Provide a passphrase via --passphrase-env or interactive prompt."
                )
            raw = decrypt_keypair_dict(raw, passphrase)
        kp = cls.from_dict(raw)
        if raw.get("key_id") and raw["key_id"] != kp.compute_key_id():
            raise ValueError("Keypair key_id fingerprint mismatch (public key metadata modified)")
        return kp

    def public_bytes(self) -> bytes:
        return _b64d(self.public_key_b64)

    def private_bytes(self) -> bytes:
        if not self.private_key_b64:
            raise ValueError("Keypair does not contain a signing private key")
        return _b64d(self.private_key_b64)

    def kem_public_bytes(self) -> bytes:
        if not self.kem_public_key_b64:
            raise ValueError(
                "Keypair does not contain a KEM encryption public key. "
                "Signing keys cannot be used for encryption. "
                "Regenerate with 'crypto_core.py generate-keypair'."
            )
        return _b64d(self.kem_public_key_b64)

    def kem_private_bytes(self) -> bytes:
        if not self.kem_private_key_b64:
            raise ValueError(
                "Keypair does not contain a KEM decryption private key. "
                "Signing keys cannot be used for decryption. "
                "Regenerate with 'crypto_core.py generate-keypair'."
            )
        return _b64d(self.kem_private_key_b64)

    def classical_public_bytes(self) -> Optional[bytes]:
        return _b64d(self.classical_public_key_b64) if self.classical_public_key_b64 else None

    def classical_private_bytes(self) -> Optional[bytes]:
        return _b64d(self.classical_private_key_b64) if self.classical_private_key_b64 else None

    def classical_kem_public_bytes(self) -> Optional[bytes]:
        return (
            _b64d(self.classical_kem_public_key_b64)
            if self.classical_kem_public_key_b64
            else None
        )

    def classical_kem_private_bytes(self) -> Optional[bytes]:
        return (
            _b64d(self.classical_kem_private_key_b64)
            if self.classical_kem_private_key_b64
            else None
        )


# ---------------------------------------------------------------------------
# Keypair generation
# ---------------------------------------------------------------------------
def _generate_pqc_signing_keypair() -> Tuple[bytes, bytes, str]:
    """ML-DSA-65 keypair via native cryptography (preferred) or liboqs."""
    backend = pqc_backend()
    if backend == BACKEND_CRYPTOGRAPHY:
        priv = _crypto_mldsa.MLDSA65PrivateKey.generate()
        pub = priv.public_key()
        return pub.public_bytes_raw(), priv.private_bytes_raw(), BACKEND_CRYPTOGRAPHY
    if backend == BACKEND_LIBOQS:
        with oqs.Signature(SIG_ALG_PQC) as sig:
            pub = sig.generate_keypair()
            sk = sig.export_secret_key()
            return pub, sk, BACKEND_LIBOQS
    raise RuntimeError("No PQC backend available for ML-DSA-65 key generation")


def _generate_pqc_kem_keypair() -> Tuple[bytes, bytes, str]:
    """ML-KEM-768 keypair via native cryptography (preferred) or liboqs."""
    backend = pqc_backend()
    if backend == BACKEND_CRYPTOGRAPHY:
        priv = _crypto_mlkem.MLKEM768PrivateKey.generate()
        pub = priv.public_key()
        return pub.public_bytes_raw(), priv.private_bytes_raw(), BACKEND_CRYPTOGRAPHY
    if backend == BACKEND_LIBOQS:
        with oqs.KeyEncapsulation(KEM_ALG_PQC) as kem:
            pub = kem.generate_keypair()
            sk = kem.export_secret_key()
            return pub, sk, BACKEND_LIBOQS
    raise RuntimeError("No PQC backend available for ML-KEM-768 key generation")


def _generate_fallback_signing_keypair(system_entropy: bytes = b"") -> Tuple[bytes, bytes]:
    """Ed25519 keypair via `cryptography`."""
    entropy = os.urandom(32)
    if system_entropy:
        entropy = hashlib.sha256(b"sig|" + system_entropy + entropy).digest()
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(entropy)
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    sk = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pub_bytes, sk


def _generate_fallback_kem_keypair(system_entropy: bytes = b"") -> Tuple[bytes, bytes]:
    """X25519 keypair via `cryptography`."""
    entropy = os.urandom(32)
    if system_entropy:
        entropy = hashlib.sha256(b"kem|" + system_entropy + entropy).digest()
    priv = x25519.X25519PrivateKey.from_private_bytes(entropy)
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    sk = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pub_bytes, sk


def gather_system_entropy() -> bytes:
    """Collect system identifiers mixed with 32 bytes of OS CSPRNG randomness."""
    parts: list[bytes] = []
    for getter in (
        lambda: platform.node().encode("utf-8", errors="replace"),
        lambda: str(uuid.getnode()).encode("ascii"),
        lambda: platform.processor().encode("utf-8", errors="replace"),
        lambda: platform.machine().encode("utf-8", errors="replace"),
        lambda: getpass.getuser().encode("utf-8", errors="replace"),
    ):
        try:
            parts.append(getter())
        except Exception:
            pass
    parts.append(os.urandom(32))
    return hashlib.sha256(b"|".join(parts)).digest()


def generate_keypair(
    sig_algorithm: str = SIG_ALG_PQC,
    force_fallback: bool = False,
    system_entropy: bool = False,
    mode: Optional[str] = None,
) -> Keypair:
    """Generate a dual signing + KEM keypair bundle.

    Defaults to `MODE_HYBRID` (X25519+ML-KEM-768 and Ed25519+ML-DSA-65) when a
    PQC backend is available, or `MODE_FALLBACK` (X25519 and Ed25519) with a
    clear stderr warning when unavailable.
    """
    if force_fallback or sig_algorithm == SIG_ALG_FALLBACK:
        target_mode = MODE_FALLBACK
    elif mode is not None:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode!r} (expected one of {VALID_MODES})")
        target_mode = mode
    else:
        target_mode = crypto_mode()

    if target_mode in (MODE_HYBRID, MODE_PQC) and not pqc_available():
        if mode in (MODE_HYBRID, MODE_PQC):
            raise RuntimeError(
                f"Requested mode {mode} requires ML-KEM-768/ML-DSA-65 support "
                "(cryptography with mlkem/mldsa or liboqs-python)."
            )
        print(
            "[WARNING] No PQC backend available; falling back to "
            f"{SIG_ALG_FALLBACK} + {KEM_ALG_FALLBACK} ({MODE_FALLBACK}).",
            file=sys.stderr,
        )
        target_mode = MODE_FALLBACK

    sys_ent = gather_system_entropy() if system_entropy else b""

    if target_mode == MODE_FALLBACK:
        pub, sk = _generate_fallback_signing_keypair(sys_ent)
        kem_pub, kem_sk = _generate_fallback_kem_keypair(sys_ent)
        return Keypair(
            algorithm=SIG_ALG_FALLBACK,
            mode=MODE_FALLBACK,
            public_key_b64=_b64e(pub),
            private_key_b64=_b64e(sk),
            created_at=_iso_now(),
            kem_algorithm=KEM_ALG_FALLBACK,
            kem_public_key_b64=_b64e(kem_pub),
            kem_private_key_b64=_b64e(kem_sk),
            pqc_backend=BACKEND_NONE,
        )

    pqc_pub, pqc_sk, backend = _generate_pqc_signing_keypair()
    pqc_kem_pub, pqc_kem_sk, _ = _generate_pqc_kem_keypair()

    if target_mode == MODE_PQC:
        return Keypair(
            algorithm=SIG_ALG_PQC,
            mode=MODE_PQC,
            public_key_b64=_b64e(pqc_pub),
            private_key_b64=_b64e(pqc_sk),
            created_at=_iso_now(),
            kem_algorithm=KEM_ALG_PQC,
            kem_public_key_b64=_b64e(pqc_kem_pub),
            kem_private_key_b64=_b64e(pqc_kem_sk),
            pqc_backend=backend,
        )

    # MODE_HYBRID: pair ML-DSA-65/ML-KEM-768 with Ed25519/X25519 companions.
    cl_pub, cl_sk = _generate_fallback_signing_keypair(sys_ent)
    cl_kem_pub, cl_kem_sk = _generate_fallback_kem_keypair(sys_ent)
    return Keypair(
        algorithm=SIG_ALG_HYBRID,
        mode=MODE_HYBRID,
        public_key_b64=_b64e(pqc_pub),
        private_key_b64=_b64e(pqc_sk),
        created_at=_iso_now(),
        kem_algorithm=KEM_ALG_HYBRID,
        kem_public_key_b64=_b64e(pqc_kem_pub),
        kem_private_key_b64=_b64e(pqc_kem_sk),
        classical_algorithm=SIG_ALG_FALLBACK,
        classical_public_key_b64=_b64e(cl_pub),
        classical_private_key_b64=_b64e(cl_sk),
        classical_kem_algorithm=KEM_ALG_FALLBACK,
        classical_kem_public_key_b64=_b64e(cl_kem_pub),
        classical_kem_private_key_b64=_b64e(cl_kem_sk),
        pqc_backend=backend,
    )


# ---------------------------------------------------------------------------
# Signing / verification (PQC, classical, hybrid — fail closed)
# ---------------------------------------------------------------------------
def _pqc_sign(private_key_bytes: bytes, data: bytes) -> bytes:
    # Native cryptography ML-DSA-65 seed is exactly 32 bytes.
    if _CRYPTO_PQC_AVAILABLE and len(private_key_bytes) == 32:
        priv = _crypto_mldsa.MLDSA65PrivateKey.from_seed_bytes(private_key_bytes)
        return priv.sign(data)
    if _LIBOQS_AVAILABLE:
        with oqs.Signature(SIG_ALG_PQC, secret_key=private_key_bytes) as sig:
            return sig.sign(data)
    raise RuntimeError(
        f"PQC signing ({SIG_ALG_PQC}) unavailable for provided key format "
        f"(len={len(private_key_bytes)}, backend={pqc_backend()}). "
        "Refusing to downgrade silently."
    )


def _pqc_verify(public_key_bytes: bytes, data: bytes, signature: bytes) -> bool:
    if _CRYPTO_PQC_AVAILABLE:
        try:
            pub = _crypto_mldsa.MLDSA65PublicKey.from_public_bytes(public_key_bytes)
            pub.verify(signature, data)
            return True
        except _CryptoInvalidSignature:
            return False
    if _LIBOQS_AVAILABLE:
        with oqs.Signature(SIG_ALG_PQC) as verifier:
            return bool(verifier.verify(data, signature, public_key_bytes))
    raise RuntimeError(
        f"PQC verification ({SIG_ALG_PQC}) unavailable. Refusing to downgrade silently."
    )


def _fallback_sign(private_key_bytes: bytes, data: bytes) -> bytes:
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(data)


def _fallback_verify(public_key_bytes: bytes, data: bytes, signature: bytes) -> bool:
    pub = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
    try:
        pub.verify(signature, data)
        return True
    except _CryptoInvalidSignature:
        return False


def sign_data(
    private_key_bytes: bytes,
    data: bytes,
    mode: str,
    classical_private_key_bytes: Optional[bytes] = None,
) -> bytes:
    if mode == MODE_PQC:
        return _pqc_sign(private_key_bytes, data)
    if mode == MODE_FALLBACK:
        return _fallback_sign(private_key_bytes, data)
    if mode == MODE_HYBRID:
        if classical_private_key_bytes is None:
            raise ValueError("MODE_HYBRID signing requires classical_private_key_bytes")
        pqc_sig = _pqc_sign(private_key_bytes, data)
        cl_sig = _fallback_sign(classical_private_key_bytes, data)
        return _canonical_json(
            {"classical": _b64e(cl_sig), "pqc": _b64e(pqc_sig), "v": 1}
        )
    raise ValueError(f"Unsupported crypto mode: {mode!r}")


def verify_signature(
    public_key_bytes: bytes,
    data: bytes,
    signature: bytes,
    mode: str,
    classical_public_key_bytes: Optional[bytes] = None,
) -> bool:
    if mode == MODE_PQC:
        return _pqc_verify(public_key_bytes, data, signature)
    if mode == MODE_FALLBACK:
        return _fallback_verify(public_key_bytes, data, signature)
    if mode == MODE_HYBRID:
        if classical_public_key_bytes is None:
            raise ValueError("MODE_HYBRID verification requires classical_public_key_bytes")
        try:
            env = json.loads(signature.decode("utf-8"))
            pqc_sig = _b64d(env["pqc"])
            cl_sig = _b64d(env["classical"])
        except Exception:
            return False
        pqc_ok = _pqc_verify(public_key_bytes, data, pqc_sig)
        cl_ok = _fallback_verify(classical_public_key_bytes, data, cl_sig)
        return bool(pqc_ok and cl_ok)
    raise ValueError(f"Unsupported crypto mode: {mode!r}")


# ---------------------------------------------------------------------------
# Key encapsulation (ML-KEM-768, X25519, and Hybrid X25519+ML-KEM-768)
# ---------------------------------------------------------------------------
def _pqc_encapsulate(public_key_bytes: bytes) -> Tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret) or raises RuntimeError."""
    if _CRYPTO_PQC_AVAILABLE:
        pub = _crypto_mlkem.MLKEM768PublicKey.from_public_bytes(public_key_bytes)
        # Note: cryptography's encapsulate() returns (shared_secret, ciphertext).
        ss, ct = pub.encapsulate()
        return ct, ss
    if _LIBOQS_AVAILABLE:
        with oqs.KeyEncapsulation(KEM_ALG_PQC) as kem:
            ct, ss = kem.encap_secret(public_key_bytes)
            return ct, ss
    raise RuntimeError(
        f"PQC encapsulation ({KEM_ALG_PQC}) unavailable. Refusing to downgrade silently."
    )


def _pqc_decapsulate(private_key_bytes: bytes, ciphertext: bytes) -> bytes:
    # Native cryptography ML-KEM-768 seed is 64 bytes.
    if _CRYPTO_PQC_AVAILABLE and len(private_key_bytes) == 64:
        priv = _crypto_mlkem.MLKEM768PrivateKey.from_seed_bytes(private_key_bytes)
        return priv.decapsulate(ciphertext)
    if _LIBOQS_AVAILABLE:
        with oqs.KeyEncapsulation(KEM_ALG_PQC, secret_key=private_key_bytes) as kem:
            return kem.decap_secret(ciphertext)
    raise RuntimeError(
        f"PQC decapsulation ({KEM_ALG_PQC}) unavailable for provided key format "
        f"(len={len(private_key_bytes)}, backend={pqc_backend()})."
    )


def _fallback_encapsulate(public_key_bytes: bytes) -> Tuple[bytes, bytes]:
    """X25519 DH encapsulation. Returns (ephemeral_public_key, raw_shared_secret)."""
    recipient_pub = x25519.X25519PublicKey.from_public_bytes(public_key_bytes)
    ephemeral_priv = x25519.X25519PrivateKey.generate()
    shared = ephemeral_priv.exchange(recipient_pub)
    ephemeral_pub = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return ephemeral_pub, shared


def _fallback_decapsulate(
    private_key_bytes: bytes, ephemeral_public_key_bytes: bytes
) -> bytes:
    recipient_priv = x25519.X25519PrivateKey.from_private_bytes(private_key_bytes)
    ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(ephemeral_public_key_bytes)
    return recipient_priv.exchange(ephemeral_pub)


# ---------------------------------------------------------------------------
# AES-256-GCM symmetric encryption + HKDF-SHA256 key derivation
# ---------------------------------------------------------------------------
def aes_gcm_encrypt(
    key: bytes, plaintext: bytes, aad: Optional[bytes] = None
) -> Tuple[bytes, bytes, bytes]:
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES key must be {AES_KEY_BYTES} bytes, got {len(key)}")
    aesgcm = AESGCM(key)
    nonce = os.urandom(AES_NONCE_BYTES)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ct_with_tag[:-AESGCM_TAG_BYTES], ct_with_tag[-AESGCM_TAG_BYTES:]


def aes_gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: Optional[bytes] = None,
) -> bytes:
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES key must be {AES_KEY_BYTES} bytes, got {len(key)}")
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, aad)


def _derive_aes_key(
    shared_secret: bytes,
    mode: str = MODE_FALLBACK,
    salt: Optional[bytes] = None,
    context_hash: Optional[bytes] = None,
) -> bytes:
    """Derive a 256-bit AES key via HKDF-SHA256 with salt and domain separation."""
    info = f"pqc-security-aes256gcm-v2:{mode}".encode("ascii")
    if context_hash:
        info += b":" + context_hash
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_BYTES,
        salt=salt,
        info=info,
    )
    return hkdf.derive(shared_secret)


def _package_aad(
    mode: str,
    kem_ciphertext_b64: Optional[str],
    ephemeral_public_key_b64: Optional[str],
    aad_version: int = LATEST_AAD_VERSION,
    salt_b64: Optional[str] = None,
    key_id: Optional[str] = None,
) -> bytes:
    """Canonical associated authenticated data binding package header fields."""
    if aad_version <= 1:
        return _canonical_json(
            {
                "aad_version": aad_version,
                "ephemeral_public_key_b64": ephemeral_public_key_b64,
                "kem_ciphertext_b64": kem_ciphertext_b64,
                "mode": mode,
            }
        )
    return _canonical_json(
        {
            "aad_version": aad_version,
            "ephemeral_public_key_b64": ephemeral_public_key_b64,
            "kem_ciphertext_b64": kem_ciphertext_b64,
            "key_id": key_id,
            "mode": mode,
            "salt_b64": salt_b64,
        }
    )


# ---------------------------------------------------------------------------
# Encrypted package (KEM + HKDF-SHA256 + AES-256-GCM + optional EtS signature)
# ---------------------------------------------------------------------------
@dataclass
class EncryptedPackage:
    mode: str
    kem_ciphertext_b64: Optional[str]
    ephemeral_public_key_b64: Optional[str]
    nonce_b64: str
    ciphertext_b64: str
    tag_b64: str
    aad_version: int = LATEST_AAD_VERSION
    salt_b64: Optional[str] = None
    key_id: Optional[str] = None
    signer_key_id: Optional[str] = None
    signer_mode: Optional[str] = None
    signer_algorithm: Optional[str] = None
    signer_public_key_b64: Optional[str] = None
    signer_classical_public_key_b64: Optional[str] = None
    signature_b64: Optional[str] = None

    def signing_payload(self) -> bytes:
        """Canonical bytes covered by the Encrypt-then-Sign package signature."""
        return _canonical_json(
            {
                "aad_version": self.aad_version,
                "ciphertext_b64": self.ciphertext_b64,
                "ephemeral_public_key_b64": self.ephemeral_public_key_b64,
                "kem_ciphertext_b64": self.kem_ciphertext_b64,
                "key_id": self.key_id,
                "mode": self.mode,
                "nonce_b64": self.nonce_b64,
                "salt_b64": self.salt_b64,
                "signer_algorithm": self.signer_algorithm,
                "signer_classical_public_key_b64": self.signer_classical_public_key_b64,
                "signer_key_id": self.signer_key_id,
                "signer_mode": self.signer_mode,
                "signer_public_key_b64": self.signer_public_key_b64,
                "tag_b64": self.tag_b64,
            }
        )

    def to_dict(self) -> Dict[str, Any]:
        fields = {
            "mode": self.mode,
            "kem_ciphertext_b64": self.kem_ciphertext_b64,
            "ephemeral_public_key_b64": self.ephemeral_public_key_b64,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "tag_b64": self.tag_b64,
            "aad_version": self.aad_version,
            "salt_b64": self.salt_b64,
            "key_id": self.key_id,
            "signer_key_id": self.signer_key_id,
            "signer_mode": self.signer_mode,
            "signer_algorithm": self.signer_algorithm,
            "signer_public_key_b64": self.signer_public_key_b64,
            "signer_classical_public_key_b64": self.signer_classical_public_key_b64,
            "signature_b64": self.signature_b64,
        }
        return {k: v for k, v in fields.items() if v is not None}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "EncryptedPackage":
        if not isinstance(d, dict):
            raise ValueError("Encrypted package JSON must be an object")
        return cls(
            mode=d["mode"],
            kem_ciphertext_b64=d.get("kem_ciphertext_b64"),
            ephemeral_public_key_b64=d.get("ephemeral_public_key_b64"),
            nonce_b64=d["nonce_b64"],
            ciphertext_b64=d["ciphertext_b64"],
            tag_b64=d["tag_b64"],
            aad_version=int(d.get("aad_version", 0)),
            salt_b64=d.get("salt_b64"),
            key_id=d.get("key_id"),
            signer_key_id=d.get("signer_key_id"),
            signer_mode=d.get("signer_mode"),
            signer_algorithm=d.get("signer_algorithm"),
            signer_public_key_b64=d.get("signer_public_key_b64"),
            signer_classical_public_key_b64=d.get("signer_classical_public_key_b64"),
            signature_b64=d.get("signature_b64"),
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, s: str) -> "EncryptedPackage":
        return cls.from_dict(json.loads(s))


def sign_encrypted_package(package: EncryptedPackage, signer: Keypair) -> EncryptedPackage:
    """Attach an Encrypt-then-Sign signature over the package header and ciphertext."""
    package.signer_key_id = signer.key_id
    package.signer_mode = signer.mode
    package.signer_algorithm = signer.algorithm
    package.signer_public_key_b64 = signer.public_key_b64
    package.signer_classical_public_key_b64 = signer.classical_public_key_b64
    sig = sign_data(
        signer.private_bytes(),
        package.signing_payload(),
        signer.mode,
        classical_private_key_bytes=signer.classical_private_bytes(),
    )
    package.signature_b64 = _b64e(sig)
    return package


def verify_encrypted_package_signature(
    package: EncryptedPackage,
    trusted_signer: Optional[Keypair] = None,
) -> bool:
    """Verify an EncryptedPackage's Encrypt-then-Sign signature.

    If `trusted_signer` is provided, requires the package to be signed by that
    exact key (matching mode, algorithm, and public key material).
    """
    if not package.signature_b64 or not package.signer_mode:
        return False
    try:
        signature = _b64d(package.signature_b64)
        if trusted_signer is not None:
            if package.signer_mode != trusted_signer.mode:
                return False
            if (
                package.signer_algorithm
                and package.signer_algorithm != trusted_signer.algorithm
            ):
                return False
            if (
                package.signer_key_id
                and package.signer_key_id != trusted_signer.key_id
            ):
                return False
            pub = trusted_signer.public_bytes()
            cl_pub = trusted_signer.classical_public_bytes()
        else:
            if not package.signer_public_key_b64:
                return False
            pub = _b64d(package.signer_public_key_b64)
            cl_pub = (
                _b64d(package.signer_classical_public_key_b64)
                if package.signer_classical_public_key_b64
                else None
            )
        return verify_signature(
            pub,
            package.signing_payload(),
            signature,
            package.signer_mode,
            classical_public_key_bytes=cl_pub,
        )
    except Exception:
        return False


def encrypt_for_recipient(
    plaintext: bytes,
    recipient_public_key_bytes: bytes,
    mode: Optional[str] = None,
    recipient_classical_kem_public_key_bytes: Optional[bytes] = None,
    recipient_key_id: Optional[str] = None,
    signer: Optional[Keypair] = None,
) -> EncryptedPackage:
    """Encrypt `plaintext` using ML-KEM-768, X25519, or Hybrid X25519+ML-KEM-768.

    Derives the AES-256-GCM key via HKDF-SHA256 with a random 32-byte salt and
    binds package header fields as AAD (and in HKDF `info`). Fails closed if
    the requested mode is unavailable.
    """
    if mode is None:
        mode = crypto_mode()

    kem_ct_b64: Optional[str] = None
    ephemeral_pub_b64: Optional[str] = None

    if mode == MODE_PQC:
        kem_ct, shared_secret = _pqc_encapsulate(recipient_public_key_bytes)
        kem_ct_b64 = _b64e(kem_ct)
    elif mode == MODE_FALLBACK:
        ephemeral_pub, shared_secret = _fallback_encapsulate(recipient_public_key_bytes)
        ephemeral_pub_b64 = _b64e(ephemeral_pub)
    elif mode == MODE_HYBRID:
        if recipient_classical_kem_public_key_bytes is None:
            raise ValueError(
                "MODE_HYBRID encryption requires recipient_classical_kem_public_key_bytes"
            )
        kem_ct, pq_ss = _pqc_encapsulate(recipient_public_key_bytes)
        ephemeral_pub, cl_ss = _fallback_encapsulate(
            recipient_classical_kem_public_key_bytes
        )
        kem_ct_b64 = _b64e(kem_ct)
        ephemeral_pub_b64 = _b64e(ephemeral_pub)
        # Hybrid combiner: concatenate both independent shared secrets into HKDF.
        shared_secret = pq_ss + cl_ss
    else:
        raise ValueError(f"Unsupported crypto mode: {mode!r}")

    salt = os.urandom(HKDF_SALT_BYTES)
    salt_b64 = _b64e(salt)
    aad = _package_aad(
        mode,
        kem_ct_b64,
        ephemeral_pub_b64,
        aad_version=LATEST_AAD_VERSION,
        salt_b64=salt_b64,
        key_id=recipient_key_id,
    )
    context_hash = hashlib.sha256(aad).digest()
    aes_key = _derive_aes_key(shared_secret, mode=mode, salt=salt, context_hash=context_hash)
    nonce, ciphertext, tag = aes_gcm_encrypt(aes_key, plaintext, aad=aad)

    pkg = EncryptedPackage(
        mode=mode,
        kem_ciphertext_b64=kem_ct_b64,
        ephemeral_public_key_b64=ephemeral_pub_b64,
        nonce_b64=_b64e(nonce),
        ciphertext_b64=_b64e(ciphertext),
        tag_b64=_b64e(tag),
        aad_version=LATEST_AAD_VERSION,
        salt_b64=salt_b64,
        key_id=recipient_key_id,
    )
    if signer is not None:
        sign_encrypted_package(pkg, signer)
    return pkg


def encrypt_for_keypair(
    plaintext: bytes,
    recipient: Keypair,
    signer: Optional[Keypair] = None,
) -> EncryptedPackage:
    """Convenience wrapper: encrypt for a recipient Keypair/public bundle."""
    return encrypt_for_recipient(
        plaintext,
        recipient.kem_public_bytes(),
        mode=recipient.mode,
        recipient_classical_kem_public_key_bytes=recipient.classical_kem_public_bytes(),
        recipient_key_id=recipient.key_id,
        signer=signer,
    )


def decrypt_for_recipient(
    package: EncryptedPackage,
    recipient_private_key_bytes: bytes,
    recipient_classical_kem_private_key_bytes: Optional[bytes] = None,
) -> bytes:
    """Decrypt an EncryptedPackage. Backward compatible with aad_version 0/1/2."""
    mode = package.mode

    if mode == MODE_PQC:
        if package.kem_ciphertext_b64 is None:
            raise ValueError("PQC package missing KEM ciphertext")
        shared_secret = _pqc_decapsulate(
            recipient_private_key_bytes,
            _b64d(package.kem_ciphertext_b64),
        )
    elif mode == MODE_FALLBACK:
        if package.ephemeral_public_key_b64 is None:
            raise ValueError("Fallback package missing ephemeral public key")
        shared_secret = _fallback_decapsulate(
            recipient_private_key_bytes,
            _b64d(package.ephemeral_public_key_b64),
        )
    elif mode == MODE_HYBRID:
        if package.kem_ciphertext_b64 is None or package.ephemeral_public_key_b64 is None:
            raise ValueError("Hybrid package missing KEM ciphertext or ephemeral public key")
        if recipient_classical_kem_private_key_bytes is None:
            raise ValueError(
                "MODE_HYBRID decryption requires recipient_classical_kem_private_key_bytes"
            )
        pq_ss = _pqc_decapsulate(
            recipient_private_key_bytes,
            _b64d(package.kem_ciphertext_b64),
        )
        cl_ss = _fallback_decapsulate(
            recipient_classical_kem_private_key_bytes,
            _b64d(package.ephemeral_public_key_b64),
        )
        shared_secret = pq_ss + cl_ss
    else:
        raise ValueError(f"Unsupported crypto mode: {mode!r}")

    aad: Optional[bytes] = None
    salt: Optional[bytes] = None
    context_hash: Optional[bytes] = None

    if package.aad_version >= 2:
        if not package.salt_b64:
            raise ValueError("Encrypted package v2 missing HKDF salt_b64")
        salt = _b64d(package.salt_b64)
        aad = _package_aad(
            mode,
            package.kem_ciphertext_b64,
            package.ephemeral_public_key_b64,
            aad_version=package.aad_version,
            salt_b64=package.salt_b64,
            key_id=package.key_id,
        )
        context_hash = hashlib.sha256(aad).digest()
        aes_key = _derive_aes_key(
            shared_secret, mode=mode, salt=salt, context_hash=context_hash
        )
    elif package.aad_version == 1:
        aad = _package_aad(
            mode,
            package.kem_ciphertext_b64,
            package.ephemeral_public_key_b64,
            aad_version=1,
        )
        # v1 used info="pqc-security-aes256gcm-v1:{mode}" with salt=None.
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=AES_KEY_BYTES,
            salt=None,
            info=f"pqc-security-aes256gcm-v1:{mode}".encode("ascii"),
        ).derive(shared_secret)
    else:
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=AES_KEY_BYTES,
            salt=None,
            info=f"pqc-security-aes256gcm-v1:{mode}".encode("ascii"),
        ).derive(shared_secret)

    nonce = _b64d(package.nonce_b64)
    ciphertext = _b64d(package.ciphertext_b64)
    tag = _b64d(package.tag_b64)
    return aes_gcm_decrypt(aes_key, nonce, ciphertext, tag, aad=aad)


def decrypt_with_keypair(package: EncryptedPackage, recipient: Keypair) -> bytes:
    """Convenience wrapper: decrypt using a recipient Keypair."""
    if package.key_id and recipient.key_id and package.key_id != recipient.key_id:
        raise ValueError(
            f"Recipient key_id mismatch: package expects {package.key_id}, "
            f"got {recipient.key_id}"
        )
    return decrypt_for_recipient(
        package,
        recipient.kem_private_bytes(),
        recipient_classical_kem_private_key_bytes=recipient.classical_kem_private_bytes(),
    )


# ---------------------------------------------------------------------------
# File hashing and manifest
# ---------------------------------------------------------------------------
def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(
    folder: Path,
    exclude_path: Optional[Path] = None,
    reject_symlinks: bool = True,
) -> Dict[str, str]:
    """Recursively hash every file in `folder`, returning {relative_path: sha256_hex}."""
    folder = folder.resolve()
    excluded_resolved = exclude_path.resolve() if exclude_path is not None else None
    manifest: Dict[str, str] = {}
    for root, dirs, files in os.walk(folder, followlinks=False):
        if reject_symlinks:
            for dname in dirs:
                dpath = Path(root) / dname
                if dpath.is_symlink():
                    raise ValueError(f"Symlink directory not allowed in artifact: {dpath}")
        for name in files:
            full = Path(root) / name
            if full.is_symlink():
                if reject_symlinks:
                    raise ValueError(f"Symlink file not allowed in artifact: {full}")
                continue
            resolved = full.resolve()
            if excluded_resolved is not None and resolved == excluded_resolved:
                continue
            rel = full.relative_to(folder).as_posix()
            manifest[rel] = hash_file(full)
    return dict(sorted(manifest.items()))


# ---------------------------------------------------------------------------
# Artifact signing / verification
# ---------------------------------------------------------------------------
def sign_folder(
    folder: str | Path,
    keypair_path: str | Path,
    output_sig: Optional[str | Path] = None,
    passphrase: Optional[str] = None,
) -> Path:
    """Sign every file in `folder` and write a `.sig` manifest."""
    folder = Path(folder).resolve()
    if not folder.is_dir():
        raise NotADirectoryError(f"Not a directory: {folder}")

    output = Path(output_sig) if output_sig else folder / (folder.name + SIG_FILE_EXTENSION)
    keypair = Keypair.load(keypair_path, passphrase=passphrase)
    manifest = build_manifest(folder, exclude_path=output)
    manifest_bytes = _canonical_json(manifest)
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    signature = sign_data(
        keypair.private_bytes(),
        manifest_bytes,
        keypair.mode,
        classical_private_key_bytes=keypair.classical_private_bytes(),
    )

    sig_data: Dict[str, Any] = {
        "key_id": keypair.key_id,
        "algorithm": keypair.algorithm,
        "mode": keypair.mode,
        "public_key_b64": keypair.public_key_b64,
        "manifest_hash": manifest_hash,
        "manifest": manifest,
        "signature_b64": _b64e(signature),
        "created_at": _iso_now(),
    }
    if keypair.classical_public_key_b64:
        sig_data["classical_public_key_b64"] = keypair.classical_public_key_b64

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(sig_data, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Signed {len(manifest)} file(s) [{keypair.mode}, key_id={keypair.key_id}] -> {output}")
    return output


def verify_folder(
    folder: str | Path,
    sig_path: str | Path,
    public_key_path: Optional[str | Path] = None,
) -> bool:
    """Verify an artifact folder against a `.sig` manifest."""
    folder = Path(folder).resolve()
    sig = Path(sig_path)

    if not folder.is_dir():
        print(f"[TAMPERED] Artifact folder not found: {folder}")
        return False
    if not sig.exists():
        print(f"[TAMPERED] Signature file not found: {sig}")
        return False

    try:
        sig_data = json.loads(sig.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[TAMPERED] Signature file is not valid JSON: {e}")
        return False

    if not isinstance(sig_data, dict):
        print("[TAMPERED] Signature file JSON must be an object")
        return False

    mode = sig_data.get("mode")
    if mode not in VALID_MODES:
        print(f"[TAMPERED] Unsupported or missing mode in signature file: {mode!r}")
        return False

    manifest = sig_data.get("manifest")
    if not isinstance(manifest, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in manifest.items()
    ):
        print("[TAMPERED] Signature file has invalid manifest format")
        return False

    signature_b64 = sig_data.get("signature_b64")
    if not signature_b64:
        print("[TAMPERED] Signature file missing signature_b64")
        return False
    try:
        signature = _b64d(signature_b64)
    except ValueError as e:
        print(f"[TAMPERED] Invalid signature encoding: {e}")
        return False

    try:
        current = build_manifest(folder, exclude_path=sig)
    except Exception as e:
        print(f"[TAMPERED] Failed to scan artifact folder: {e}")
        return False

    if set(current.keys()) != set(manifest.keys()):
        print("[TAMPERED] File set mismatch between manifest and disk")
        only_disk = sorted(set(current.keys()) - set(manifest.keys()))
        only_manifest = sorted(set(manifest.keys()) - set(current.keys()))
        if only_disk:
            print(f"  Extra files on disk: {only_disk}")
        if only_manifest:
            print(f"  Missing files from disk: {only_manifest}")
        return False

    mismatches = [rel for rel, expected in manifest.items() if current.get(rel) != expected]
    if mismatches:
        print("[TAMPERED] Hash mismatch for file(s):")
        for m in mismatches:
            print(f"  {m}")
        return False

    current_manifest_bytes = _canonical_json(manifest)
    current_hash = hashlib.sha256(current_manifest_bytes).hexdigest()
    stored_hash = sig_data.get("manifest_hash")
    if not stored_hash:
        print("[TAMPERED] Signature file missing manifest_hash")
        return False
    if stored_hash != current_hash:
        print("[TAMPERED] Manifest hash mismatch (manifest may have been edited)")
        return False

    public_key_b64 = sig_data.get("public_key_b64")
    classical_pub_b64 = sig_data.get("classical_public_key_b64")
    if public_key_path:
        try:
            kp = Keypair.load(public_key_path)
            if kp.mode != mode:
                print(
                    f"[TAMPERED] Key mode mismatch: signature={mode}, public key={kp.mode}"
                )
                return False
            sig_alg = sig_data.get("algorithm")
            if sig_alg and kp.algorithm != sig_alg:
                print(
                    f"[TAMPERED] Algorithm mismatch: signature={sig_alg}, public key={kp.algorithm}"
                )
                return False
            if sig_data.get("key_id") and kp.key_id != sig_data["key_id"]:
                print(
                    f"[TAMPERED] Key ID mismatch: signature={sig_data['key_id']}, public key={kp.key_id}"
                )
                return False
            public_key_b64 = kp.public_key_b64
            classical_pub_b64 = kp.classical_public_key_b64
        except Exception as e:
            print(f"[TAMPERED] Could not load public key: {e}")
            return False
    else:
        print(
            "[WARNING] No --pub provided: using embedded public key from .sig file. "
            "Use --pub with a separately stored public key for strong verification."
        )

    if not public_key_b64:
        print("[TAMPERED] No public key available for verification")
        return False

    try:
        pub_bytes = _b64d(public_key_b64)
        cl_pub_bytes = _b64d(classical_pub_b64) if classical_pub_b64 else None
        ok = verify_signature(
            pub_bytes,
            current_manifest_bytes,
            signature,
            mode,
            classical_public_key_bytes=cl_pub_bytes,
        )
    except Exception as e:
        print(f"[TAMPERED] Signature verification error: {e}")
        return False

    if not ok:
        print("[TAMPERED] Signature verification failed")
        return False

    print(f"[VALID] All {len(manifest)} file(s) verified. Signature OK ({mode}).")
    return True


def verify_artifact_or_exit(
    folder: str | Path,
    sig_path: str | Path,
    public_key_path: Optional[str | Path] = None,
) -> None:
    """Verify an artifact folder; exit(1) with message if tampering detected."""
    if not verify_folder(folder, sig_path, public_key_path):
        print("[ABORT] Artifact verification failed. Refusing to execute.", file=sys.stderr)
        sys.exit(1)
    print("[OK] Artifact integrity confirmed. Proceeding with execution.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _cmd_status(_args: argparse.Namespace) -> int:
    backend = pqc_backend()
    print(f"PQC backend : {backend}")
    print(f"Default mode: {crypto_mode()}")
    print(f"Native cryptography ML-KEM/ML-DSA: {'yes' if _CRYPTO_PQC_AVAILABLE else 'no'}")
    print(f"liboqs-python ML-KEM/ML-DSA      : {'yes' if _LIBOQS_AVAILABLE else 'no'}")
    if backend != BACKEND_NONE:
        print(f"Hybrid suites: {KEM_ALG_HYBRID} (KEM) | {SIG_ALG_HYBRID} (Sig)")
    else:
        print(f"Fallback     : {KEM_ALG_FALLBACK} (KEM) | {SIG_ALG_FALLBACK} (Sig)")
    print("At-rest key encryption: Scrypt (N=32768, r=8, p=1) + AES-256-GCM")
    return 0


def _cmd_generate_keypair(args: argparse.Namespace) -> int:
    mode_arg: Optional[str] = None
    if args.mode == "hybrid":
        mode_arg = MODE_HYBRID
    elif args.mode == "pqc":
        mode_arg = MODE_PQC
    elif args.mode == "fallback":
        mode_arg = MODE_FALLBACK

    passphrase = _resolve_passphrase(
        passphrase_env=args.passphrase_env,
        prompt_encrypt=args.encrypt_key,
    )
    kp = generate_keypair(
        sig_algorithm=args.sig_alg,
        force_fallback=args.fallback,
        system_entropy=args.system_entropy,
        mode=mode_arg,
    )
    out = Path(args.out) if args.out else Path(f"keypair_{kp.mode.lower()}_{kp.key_id}.json")
    kp.save(out, passphrase=passphrase)
    if args.pub_out:
        kp.save_public(args.pub_out)
    print(
        f"key_id={kp.key_id} | mode={kp.mode} | backend={kp.pqc_backend} "
        f"| sig={kp.algorithm} | kem={kp.kem_algorithm}"
    )
    return 0


def _cmd_export_public(args: argparse.Namespace) -> int:
    passphrase = _resolve_passphrase(
        passphrase_env=args.passphrase_env,
        prompt_decrypt=is_encrypted_keypair_file(args.key) and not args.passphrase_env,
    )
    kp = Keypair.load(args.key, passphrase=passphrase)
    kp.save_public(args.out)
    return 0


def _cmd_sign_folder(args: argparse.Namespace) -> int:
    passphrase = _resolve_passphrase(
        passphrase_env=args.passphrase_env,
        prompt_decrypt=is_encrypted_keypair_file(args.key) and not args.passphrase_env,
    )
    sign_folder(args.folder, args.key, args.out, passphrase=passphrase)
    return 0


def _cmd_verify_folder(args: argparse.Namespace) -> int:
    return 0 if verify_folder(args.folder, args.sig, args.pub) else 1


def _cmd_verify_or_exit(args: argparse.Namespace) -> int:
    verify_artifact_or_exit(args.folder, args.sig, args.pub)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Post-Quantum & Hybrid Cryptography Core CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show active PQC backend and supported suites")
    p_status.set_defaults(func=_cmd_status)

    p_gen = sub.add_parser(
        "generate-keypair", help="Generate a dual signing + KEM keypair bundle"
    )
    p_gen.add_argument("--out", default=None, help="Output keypair JSON path")
    p_gen.add_argument(
        "--pub-out", default=None, help="Optional path to also write public-only JSON bundle"
    )
    p_gen.add_argument(
        "--mode",
        default="auto",
        choices=["auto", "hybrid", "pqc", "fallback"],
        help="Keypair mode (default: auto -> hybrid when PQC backend available)",
    )
    p_gen.add_argument("--sig-alg", default=SIG_ALG_PQC, choices=[SIG_ALG_PQC, SIG_ALG_FALLBACK])
    p_gen.add_argument(
        "--fallback", action="store_true", help="Force classical fallback even if PQC is available"
    )
    p_gen.add_argument(
        "--system-entropy",
        action="store_true",
        help="Mix system-specific identifiers with OS CSPRNG entropy",
    )
    p_gen.add_argument(
        "--encrypt-key",
        action="store_true",
        help="Prompt for a passphrase to encrypt private keys at rest (Scrypt + AES-256-GCM)",
    )
    p_gen.add_argument(
        "--passphrase-env",
        default=None,
        help="Read key encryption passphrase from this environment variable",
    )
    p_gen.set_defaults(func=_cmd_generate_keypair)

    p_pub = sub.add_parser(
        "export-public", help="Export a public-key-only JSON bundle (no private keys)"
    )
    p_pub.add_argument("--key", required=True, help="Source keypair JSON path")
    p_pub.add_argument("--out", required=True, help="Output public-only JSON path")
    p_pub.add_argument("--passphrase-env", default=None, help="Env var holding key passphrase")
    p_pub.set_defaults(func=_cmd_export_public)

    p_sign = sub.add_parser("sign-folder", help="Sign a folder/build artifact")
    p_sign.add_argument("folder", help="Folder to sign")
    p_sign.add_argument("--key", required=True, help="Keypair JSON path")
    p_sign.add_argument("--out", default=None, help="Output .sig path (default: <folder>.sig)")
    p_sign.add_argument("--passphrase-env", default=None, help="Env var holding key passphrase")
    p_sign.set_defaults(func=_cmd_sign_folder)

    p_verify = sub.add_parser("verify-folder", help="Verify a folder against a .sig manifest")
    p_verify.add_argument("folder", help="Folder to verify")
    p_verify.add_argument("--sig", required=True, help="Signature .sig path")
    p_verify.add_argument("--pub", default=None, help="Public key JSON path (recommended)")
    p_verify.set_defaults(func=_cmd_verify_folder)

    p_exit = sub.add_parser(
        "verify-or-exit", help="Verify and exit non-zero if tampered (startup gate)"
    )
    p_exit.add_argument("folder", help="Folder to verify")
    p_exit.add_argument("--sig", required=True, help="Signature .sig path")
    p_exit.add_argument("--pub", default=None, help="Public key JSON path (recommended)")
    p_exit.set_defaults(func=_cmd_verify_or_exit)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
