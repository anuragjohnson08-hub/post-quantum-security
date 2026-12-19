#!/usr/bin/env python3
"""
crypto_core.py - Post-Quantum Cryptography Core
================================================

Part of: Post-Quantum Security & Anti-Tamper System

Implemented primitives
----------------------
- Key Encapsulation: ML-KEM-768 (FIPS 203) via liboqs-python (Open Quantum Safe).
  Falls back to X25519 DH (via `cryptography`) when liboqs C-binaries are absent.
- Digital Signatures: ML-DSA-65 (FIPS 204) via liboqs-python.
  Falls back to Ed25519 (via `cryptography`) when liboqs is absent.
- Symmetric Encryption: AES-256-GCM keyed by the ML-KEM / X25519 shared secret.

CLI
---
  python crypto_core.py generate-keypair [--out keypair.json] [--sig-alg ML-DSA-65] [--system-entropy]
  python crypto_core.py sign-folder <folder> --key keypair.json [--out artifact.sig]
  python crypto_core.py verify-folder <folder> --sig artifact.sig [--pub public.json]
  python crypto_core.py verify-or-exit <folder> --sig artifact.sig [--pub public.json]

Security model
--------------
* No custom encryption math is invented. All PQC primitives come from liboqs-python.
  All classical fallbacks come from the `cryptography` package (X25519, Ed25519, AES-GCM).
* Keys generated here are written to disk as plaintext JSON. This is acceptable for
  dev-machine testing only. Production deployments must store private keys in hardware
  (TPM / FIDO2 / HSM) and never export them to disk.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import platform
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Optional PQC backend (liboqs-python / Open Quantum Safe)
# ---------------------------------------------------------------------------
try:
    import oqs  # type: ignore
    _LIBOQS_AVAILABLE = True
except Exception:  # pragma: no cover - depends on C binaries / wheels
    oqs = None  # type: ignore
    _LIBOQS_AVAILABLE = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
KEM_ALG_PQC = "ML-KEM-768"      # FIPS 203
SIG_ALG_PQC = "ML-DSA-65"       # FIPS 204
KEM_ALG_FALLBACK = "X25519"
SIG_ALG_FALLBACK = "Ed25519"

AES_KEY_BYTES = 32
AES_NONCE_BYTES = 12
AESGCM_TAG_BYTES = 16

MODE_PQC = "PQC"
MODE_FALLBACK = "FALLBACK_CLASSICAL"

SIG_FILE_EXTENSION = ".sig"

DEV_WARNING = (
    "WARNING: Private keys are stored as plaintext on disk. "
    "This is for development only. In production, store private keys in "
    "hardware (TPM / FIDO2 / HSM) and never export them to disk."
)


# ---------------------------------------------------------------------------
# Mode detection
# ---------------------------------------------------------------------------
def crypto_mode() -> str:
    """Return MODE_PQC if liboqs-python is importable, else MODE_FALLBACK."""
    return MODE_PQC if _LIBOQS_AVAILABLE else MODE_FALLBACK


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------
def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Keypair container
# ---------------------------------------------------------------------------
@dataclass
class Keypair:
    algorithm: str
    mode: str
    public_key_b64: str
    private_key_b64: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "mode": self.mode,
            "public_key_b64": self.public_key_b64,
            "private_key_b64": self.private_key_b64,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Keypair":
        return cls(
            algorithm=d["algorithm"],
            mode=d["mode"],
            public_key_b64=d["public_key_b64"],
            private_key_b64=d["private_key_b64"],
            created_at=d.get("created_at", _iso_now()),
        )

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        print(DEV_WARNING)
        print(f"Keypair written to: {path.resolve()}")

    @classmethod
    def load(cls, path: str | Path) -> "Keypair":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Keypair file not found: {path}")
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def public_bytes(self) -> bytes:
        return _b64d(self.public_key_b64)

    def private_bytes(self) -> bytes:
        return _b64d(self.private_key_b64)


# ---------------------------------------------------------------------------
# Keypair generation
# ---------------------------------------------------------------------------
def _generate_pqc_signing_keypair() -> Optional[Tuple[bytes, bytes]]:
    """ML-DSA-65 keypair via liboqs-python. Returns None if unavailable."""
    if not _LIBOQS_AVAILABLE:
        return None
    try:
        sig = oqs.Signature(SIG_ALG_PQC)
        pub = sig.generate_keypair()
        sk = sig.export_secret_key()
        return pub, sk
    except Exception:
        return None


def _generate_fallback_signing_keypair(system_entropy: bytes = b"") -> Tuple[bytes, bytes]:
    """Ed25519 keypair via `cryptography`.

    If `system_entropy` is provided, it is mixed with CSPRNG randomness before
    key derivation so the resulting key incorporates machine-specific data.
    """
    entropy = os.urandom(32)
    if system_entropy:
        entropy = hashlib.sha256(system_entropy + entropy).digest()
    # Derive the Ed25519 private key from the entropy mix.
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


def gather_system_entropy() -> bytes:
    """Collect system-specific identifiers and return a hashed entropy mix-in.

    System entropy is always combined with CSPRNG randomness (os.urandom) so
    that machine-specific data supplements — never weakens — cryptographic
    randomness.
    """
    parts: list[bytes] = []
    try:
        parts.append(platform.node().encode("utf-8", errors="replace"))
    except Exception:
        pass
    try:
        parts.append(str(uuid.getnode()).encode("ascii"))
    except Exception:
        pass
    try:
        parts.append(platform.processor().encode("utf-8", errors="replace"))
    except Exception:
        pass
    try:
        parts.append(platform.machine().encode("utf-8", errors="replace"))
    except Exception:
        pass
    try:
        parts.append(getpass.getuser().encode("utf-8", errors="replace"))
    except Exception:
        pass
    # Always include CSPRNG bytes so we never weaken randomness.
    parts.append(os.urandom(32))
    return hashlib.sha256(b"|".join(parts)).digest()


def generate_keypair(
    sig_algorithm: str = SIG_ALG_PQC,
    force_fallback: bool = False,
    system_entropy: bool = False,
) -> Keypair:
    """Generate a signing keypair.

    Parameters
    ----------
    sig_algorithm : str
        SIG_ALG_PQC or SIG_ALG_FALLBACK. If PQC is requested but liboqs is
        missing, the function silently falls back to Ed25519.
    force_fallback : bool
        If True, skip liboqs and use Ed25519 even when available.
    system_entropy : bool
        If True, mix system-specific identifiers (hostname, MAC, processor,
        user) into the key generation entropy. The key remains cryptographically
        strong because system data is combined with CSPRNG randomness.
    """
    mode = MODE_FALLBACK if force_fallback else crypto_mode()

    sys_ent = gather_system_entropy() if system_entropy else b""

    if sig_algorithm == SIG_ALG_FALLBACK or force_fallback:
        mode = MODE_FALLBACK
        algorithm = SIG_ALG_FALLBACK
        pub, sk = _generate_fallback_signing_keypair(sys_ent)
    elif mode == MODE_PQC:
        result = _generate_pqc_signing_keypair()
        if result is None:
            mode = MODE_FALLBACK
            algorithm = SIG_ALG_FALLBACK
            pub, sk = _generate_fallback_signing_keypair(sys_ent)
        else:
            algorithm = SIG_ALG_PQC
            pub, sk = result
    else:
        mode = MODE_FALLBACK
        algorithm = SIG_ALG_FALLBACK
        pub, sk = _generate_fallback_signing_keypair(sys_ent)

    return Keypair(
        algorithm=algorithm,
        mode=mode,
        public_key_b64=_b64e(pub),
        private_key_b64=_b64e(sk),
        created_at=_iso_now(),
    )


# ---------------------------------------------------------------------------
# Signing / verification
# ---------------------------------------------------------------------------
def _pqc_sign(private_key_bytes: bytes, data: bytes) -> Optional[bytes]:
    if not _LIBOQS_AVAILABLE:
        return None
    try:
        _sk = private_key_bytes
        sig = oqs.Signature(SIG_ALG_PQC, secret_key=_sk)
        return sig.sign(data)
    except Exception:
        return None


def _fallback_sign(private_key_bytes: bytes, data: bytes) -> bytes:
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(data)


def sign_data(private_key_bytes: bytes, data: bytes, mode: str) -> bytes:
    if mode == MODE_PQC:
        result = _pqc_sign(private_key_bytes, data)
        if result is not None:
            return result
    return _fallback_sign(private_key_bytes, data)


def _pqc_verify(
    public_key_bytes: bytes, data: bytes, signature: bytes
) -> Optional[bool]:
    if not _LIBOQS_AVAILABLE:
        return None
    try:
        verifier = oqs.Signature(SIG_ALG_PQC)
        return verifier.verify(data, signature, public_key_bytes)
    except Exception:
        return None


def _fallback_verify(
    public_key_bytes: bytes, data: bytes, signature: bytes
) -> bool:
    pub = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
    try:
        pub.verify(signature, data)
        return True
    except _CryptoInvalidSignature:
        return False


def verify_signature(
    public_key_bytes: bytes, data: bytes, signature: bytes, mode: str
) -> bool:
    if mode == MODE_PQC:
        result = _pqc_verify(public_key_bytes, data, signature)
        if result is not None:
            return result
    return _fallback_verify(public_key_bytes, data, signature)


# ---------------------------------------------------------------------------
# Key encapsulation (ML-KEM-768 with X25519 fallback)
# ---------------------------------------------------------------------------
def _pqc_encapsulate(public_key_bytes: bytes) -> Optional[Tuple[bytes, bytes]]:
    """Returns (ciphertext, shared_secret) or None if liboqs unavailable."""
    if not _LIBOQS_AVAILABLE:
        return None
    try:
        kem = oqs.KeyEncapsulation(KEM_ALG_PQC)
        ct, ss = kem.encapsulate(public_key_bytes)
        return ct, ss
    except Exception:
        return None


def _fallback_encapsulate(public_key_bytes: bytes) -> Tuple[bytes, bytes]:
    """X25519 DH-based KEM-like encapsulation.

    Returns (ephemeral_public_key, derived_shared_secret).
    The caller must send the ephemeral public key to the recipient.
    """
    recipient_pub = x25519.X25519PublicKey.from_public_bytes(public_key_bytes)
    ephemeral_priv = x25519.X25519PrivateKey.generate()
    shared = ephemeral_priv.exchange(recipient_pub)
    # Key separation: hash the DH output to derive a symmetric key.
    derived = hashlib.sha256(shared).digest()
    ephemeral_pub = ephemeral_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return ephemeral_pub, derived


def _pqc_decapsulate(private_key_bytes: bytes, ciphertext: bytes) -> Optional[bytes]:
    if not _LIBOQS_AVAILABLE:
        return None
    try:
        _sk = private_key_bytes
        kem = oqs.KeyEncapsulation(KEM_ALG_PQC, secret_key=_sk)
        return kem.decapsulate(ciphertext)
    except Exception:
        return None


def _fallback_decapsulate(
    private_key_bytes: bytes, ephemeral_public_key_bytes: bytes
) -> bytes:
    recipient_priv = x25519.X25519PrivateKey.from_private_bytes(private_key_bytes)
    ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(
        ephemeral_public_key_bytes
    )
    shared = recipient_priv.exchange(ephemeral_pub)
    return hashlib.sha256(shared).digest()


# ---------------------------------------------------------------------------
# AES-256-GCM symmetric encryption
# ---------------------------------------------------------------------------
def aes_gcm_encrypt(
    key: bytes, plaintext: bytes, aad: Optional[bytes] = None
) -> Tuple[bytes, bytes, bytes]:
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES key must be {AES_KEY_BYTES} bytes, got {len(key)}")
    aesgcm = AESGCM(key)
    nonce = os.urandom(AES_NONCE_BYTES)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, aad)
    ciphertext = ct_with_tag[:-AESGCM_TAG_BYTES]
    tag = ct_with_tag[-AESGCM_TAG_BYTES:]
    return nonce, ciphertext, tag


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
    ct_with_tag = ciphertext + tag
    return aesgcm.decrypt(nonce, ct_with_tag, aad)


def _derive_aes_key(shared_secret: bytes) -> bytes:
    if len(shared_secret) == AES_KEY_BYTES:
        return shared_secret
    return hashlib.sha256(shared_secret).digest()[:AES_KEY_BYTES]


# ---------------------------------------------------------------------------
# Encrypted package (KEM + AES-GCM)
# ---------------------------------------------------------------------------
@dataclass
class EncryptedPackage:
    mode: str
    kem_ciphertext_b64: Optional[str]
    ephemeral_public_key_b64: Optional[str]
    nonce_b64: str
    ciphertext_b64: str
    tag_b64: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "kem_ciphertext_b64": self.kem_ciphertext_b64,
            "ephemeral_public_key_b64": self.ephemeral_public_key_b64,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "tag_b64": self.tag_b64,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "EncryptedPackage":
        return cls(
            mode=d["mode"],
            kem_ciphertext_b64=d.get("kem_ciphertext_b64"),
            ephemeral_public_key_b64=d.get("ephemeral_public_key_b64"),
            nonce_b64=d["nonce_b64"],
            ciphertext_b64=d["ciphertext_b64"],
            tag_b64=d["tag_b64"],
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, s: str) -> "EncryptedPackage":
        return cls.from_dict(json.loads(s))


def encrypt_for_recipient(
    plaintext: bytes,
    recipient_public_key_bytes: bytes,
    mode: Optional[str] = None,
) -> EncryptedPackage:
    """Encrypt `plaintext` so only the holder of `recipient_private_key` can read it.

    Uses ML-KEM-768 (or X25519 fallback) to establish a shared secret, then
    AES-256-GCM to encrypt the payload.
    """
    if mode is None:
        mode = crypto_mode()

    kem_ct_b64: Optional[str] = None
    ephemeral_pub_b64: Optional[str] = None
    shared_secret: bytes

    if mode == MODE_PQC:
        result = _pqc_encapsulate(recipient_public_key_bytes)
        if result is not None:
            kem_ct, shared_secret = result
            kem_ct_b64 = _b64e(kem_ct)
        else:
            mode = MODE_FALLBACK

    if mode == MODE_FALLBACK:
        ephemeral_pub, shared_secret = _fallback_encapsulate(
            recipient_public_key_bytes
        )
        ephemeral_pub_b64 = _b64e(ephemeral_pub)

    aes_key = _derive_aes_key(shared_secret)
    nonce, ciphertext, tag = aes_gcm_encrypt(aes_key, plaintext)

    return EncryptedPackage(
        mode=mode,
        kem_ciphertext_b64=kem_ct_b64,
        ephemeral_public_key_b64=ephemeral_pub_b64,
        nonce_b64=_b64e(nonce),
        ciphertext_b64=_b64e(ciphertext),
        tag_b64=_b64e(tag),
    )


def decrypt_for_recipient(
    package: EncryptedPackage, recipient_private_key_bytes: bytes
) -> bytes:
    mode = package.mode

    if mode == MODE_PQC:
        if package.kem_ciphertext_b64 is None:
            raise ValueError("PQC package missing KEM ciphertext")
        shared_secret = _pqc_decapsulate(
            recipient_private_key_bytes,
            _b64d(package.kem_ciphertext_b64),
        )
        if shared_secret is None:
            # Try fallback path as last resort
            if package.ephemeral_public_key_b64 is None:
                raise ValueError(
                    "Decapsulation failed and no ephemeral key present"
                )
            shared_secret = _fallback_decapsulate(
                recipient_private_key_bytes,
                _b64d(package.ephemeral_public_key_b64),
            )
    else:
        if package.ephemeral_public_key_b64 is None:
            raise ValueError("Fallback package missing ephemeral public key")
        shared_secret = _fallback_decapsulate(
            recipient_private_key_bytes,
            _b64d(package.ephemeral_public_key_b64),
        )

    aes_key = _derive_aes_key(shared_secret)
    nonce = _b64d(package.nonce_b64)
    ciphertext = _b64d(package.ciphertext_b64)
    tag = _b64d(package.tag_b64)
    return aes_gcm_decrypt(aes_key, nonce, ciphertext, tag)


# ---------------------------------------------------------------------------
# File hashing and manifest
# ---------------------------------------------------------------------------
def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(folder: Path) -> Dict[str, str]:
    """Recursively hash every file in `folder`, returning {relative_path: sha256_hex}.

    Files ending with SIG_FILE_EXTENSION are excluded (they are the signature
    manifest itself, not part of the artifact).
    """
    folder = folder.resolve()
    manifest: Dict[str, str] = {}
    for root, _dirs, files in os.walk(folder):
        for name in files:
            full = Path(root) / name
            rel = full.relative_to(folder).as_posix()
            if rel.endswith(SIG_FILE_EXTENSION):
                continue
            manifest[rel] = hash_file(full)
    return dict(sorted(manifest.items()))


# ---------------------------------------------------------------------------
# Artifact signing / verification
# ---------------------------------------------------------------------------
def sign_folder(
    folder: str | Path,
    keypair_path: str | Path,
    output_sig: Optional[str | Path] = None,
) -> Path:
    """Sign every file in `folder` and write a `.sig` manifest.

    The manifest contains SHA-256 hashes of all files plus an ML-DSA-65 (or
    Ed25519 fallback) signature over the canonical manifest JSON.
    """
    folder = Path(folder).resolve()
    if not folder.is_dir():
        raise NotADirectoryError(f"Not a directory: {folder}")

    keypair = Keypair.load(keypair_path)
    manifest = build_manifest(folder)
    manifest_bytes = _canonical_json(manifest)
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    signature = sign_data(keypair.private_bytes(), manifest_bytes, keypair.mode)

    sig_data = {
        "algorithm": keypair.algorithm,
        "mode": keypair.mode,
        "public_key_b64": keypair.public_key_b64,
        "manifest_hash": manifest_hash,
        "manifest": manifest,
        "signature_b64": _b64e(signature),
        "created_at": _iso_now(),
        "warning": DEV_WARNING,
    }

    output = Path(output_sig) if output_sig else folder / (folder.name + SIG_FILE_EXTENSION)
    output.write_text(json.dumps(sig_data, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Signed {len(manifest)} file(s) -> {output}")
    print(DEV_WARNING)
    return output


def verify_folder(
    folder: str | Path,
    sig_path: str | Path,
    public_key_path: Optional[str | Path] = None,
) -> bool:
    """Verify an artifact folder against a `.sig` manifest.

    Returns True if all file hashes match and the signature verifies.
    Prints [VALID] / [TAMPERED] messages to stdout.
    """
    folder = Path(folder).resolve()
    sig = Path(sig_path)

    if not sig.exists():
        print(f"[TAMPERED] Signature file not found: {sig}")
        return False

    try:
        sig_data = json.loads(sig.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[TAMPERED] Signature file is not valid JSON: {e}")
        return False

    mode = sig_data.get("mode", MODE_FALLBACK)
    manifest: Dict[str, str] = sig_data.get("manifest", {})
    signature_b64 = sig_data.get("signature_b64")
    if not signature_b64:
        print("[TAMPERED] Signature file missing signature_b64")
        return False
    signature = _b64d(signature_b64)

    # Rebuild manifest from disk
    current = build_manifest(folder)

    # 1. File set comparison
    if set(current.keys()) != set(manifest.keys()):
        print("[TAMPERED] File set mismatch between manifest and disk")
        only_disk = sorted(set(current.keys()) - set(manifest.keys()))
        only_manifest = sorted(set(manifest.keys()) - set(current.keys()))
        if only_disk:
            print(f"  Extra files on disk: {only_disk}")
        if only_manifest:
            print(f"  Missing files from disk: {only_manifest}")
        return False

    # 2. Per-file hash comparison
    mismatches: List[str] = []
    for rel, expected_hash in manifest.items():
        actual_hash = current.get(rel)
        if actual_hash != expected_hash:
            mismatches.append(rel)
    if mismatches:
        print("[TAMPERED] Hash mismatch for file(s):")
        for m in mismatches:
            print(f"  {m}")
        return False

    # 3. Manifest hash check (defense in depth)
    current_manifest_bytes = _canonical_json(manifest)
    current_hash = hashlib.sha256(current_manifest_bytes).hexdigest()
    stored_hash = sig_data.get("manifest_hash")
    if stored_hash and stored_hash != current_hash:
        print("[TAMPERED] Manifest hash mismatch (manifest may have been edited)")
        return False

    # 4. Signature verification
    public_key_b64 = sig_data.get("public_key_b64")
    if public_key_path:
        try:
            kp = Keypair.load(public_key_path)
            public_key_b64 = kp.public_key_b64
        except Exception as e:
            print(f"[TAMPERED] Could not load public key: {e}")
            return False
    else:
        print(
            "[WARNING] No --pub provided: using embedded public key from .sig file. "
            "An attacker who can modify both the artifacts and the .sig file can "
            "re-sign with their own key. Use --pub with a separately stored public "
            "key for strong verification."
        )

    if not public_key_b64:
        print("[TAMPERED] No public key available for verification")
        return False

    if not verify_signature(
        _b64d(public_key_b64), current_manifest_bytes, signature, mode
    ):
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
def _cmd_generate_keypair(args: argparse.Namespace) -> int:
    kp = generate_keypair(
        sig_algorithm=args.sig_alg,
        force_fallback=args.fallback,
        system_entropy=args.system_entropy,
    )
    out = Path(args.out) if args.out else Path(f"keypair_{kp.algorithm}_{kp.mode}.json")
    kp.save(out)
    return 0


def _cmd_sign_folder(args: argparse.Namespace) -> int:
    sign_folder(args.folder, args.key, args.out)
    return 0


def _cmd_verify_folder(args: argparse.Namespace) -> int:
    ok = verify_folder(args.folder, args.sig, args.pub)
    return 0 if ok else 1


def _cmd_verify_or_exit(args: argparse.Namespace) -> int:
    verify_artifact_or_exit(args.folder, args.sig, args.pub)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Post-Quantum Cryptography Core CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate-keypair", help="Generate a dev-machine signing keypair")
    p_gen.add_argument("--out", default=None, help="Output keypair JSON path")
    p_gen.add_argument("--sig-alg", default=SIG_ALG_PQC, choices=[SIG_ALG_PQC, SIG_ALG_FALLBACK])
    p_gen.add_argument(
        "--fallback", action="store_true", help="Force classical fallback even if liboqs is present"
    )
    p_gen.add_argument(
        "--system-entropy",
        action="store_true",
        help="Mix system-specific identifiers (hostname, MAC, processor, user) into key entropy",
    )
    p_gen.set_defaults(func=_cmd_generate_keypair)

    p_sign = sub.add_parser("sign-folder", help="Sign a folder/build artifact")
    p_sign.add_argument("folder", help="Folder to sign")
    p_sign.add_argument("--key", required=True, help="Keypair JSON path")
    p_sign.add_argument("--out", default=None, help="Output .sig path (default: <folder>.sig)")
    p_sign.set_defaults(func=_cmd_sign_folder)

    p_verify = sub.add_parser("verify-folder", help="Verify a folder against a .sig manifest")
    p_verify.add_argument("folder", help="Folder to verify")
    p_verify.add_argument("--sig", required=True, help="Signature .sig path")
    p_verify.add_argument(
        "--pub", default=None, help="Public key JSON path (optional; embedded in .sig)"
    )
    p_verify.set_defaults(func=_cmd_verify_folder)

    p_exit = sub.add_parser(
        "verify-or-exit", help="Verify and exit non-zero if tampered (for startup integration)"
    )
    p_exit.add_argument("folder", help="Folder to verify")
    p_exit.add_argument("--sig", required=True, help="Signature .sig path")
    p_exit.add_argument(
        "--pub", default=None, help="Public key JSON path (optional; embedded in .sig)"
    )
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
