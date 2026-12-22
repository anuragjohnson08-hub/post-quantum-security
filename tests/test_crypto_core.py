"""Tests for crypto_core.py (dual signing + KEM keys, HKDF, AAD, verification)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import crypto_core  # noqa: E402


class TestKeypairAndPermissions(unittest.TestCase):
    def test_generate_dual_keypair_has_signing_and_kem(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        self.assertEqual(kp.mode, crypto_core.MODE_FALLBACK)
        self.assertEqual(kp.algorithm, crypto_core.SIG_ALG_FALLBACK)
        self.assertEqual(kp.kem_algorithm, crypto_core.KEM_ALG_FALLBACK)
        self.assertEqual(len(kp.public_bytes()), 32)
        self.assertEqual(len(kp.private_bytes()), 32)
        self.assertEqual(len(kp.kem_public_bytes()), 32)
        self.assertEqual(len(kp.kem_private_bytes()), 32)

    def test_save_creates_parent_dir_and_sets_owner_only_perms(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "nested" / "keys" / "dev_keypair.json"
            kp = crypto_core.generate_keypair(force_fallback=True)
            kp.save(out)
            self.assertTrue(out.exists())
            if os.name == "posix":
                mode = stat.S_IMODE(out.stat().st_mode)
                self.assertEqual(mode, 0o600)

    def test_export_public_strips_private_keys(self):
        with tempfile.TemporaryDirectory() as td:
            priv_path = Path(td) / "dev_keypair.json"
            pub_path = Path(td) / "dev_public.json"
            kp = crypto_core.generate_keypair(force_fallback=True, system_entropy=True)
            kp.save(priv_path)
            kp.save_public(pub_path)

            pub_dict = json.loads(pub_path.read_text(encoding="utf-8"))
            self.assertNotIn("private_key_b64", pub_dict)
            self.assertNotIn("kem_private_key_b64", pub_dict)

            loaded_pub = crypto_core.Keypair.load(pub_path)
            self.assertEqual(loaded_pub.public_bytes(), kp.public_bytes())
            self.assertEqual(loaded_pub.kem_public_bytes(), kp.kem_public_bytes())
            with self.assertRaises(ValueError):
                loaded_pub.private_bytes()
            with self.assertRaises(ValueError):
                loaded_pub.kem_private_bytes()

    def test_legacy_keypair_without_kem_refuses_encryption_key_access(self):
        legacy = crypto_core.Keypair.from_dict(
            {
                "algorithm": "Ed25519",
                "mode": crypto_core.MODE_FALLBACK,
                "public_key_b64": crypto_core._b64e(b"\x01" * 32),
                "private_key_b64": crypto_core._b64e(b"\x02" * 32),
            }
        )
        with self.assertRaises(ValueError):
            legacy.kem_public_bytes()
        with self.assertRaises(ValueError):
            legacy.kem_private_bytes()


class TestSignEncryptAndFailClosed(unittest.TestCase):
    def test_sign_and_verify_roundtrip(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        sig = crypto_core.sign_data(kp.private_bytes(), b"payload", kp.mode)
        self.assertTrue(crypto_core.verify_signature(kp.public_bytes(), b"payload", sig, kp.mode))
        self.assertFalse(crypto_core.verify_signature(kp.public_bytes(), b"tampered", sig, kp.mode))

    def test_encrypt_decrypt_roundtrip_with_kem_keys(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        plaintext = b'{"secret":"audit-log-entry"}'
        pkg = crypto_core.encrypt_for_recipient(plaintext, kp.kem_public_bytes(), mode=kp.mode)
        self.assertEqual(pkg.aad_version, crypto_core.LATEST_AAD_VERSION)
        decrypted = crypto_core.decrypt_for_recipient(pkg, kp.kem_private_bytes())
        self.assertEqual(decrypted, plaintext)

    def test_encrypt_decrypt_wrong_key_fails(self):
        kp1 = crypto_core.generate_keypair(force_fallback=True)
        kp2 = crypto_core.generate_keypair(force_fallback=True)
        pkg = crypto_core.encrypt_for_recipient(b"secret", kp1.kem_public_bytes(), mode=kp1.mode)
        with self.assertRaises(InvalidTag):
            crypto_core.decrypt_for_recipient(pkg, kp2.kem_private_bytes())

    def test_tampered_aad_header_fails_decrypt(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        pkg = crypto_core.encrypt_for_recipient(b"secret", kp.kem_public_bytes(), mode=kp.mode)
        # Tamper with an authenticated header field (mode or kem_ciphertext_b64).
        pkg.kem_ciphertext_b64 = crypto_core._b64e(b"injected")
        with self.assertRaises(InvalidTag):
            crypto_core.decrypt_for_recipient(pkg, kp.kem_private_bytes())

    def test_no_silent_pqc_downgrade_when_backend_missing(self):
        from unittest import mock

        with (
            mock.patch.object(crypto_core, "_CRYPTO_PQC_AVAILABLE", False),
            mock.patch.object(crypto_core, "_LIBOQS_AVAILABLE", False),
        ):
            with self.assertRaises(RuntimeError):
                crypto_core.sign_data(b"\x00" * 32, b"data", crypto_core.MODE_PQC)
            with self.assertRaises(RuntimeError):
                crypto_core.verify_signature(b"\x00" * 32, b"data", b"\x00" * 64, crypto_core.MODE_PQC)
            with self.assertRaises(RuntimeError):
                crypto_core.encrypt_for_recipient(b"data", b"\x00" * 32, mode=crypto_core.MODE_PQC)
            fake_pkg = crypto_core.EncryptedPackage(
                mode=crypto_core.MODE_PQC,
                kem_ciphertext_b64=crypto_core._b64e(b"ct"),
                ephemeral_public_key_b64=None,
                nonce_b64=crypto_core._b64e(b"\x00" * 12),
                ciphertext_b64=crypto_core._b64e(b"x"),
                tag_b64=crypto_core._b64e(b"\x00" * 16),
            )
            with self.assertRaises(RuntimeError):
                crypto_core.decrypt_for_recipient(fake_pkg, b"\x00" * 32)


class TestFolderSigning(unittest.TestCase):
    def test_sign_and_verify_folder_with_pub_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art = root / "artifact"
            art.mkdir()
            (art / "app.txt").write_text("hello", encoding="utf-8")
            (art / "nested").mkdir()
            (art / "nested" / "cfg.json").write_text('{"ok":true}', encoding="utf-8")

            key = root / "keys" / "dev_keypair.json"
            pub = root / "keys" / "dev_public.json"
            sig = root / "signatures" / "app.sig"

            kp = crypto_core.generate_keypair(force_fallback=True)
            kp.save(key)
            kp.save_public(pub)
            crypto_core.sign_folder(art, key, sig)

            self.assertTrue(crypto_core.verify_folder(art, sig, pub))

            # Single-byte modification fails
            (art / "app.txt").write_text("hellO", encoding="utf-8")
            self.assertFalse(crypto_core.verify_folder(art, sig, pub))
            (art / "app.txt").write_text("hello", encoding="utf-8")

            # Extra .sig file inside artifact folder MUST be detected!
            (art / "evil.sig").write_text("sneaky", encoding="utf-8")
            self.assertFalse(crypto_core.verify_folder(art, sig, pub))
            (art / "evil.sig").unlink()

            # Wrong public key fails
            other = root / "keys" / "other.json"
            crypto_core.generate_keypair(force_fallback=True).save(other)
            self.assertFalse(crypto_core.verify_folder(art, sig, other))

    def test_verify_folder_handles_malformed_inputs_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art = root / "artifact"
            art.mkdir()
            (art / "a.txt").write_text("ok", encoding="utf-8")
            sig = root / "bad.sig"
            sig.write_text(
                json.dumps(
                    {
                        "mode": crypto_core.MODE_FALLBACK,
                        "manifest": {"a.txt": "abc"},
                        "signature_b64": "!!!not-base64!!!",
                    }
                ),
                encoding="utf-8",
            )
            self.assertFalse(crypto_core.verify_folder(art, sig))
            self.assertFalse(crypto_core.verify_folder(root / "missing", sig))

            # Non-object JSON
            sig.write_text("[1,2,3]", encoding="utf-8")
            self.assertFalse(crypto_core.verify_folder(art, sig))

    def test_symlink_inside_artifact_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art = root / "artifact"
            art.mkdir()
            outside = root / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            link = art / "link.txt"
            try:
                link.symlink_to(outside)
            except OSError:
                self.skipTest("Symlinks not supported on this platform")
            key = root / "dev.json"
            crypto_core.generate_keypair(force_fallback=True).save(key)
            with self.assertRaises(ValueError):
                crypto_core.sign_folder(art, key, root / "out.sig")

    def test_cli_end_to_end_export_public(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key = root / "keys" / "k.json"
            pub = root / "keys" / "p.json"
            art = root / "art"
            art.mkdir()
            (art / "f.txt").write_text("v1", encoding="utf-8")
            sig = root / "sigs" / "f.sig"

            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "crypto_core.py"), "generate-keypair", "--out", str(key), "--pub-out", str(pub), "--fallback"],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(pub.exists())

            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "crypto_core.py"), "sign-folder", str(art), "--key", str(key), "--out", str(sig)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "crypto_core.py"), "verify-or-exit", str(art), "--sig", str(sig), "--pub", str(pub)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
