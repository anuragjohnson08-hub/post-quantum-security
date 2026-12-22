"""Tests for native FIPS 203/204 PQC, Hybrid mode, Scrypt key encryption, and Encrypt-then-Sign blobs."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import audit_logger  # noqa: E402
import crypto_core  # noqa: E402
import viewer_app  # noqa: E402


class TestNativePQCAndHybrid(unittest.TestCase):
    def setUp(self):
        if not crypto_core.pqc_available():
            self.skipTest("No PQC backend available in this environment")

    def test_default_mode_is_hybrid_with_real_pqc(self):
        kp = crypto_core.generate_keypair()
        self.assertEqual(kp.mode, crypto_core.MODE_HYBRID)
        self.assertEqual(kp.algorithm, crypto_core.SIG_ALG_HYBRID)
        self.assertEqual(kp.kem_algorithm, crypto_core.KEM_ALG_HYBRID)
        self.assertEqual(kp.pqc_backend, crypto_core.BACKEND_CRYPTOGRAPHY)
        self.assertIsNotNone(kp.key_id)
        self.assertEqual(len(kp.public_bytes()), 1952)
        self.assertEqual(len(kp.kem_public_bytes()), 1184)
        self.assertEqual(len(kp.classical_public_bytes()), 32)
        self.assertEqual(len(kp.classical_kem_public_bytes()), 32)

    def test_pure_pqc_sign_and_kem_roundtrip(self):
        kp = crypto_core.generate_keypair(mode=crypto_core.MODE_PQC)
        self.assertEqual(kp.mode, crypto_core.MODE_PQC)

        sig = crypto_core.sign_data(kp.private_bytes(), b"fips-204", kp.mode)
        self.assertEqual(len(sig), 3309)
        self.assertTrue(crypto_core.verify_signature(kp.public_bytes(), b"fips-204", sig, kp.mode))
        self.assertFalse(crypto_core.verify_signature(kp.public_bytes(), b"tampered", sig, kp.mode))

        pkg = crypto_core.encrypt_for_keypair(b"fips-203-secret", kp)
        self.assertEqual(pkg.mode, crypto_core.MODE_PQC)
        self.assertEqual(pkg.aad_version, 2)
        self.assertIsNotNone(pkg.salt_b64)
        self.assertEqual(crypto_core.decrypt_with_keypair(pkg, kp), b"fips-203-secret")

        other = crypto_core.generate_keypair(mode=crypto_core.MODE_PQC)
        with self.assertRaises(ValueError):
            crypto_core.decrypt_with_keypair(pkg, other)
        with self.assertRaises(InvalidTag):
            crypto_core.decrypt_for_recipient(pkg, other.kem_private_bytes())

    def test_hybrid_signature_requires_both_pqc_and_classical_valid(self):
        kp = crypto_core.generate_keypair(mode=crypto_core.MODE_HYBRID)
        msg = b"hybrid-authenticated-artifact"
        sig = crypto_core.sign_data(
            kp.private_bytes(),
            msg,
            kp.mode,
            classical_private_key_bytes=kp.classical_private_bytes(),
        )
        self.assertTrue(
            crypto_core.verify_signature(
                kp.public_bytes(),
                msg,
                sig,
                kp.mode,
                classical_public_key_bytes=kp.classical_public_bytes(),
            )
        )

        # Corrupt ONLY the classical half -> MUST fail
        env = json.loads(sig.decode("utf-8"))
        bad_cl = bytearray(crypto_core._b64d(env["classical"]))
        bad_cl[0] ^= 0xFF
        env_bad_cl = dict(env, classical=crypto_core._b64e(bytes(bad_cl)))
        self.assertFalse(
            crypto_core.verify_signature(
                kp.public_bytes(),
                msg,
                json.dumps(env_bad_cl).encode("utf-8"),
                kp.mode,
                classical_public_key_bytes=kp.classical_public_bytes(),
            )
        )

        # Corrupt ONLY the PQC half -> MUST fail
        bad_pq = bytearray(crypto_core._b64d(env["pqc"]))
        bad_pq[0] ^= 0xFF
        env_bad_pq = dict(env, pqc=crypto_core._b64e(bytes(bad_pq)))
        self.assertFalse(
            crypto_core.verify_signature(
                kp.public_bytes(),
                msg,
                json.dumps(env_bad_pq).encode("utf-8"),
                kp.mode,
                classical_public_key_bytes=kp.classical_public_bytes(),
            )
        )

    def test_hybrid_kem_encrypt_decrypt_and_salt_uniqueness(self):
        kp = crypto_core.generate_keypair(mode=crypto_core.MODE_HYBRID)
        pkg1 = crypto_core.encrypt_for_keypair(b"same-plaintext", kp)
        pkg2 = crypto_core.encrypt_for_keypair(b"same-plaintext", kp)
        self.assertNotEqual(pkg1.salt_b64, pkg2.salt_b64)
        self.assertNotEqual(pkg1.ciphertext_b64, pkg2.ciphertext_b64)
        self.assertEqual(crypto_core.decrypt_with_keypair(pkg1, kp), b"same-plaintext")
        self.assertEqual(crypto_core.decrypt_with_keypair(pkg2, kp), b"same-plaintext")

        # Tampering with HKDF salt MUST fail decryption (bound in AAD & HKDF)
        pkg1.salt_b64 = crypto_core._b64e(os.urandom(32))
        with self.assertRaises(InvalidTag):
            crypto_core.decrypt_with_keypair(pkg1, kp)

    def test_hybrid_folder_sign_and_verify_with_public_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art = root / "dist"
            art.mkdir()
            (art / "main.bin").write_bytes(b"\x01\x02\x03\x04")
            key = root / "hybrid.json"
            pub = root / "hybrid_pub.json"
            sig = root / "dist.sig"

            kp = crypto_core.generate_keypair(mode=crypto_core.MODE_HYBRID)
            kp.save(key)
            kp.save_public(pub)
            crypto_core.sign_folder(art, key, sig)
            self.assertTrue(crypto_core.verify_folder(art, sig, pub))

            # Tampered key_id inside .sig must fail verification
            sig_data = json.loads(sig.read_text(encoding="utf-8"))
            sig_data["key_id"] = "0000000000000000"
            sig.write_text(json.dumps(sig_data), encoding="utf-8")
            self.assertFalse(crypto_core.verify_folder(art, sig, pub))


class TestAtRestKeyEncryption(unittest.TestCase):
    def test_scrypt_encrypted_keypair_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            kp_path = Path(td) / "enc_keypair.json"
            kp = crypto_core.generate_keypair(force_fallback=True)
            kp.save(kp_path, passphrase="correct horse battery staple")

            raw_text = kp_path.read_text(encoding="utf-8")
            self.assertNotIn("private_key_b64", raw_text)
            self.assertNotIn("kem_private_key_b64", raw_text)
            self.assertTrue(crypto_core.is_encrypted_keypair_file(kp_path))

            # Must refuse load without passphrase or with wrong passphrase
            with self.assertRaises(ValueError):
                crypto_core.Keypair.load(kp_path)
            with self.assertRaises(ValueError):
                crypto_core.Keypair.load(kp_path, passphrase="wrong-password")

            # Correct passphrase unlocks identical keys
            loaded = crypto_core.Keypair.load(kp_path, passphrase="correct horse battery staple")
            self.assertEqual(loaded.private_bytes(), kp.private_bytes())
            self.assertEqual(loaded.kem_private_bytes(), kp.kem_private_bytes())
            self.assertEqual(loaded.key_id, kp.key_id)

            # Tampered envelope header fails AAD check
            env = json.loads(raw_text)
            env["key_id"] = "deadbeefdeadbeef"
            kp_path.write_text(json.dumps(env), encoding="utf-8")
            with self.assertRaises(ValueError):
                crypto_core.Keypair.load(kp_path, passphrase="correct horse battery staple")

    def test_cli_encrypted_key_via_env_var(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key = root / "enc.json"
            pub = root / "pub.json"
            art = root / "art"
            art.mkdir()
            (art / "a.txt").write_text("data", encoding="utf-8")
            sig = root / "a.sig"
            env = dict(os.environ, PQC_TEST_PASS="s3cr3t-pass!")

            r = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "crypto_core.py"),
                    "generate-keypair",
                    "--out", str(key),
                    "--pub-out", str(pub),
                    "--passphrase-env", "PQC_TEST_PASS",
                ],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

            r = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "crypto_core.py"),
                    "sign-folder", str(art),
                    "--key", str(key),
                    "--out", str(sig),
                    "--passphrase-env", "PQC_TEST_PASS",
                ],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

            r = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "crypto_core.py"),
                    "verify-folder", str(art),
                    "--sig", str(sig),
                    "--pub", str(pub),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)


class TestEncryptThenSignAndCompat(unittest.TestCase):
    def test_signed_hybrid_audit_blob_end_to_end(self):
        recipient = crypto_core.generate_keypair()
        signer = crypto_core.generate_keypair()
        rogue = crypto_core.generate_keypair()

        with tempfile.TemporaryDirectory() as td:
            log_dir = Path(td)
            with audit_logger.AuditLogger(log_dir=log_dir) as al:
                al.log_event("boot", {"ok": True})
                al.batch_and_encrypt(
                    recipient.kem_public_bytes(),
                    mode=recipient.mode,
                    recipient_classical_kem_public_key_bytes=recipient.classical_kem_public_bytes(),
                    recipient_key_id=recipient.key_id,
                    signer=signer,
                )

            # Valid when pinned to genuine signer
            ok_sum = viewer_app.verify_blob_chain(log_dir, recipient, trusted_signer=signer)
            self.assertTrue(ok_sum["cross_chain_valid"])
            self.assertTrue(ok_sum["blobs"][0]["package_signed"])

            # Rejected when pinned to rogue/different signer
            bad_sum = viewer_app.verify_blob_chain(log_dir, recipient, trusted_signer=rogue)
            self.assertFalse(bad_sum["cross_chain_valid"])
            self.assertEqual(bad_sum["error_count"], 1)

    def test_backward_compatible_v1_package_decrypts(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        eph_pub, shared = crypto_core._fallback_encapsulate(kp.kem_public_bytes())
        eph_b64 = crypto_core._b64e(eph_pub)
        aad_v1 = crypto_core._package_aad(kp.mode, None, eph_b64, aad_version=1)
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"pqc-security-aes256gcm-v1:{kp.mode}".encode("ascii"),
        ).derive(shared)
        nonce, ct, tag = crypto_core.aes_gcm_encrypt(aes_key, b"legacy-v1", aad=aad_v1)
        pkg_v1 = crypto_core.EncryptedPackage(
            mode=kp.mode,
            kem_ciphertext_b64=None,
            ephemeral_public_key_b64=eph_b64,
            nonce_b64=crypto_core._b64e(nonce),
            ciphertext_b64=crypto_core._b64e(ct),
            tag_b64=crypto_core._b64e(tag),
            aad_version=1,
        )
        self.assertEqual(crypto_core.decrypt_for_recipient(pkg_v1, kp.kem_private_bytes()), b"legacy-v1")

    def test_doctor_and_status_cli(self):
        for cmd in (
            [sys.executable, str(REPO_ROOT / "crypto_core.py"), "status"],
            [sys.executable, str(REPO_ROOT / "doctor.py")],
        ):
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}\n{r.stdout}")


if __name__ == "__main__":
    unittest.main()
