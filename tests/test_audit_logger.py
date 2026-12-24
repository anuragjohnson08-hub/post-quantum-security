"""Tests for audit_logger.py (hash chain, concurrency, batching, LocalMockSync)."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import audit_logger  # noqa: E402
import crypto_core  # noqa: E402


class TestAuditLoggerChain(unittest.TestCase):
    def test_hash_chain_detects_event_type_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            with audit_logger.AuditLogger(log_dir=td) as al:
                al.log_tamper_attempt("disk modified")
                self.assertTrue(al.verify_chain()["valid"])

                conn = sqlite3.connect(str(al.db_path))
                conn.execute("UPDATE audit_entries SET event_type = 'session_start' WHERE id = 1")
                conn.commit()
                conn.close()

                res = al.verify_chain()
                self.assertFalse(res["valid"])
                self.assertEqual(res["broken_at"], 1)

    def test_hash_chain_detects_deletion_and_payload_edit(self):
        with tempfile.TemporaryDirectory() as td:
            with audit_logger.AuditLogger(log_dir=td) as al:
                al.log_event("a", {"n": 1})
                al.log_event("b", {"n": 2})
                al.log_event("c", {"n": 3})
                self.assertTrue(al.verify_chain()["valid"])

                conn = sqlite3.connect(str(al.db_path))
                conn.execute("DELETE FROM audit_entries WHERE id = 2")
                conn.commit()
                conn.close()

                res = al.verify_chain()
                self.assertFalse(res["valid"])
                self.assertEqual(res["broken_at"], 3)

    def test_concurrent_logging_preserves_chain_integrity(self):
        with tempfile.TemporaryDirectory() as td:
            with audit_logger.AuditLogger(log_dir=td) as al:
                errors = []

                def worker(tid: int):
                    try:
                        for i in range(15):
                            al.log_event("thread_evt", {"tid": tid, "i": i})
                    except Exception as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                self.assertEqual(errors, [])
                res = al.verify_chain()
                self.assertTrue(res["valid"], f"Broken at {res['broken_at']}")
                self.assertEqual(res["total_entries"], 60)

    def test_batch_does_not_rebatch_encrypted_or_overwrite_same_second(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        with tempfile.TemporaryDirectory() as td:
            with audit_logger.AuditLogger(log_dir=td) as al:
                al.log_event("e1", {"i": 1})
                b1 = al.batch_and_encrypt(kp.kem_public_bytes(), mode=kp.mode)
                self.assertIsNotNone(b1)
                # Second call with no new entries must return None (no duplicate blob!)
                self.assertIsNone(al.batch_and_encrypt(kp.kem_public_bytes(), mode=kp.mode))

                # New event batched in the same second must get a distinct filename
                al.log_event("e2", {"i": 2})
                b2 = al.batch_and_encrypt(kp.kem_public_bytes(), mode=kp.mode)
                self.assertIsNotNone(b2)
                self.assertNotEqual(b1, b2)

                # Retry syncing both already-encrypted blobs
                sync = audit_logger.LocalMockSync(Path(td) / "mock_cloud")
                uploaded = al.sync_pending_blobs(sync)
                self.assertEqual(uploaded, 2)
                self.assertEqual(len(sync.list_blobs()), 2)

    def test_local_mock_sync_blocks_path_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            sync_dir = Path(td) / "cloud"
            sync = audit_logger.LocalMockSync(sync_dir)
            secret = Path(td) / "secret.txt"
            secret.write_text("top-secret", encoding="utf-8")
            self.assertIsNone(sync.download("../secret.txt"))
            self.assertIsNone(sync.download("..\\secret.txt"))
            self.assertIsNone(sync.download("/etc/passwd"))

    def test_cli_log_verify_batch_sync(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key = root / "dev.json"
            pub = root / "pub.json"
            log_dir = root / "logs"

            kp = crypto_core.generate_keypair(force_fallback=True)
            kp.save(key)
            kp.save_public(pub)

            for args in [
                ["--log-dir", str(log_dir), "log", "session_start", json.dumps({"token_id": "abc"})],
                ["--log-dir", str(log_dir), "verify"],
                ["--log-dir", str(log_dir), "batch", "--pub", str(pub), "--mock-sync"],
                ["--log-dir", str(log_dir), "entries", "--limit", "5"],
            ]:
                r = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "audit_logger.py"), *args],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, f"{args}: {r.stderr}\n{r.stdout}")


if __name__ == "__main__":
    unittest.main()
