"""Tests for viewer_app.py (multi-blob chain, security headers, traversal, XSS, read-only)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import audit_logger  # noqa: E402
import crypto_core  # noqa: E402
import viewer_app  # noqa: E402


class TestViewerDecryptionAndChain(unittest.TestCase):
    def test_cli_help_works(self):
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "viewer_app.py"), "--help"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_multi_blob_chain_verifies_end_to_end(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        with tempfile.TemporaryDirectory() as td:
            log_dir = Path(td)
            with audit_logger.AuditLogger(log_dir=log_dir) as al:
                al.log_event("session_start", {"n": 1})
                al.log_event("action", {"n": 2})
                b1 = al.batch_and_encrypt(kp.kem_public_bytes(), mode=kp.mode)

                al.log_event("action", {"n": 3})
                al.log_event("session_end", {"n": 4})
                b2 = al.batch_and_encrypt(kp.kem_public_bytes(), mode=kp.mode)

            self.assertIsNotNone(b1)
            self.assertIsNotNone(b2)

            summary = viewer_app.verify_blob_chain(log_dir, kp)
            self.assertTrue(summary["cross_chain_valid"])
            self.assertEqual(len(summary["blobs"]), 2)
            self.assertTrue(all(b["chain_valid"] for b in summary["blobs"]))

            # Deleting batch 1 must break cross-blob chain link for batch 2!
            b1.unlink()
            summary2 = viewer_app.verify_blob_chain(log_dir, kp)
            self.assertFalse(summary2["cross_chain_valid"])
            self.assertFalse(summary2["blobs"][0]["cross_link_ok"])

    def test_tampered_event_json_does_not_crash_viewer(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        with tempfile.TemporaryDirectory() as td:
            blob_path = Path(td) / "corrupt.pqcblob"
            bad_batch = {
                "hash_version": audit_logger.HASH_VERSION,
                "created_at": "2026-12-22T00:00:00Z",
                "entry_count": 1,
                "prev_chain_head": audit_logger.GENESIS_HASH,
                "chain_head": "deadbeef",
                "entries": [
                    {
                        "id": 1,
                        "timestamp": "2026-12-22T00:00:00Z",
                        "event_type": "x",
                        "event_json": "{not-valid-json",
                        "prev_hash": audit_logger.GENESIS_HASH,
                        "entry_hash": "deadbeef",
                    }
                ],
            }
            pkg = crypto_core.encrypt_for_recipient(
                json.dumps(bad_batch).encode("utf-8"),
                kp.kem_public_bytes(),
                mode=kp.mode,
            )
            blob_path.write_text(pkg.to_json(), encoding="utf-8")

            res = viewer_app.decrypt_and_verify_blob(blob_path, kp.kem_private_bytes())
            self.assertFalse(res["chain_valid"])
            self.assertFalse(res["entries"][0]["valid"])
            self.assertTrue(res["entries"][0]["event"].get("_parse_error"))

    def test_cli_show_blocks_path_traversal(self):
        kp = crypto_core.generate_keypair(force_fallback=True)
        with tempfile.TemporaryDirectory() as td:
            rc = viewer_app.cli_show(Path(td), kp, "../secret.pqcblob")
            self.assertEqual(rc, 1)
            rc2 = viewer_app.cli_show(Path(td), kp, "not_a_blob.txt")
            self.assertEqual(rc2, 1)

    def test_wrong_key_fails_verification(self):
        kp1 = crypto_core.generate_keypair(force_fallback=True)
        kp2 = crypto_core.generate_keypair(force_fallback=True)
        with tempfile.TemporaryDirectory() as td:
            with audit_logger.AuditLogger(log_dir=td) as al:
                al.log_event("ev", {"ok": True})
                al.batch_and_encrypt(kp1.kem_public_bytes(), mode=kp1.mode)
            summary = viewer_app.verify_blob_chain(Path(td), kp2)
            self.assertFalse(summary["cross_chain_valid"])
            self.assertEqual(summary["error_count"], 1)


class TestViewerHTTPServer(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_dir = Path(self.tmpdir.name)
        self.kp = crypto_core.generate_keypair(force_fallback=True)
        with audit_logger.AuditLogger(log_dir=self.log_dir) as al:
            al.log_event("<img src=x onerror=alert(1)>", {"msg": "hello <script>"})
            self.blob_path = al.batch_and_encrypt(self.kp.kem_public_bytes(), mode=self.kp.mode)

        blob_dir = self.log_dir
        keypair = self.kp

        class Handler(viewer_app.ViewerRequestHandler):
            pass

        Handler.blob_dir = blob_dir
        Handler.keypair = keypair

        self.server = viewer_app.ThreadedHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def test_html_security_headers_and_no_inline_onclick(self):
        with urllib.request.urlopen(self._url("/")) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy", ""))
            html_body = resp.read().decode("utf-8")
            self.assertIn("escapeHtml", html_body)
            self.assertNotIn('onclick="loadDetail', html_body)

    def test_api_blobs_and_detail(self):
        with urllib.request.urlopen(self._url("/api/blobs")) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["cross_chain_valid"])
            self.assertEqual(len(data["blobs"]), 1)

        with urllib.request.urlopen(self._url(f"/api/blob/{self.blob_path.name}")) as resp:
            detail = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(detail["chain_valid"])
            self.assertEqual(detail["entry_count"], 1)

    def test_api_blocks_traversal_and_writes(self):
        for bad_path in ["/api/blob/..%2Fsecret.pqcblob", "/api/blob/evil.txt"]:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(self._url(bad_path))
            self.assertEqual(ctx.exception.code, 400)

        for method in ("POST", "PUT", "DELETE", "PATCH"):
            req = urllib.request.Request(self._url("/api/blobs"), method=method)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 405)

    def test_favicon_returns_204(self):
        with urllib.request.urlopen(self._url("/favicon.ico")) as resp:
            self.assertEqual(resp.status, 204)


if __name__ == "__main__":
    unittest.main()
