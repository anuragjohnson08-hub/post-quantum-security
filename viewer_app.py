#!/usr/bin/env python3
"""
viewer_app.py - Zero-Trust Read-Only Log Viewer
================================================

Part of: Post-Quantum Security & Anti-Tamper System

Usage
-----
CLI (no server):
  python viewer_app.py --blob-dir logs --key analyst_keypair.json --list
  python viewer_app.py --blob-dir logs --key analyst_keypair.json --verify
  python viewer_app.py --blob-dir logs --key analyst_keypair.json --show batch_20241217_120000_5.pqcblob

Local Web UI (served on http://127.0.0.1:8080):
  python viewer_app.py --serve --blob-dir logs --key analyst_keypair.json

Security model
--------------
* Analyst provides their **individual revocable private key** (ML-DSA-65 / Ed25519).
  No shared master password exists.
* Each .pqcblob is decrypted with the analyst's key via ML-KEM-768 + AES-256-GCM.
* The SHA-256 hash chain is verified end-to-end using audit_logger.py logic.
* Events are displayed with [VALID] or [TAMPERED] badges per entry.
* Read-only: no write, delete, or modify operations are possible.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import http.server
import json
import os
import signal
import socketserver
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from .crypto_core import Keypair, decrypt_for_recipient
except ImportError:
    from crypto_core import Keypair, decrypt_for_recipient


# ---------------------------------------------------------------------------
# Constants & helpers
# ---------------------------------------------------------------------------
GENESIS_HASH = "0" * 64
BLOB_EXTENSION = ".pqcblob"

# High-contrast color palette for the web UI
PRIMARY_ORANGE = "#FF6B00"
BG_BLACK = "#0a0a0a"
FG_WHITE = "#ffffff"
CARD_BG = "#141414"
BORDER_DIM = "#333333"
TEXT_MUTED = "#aaaaaa"
VALID_GREEN = "#4ade80"
TAMPERED_RED = "#f87171"

VALID_ICON = "✅"
TAMPERED_ICON = "❌"
WARNING_ICON = "⚠️"


def _b64e(b: bytes) -> str:
    import base64
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    import base64
    return base64.b64decode(s.encode("ascii"))


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_entry_hash(prev_hash: str, timestamp: str, event_json: str) -> str:
    payload = prev_hash + timestamp + event_json
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Core decryption & verification logic (reuses audit_logger logic)
# ---------------------------------------------------------------------------
@dataclass
class DecryptedEntry:
    id: int
    timestamp: str
    event_type: str
    event_json: str
    prev_hash: str
    entry_hash: str
    hash_ok: bool
    chain_ok: bool
    valid: bool

    def badge(self) -> str:
        return f"[{VALID_ICON} VALID]" if self.valid else f"[{TAMPERED_ICON} TAMPERED]"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "event": json.loads(self.event_json),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "hash_ok": self.hash_ok,
            "chain_ok": self.chain_ok,
            "valid": self.valid,
            "badge": self.badge(),
        }


def decrypt_and_verify_blob(
    blob_path: Path,
    analyst_private_key_bytes: bytes,
) -> Optional[Dict[str, Any]]:
    """
    Decrypt a .pqcblob using the analyst's private key, verify the internal
    hash chain, and return a structured result.
    """
    try:
        blob_text = blob_path.read_text(encoding="utf-8")
        from crypto_core import EncryptedPackage  # lazy import
        package = EncryptedPackage.from_json(blob_text)
        batch_bytes = decrypt_for_recipient(package, analyst_private_key_bytes)
        batch = json.loads(batch_bytes.decode("utf-8"))
    except Exception as exc:
        return {
            "blob": blob_path.name,
            "error": f"Decryption failed: {exc}",
            "entries": [],
            "chain_valid": False,
        }

    entries_raw: List[Dict[str, Any]] = batch.get("entries", [])
    chain_head = batch.get("chain_head")

    decrypted: List[DecryptedEntry] = []
    prev_hash = GENESIS_HASH
    chain_broken_at: Optional[int] = None

    for idx, e in enumerate(entries_raw):
        entry_hash = e.get("entry_hash", "")
        expected_hash = compute_entry_hash(
            e.get("prev_hash", ""), e.get("timestamp", ""), e.get("event_json", "")
        )
        hash_ok = (expected_hash == entry_hash)
        chain_ok = (e.get("prev_hash", "") == prev_hash)
        entry_valid = hash_ok and chain_ok

        if not entry_valid and chain_broken_at is None:
            chain_broken_at = e.get("id", idx)

        decrypted.append(DecryptedEntry(
            id=e.get("id", idx),
            timestamp=e.get("timestamp", ""),
            event_type=e.get("event_type", ""),
            event_json=e.get("event_json", ""),
            prev_hash=e.get("prev_hash", ""),
            entry_hash=entry_hash,
            hash_ok=hash_ok,
            chain_ok=chain_ok,
            valid=entry_valid,
        ))
        prev_hash = entry_hash

    # Final chain head check
    final_chain_ok = (prev_hash == chain_head) if chain_head else True

    return {
        "blob": blob_path.name,
        "created_at": batch.get("created_at", ""),
        "entry_count": len(entries_raw),
        "chain_head": chain_head,
        "final_chain_ok": final_chain_ok,
        "chain_broken_at": chain_broken_at,
        "chain_valid": chain_broken_at is None and final_chain_ok,
        "entries": [d.to_dict() for d in decrypted],
    }


def find_blobs(blob_dir: Path) -> List[Path]:
    if not blob_dir.exists():
        return []
    return sorted(blob_dir.glob(f"*{BLOB_EXTENSION}"))


# ---------------------------------------------------------------------------
# CLI mode
# ---------------------------------------------------------------------------
def cli_list(blob_dir: Path, keypair: Keypair) -> int:
    blobs = find_blobs(blob_dir)
    if not blobs:
        print(f"[INFO] No .pqcblob files found in {blob_dir}")
        return 0

    print(f"Found {len(blobs)} blob(s) in {blob_dir}:")
    for blob in blobs:
        result = decrypt_and_verify_blob(blob, keypair.private_bytes())
        if result.get("error"):
            print(f"  {blob.name}: {result['error']}")
        else:
            status = "VALID" if result["chain_valid"] else "TAMPERED"
            icon = VALID_ICON if result["chain_valid"] else TAMPERED_ICON
            print(f"  {icon} {blob.name} — {result['entry_count']} entries — {status}")
    return 0


def cli_verify(blob_dir: Path, keypair: Keypair) -> int:
    blobs = find_blobs(blob_dir)
    if not blobs:
        print(f"[INFO] No .pqcblob files found in {blob_dir}")
        return 0

    all_valid = True
    for blob in blobs:
        result = decrypt_and_verify_blob(blob, keypair.private_bytes())
        if result.get("error"):
            print(f"[ERROR] {blob.name}: {result['error']}")
            all_valid = False
            continue

        for entry in result["entries"]:
            badge = entry["badge"]
            print(f"  {badge} id={entry['id']} ts={entry['timestamp']} type={entry['event_type']}")
        if not result["chain_valid"]:
            all_valid = False
            print(f"  {TAMPERED_ICON} Chain broken at entry id={result['chain_broken_at']}")

    return 0 if all_valid else 1


def cli_show(blob_dir: Path, keypair: Keypair, blob_name: str) -> int:
    blob_path = blob_dir / blob_name
    if not blob_path.exists():
        print(f"[ERROR] Blob not found: {blob_path}")
        return 1

    result = decrypt_and_verify_blob(blob_path, keypair.private_bytes())
    if result.get("error"):
        print(f"[ERROR] {result['error']}")
        return 1

    print(f"Blob: {result['blob']}")
    print(f"Created: {result['created_at']}")
    print(f"Entries: {result['entry_count']}")
    print(f"Chain head: {result['chain_head'][:16]}...")
    print(f"Chain valid: {result['chain_valid']}")
    print()
    for entry in result["entries"]:
        print(f"  {entry['badge']} id={entry['id']} ts={entry['timestamp']} type={entry['event_type']}")
        print(f"    prev_hash: {entry['prev_hash'][:16]}...")
        print(f"    entry_hash: {entry['entry_hash'][:16]}...")
        print(f"    event: {entry['event']}")
    return 0


# ---------------------------------------------------------------------------
# Web UI (built-in http.server, zero extra deps)
# ---------------------------------------------------------------------------
HTML_TEMPLATE = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Zero-Trust Log Viewer</title>
<style>
*{{
  box-sizing:border-box;margin:0;padding:0;
  font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
}}
body{{
  background:{BG_BLACK};color:{FG_WHITE};
  min-height:100vh;padding:24px 16px;line-height:1.5;
}}
.container{{max-width:960px;margin:0 auto;}}
header{{margin-bottom:24px;}}
h1{{font-size:1.75rem;font-weight:700;color:{PRIMARY_ORANGE};margin-bottom:8px;}}
.subtitle{{color:{TEXT_MUTED};font-size:0.9rem;}}
.card{{
  background:{CARD_BG};border:1px solid {BORDER_DIM};
  border-radius:12px;padding:20px;margin-bottom:16px;
  backdrop-filter:blur(4px);
}}
.card-header{{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;}}
.card-title{{font-weight:600;font-size:1rem;}}
.badge{{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 10px;border-radius:999px;font-size:0.75rem;font-weight:600;
}}
.badge-valid{{background:rgba(74,222,128,0.15);color:{VALID_GREEN};border:1px solid {VALID_GREEN};}}
.badge-tampered{{background:rgba(248,113,113,0.15);color:{TAMPERED_RED};border:1px solid {TAMPERED_RED};}}
.badge-warning{{background:rgba(251,191,36,0.15);color:#fbbf24;border:1px solid #fbbf24;}}
.meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px;}}
.meta-item{{background:{BG_BLACK};border:1px solid {BORDER_DIM};border-radius:8px;padding:12px;}}
.meta-label{{font-size:0.7rem;text-transform:uppercase;letter-spacing:0.05em;color:{TEXT_MUTED};margin-bottom:4px;}}
.meta-value{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.85rem;word-break:break-all;}}
.entry-list{{max-height:400px;overflow-y:auto;}}
.entry{{display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center;padding:12px;border-bottom:1px solid {BORDER_DIM};}}
.entry:last-child{{border-bottom:none;}}
.entry-meta{{display:flex;flex-direction:column;gap:2px;}}
.entry-type{{font-weight:600;font-size:0.9rem;}}
.entry-time{{font-size:0.7rem;color:{TEXT_MUTED};font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
.entry-hash{{font-size:0.65rem;color:{TEXT_MUTED};font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
.entry-json{{background:{BG_BLACK};border:1px solid {BORDER_DIM};border-radius:8px;padding:10px;font-size:0.75rem;max-height:120px;overflow:auto;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
.empty{{text-align:center;color:{TEXT_MUTED};padding:32px;}}
.refresh-btn{{
  background:{PRIMARY_ORANGE};color:{BG_BLACK};border:none;
  padding:10px 20px;border-radius:8px;font-weight:600;cursor:pointer;
  transition:filter 0.15s;
}}
.refresh-btn:hover{{filter:brightness(1.1);}}
.refresh-btn:disabled{{opacity:0.5;cursor:not-allowed;}}
.status-bar{{display:flex;gap:16px;margin-top:16px;padding:12px;background:{CARD_BG};border:1px solid {BORDER_DIM};border-radius:8px;font-size:0.8rem;color:{TEXT_MUTED};}}
@media (prefers-reduced-motion:reduce){{
  *{{transition:none!important;animation:none!important;}}
}}
@media (max-width:480px){{
  .entry{{grid-template-columns:1fr;}}
  .entry-json{{max-height:200px;}}
}}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Zero-Trust Log Viewer</h1>
    <p class="subtitle">Read-only • Analyst key • Hash-chain verified</p>
  </header>

  <div class="card">
    <div class="card-header">
      <span class="card-title">Blob Index</span>
      <button class="refresh-btn" id="refreshBtn" onclick="loadBlobs()">↻ Refresh</button>
    </div>
    <div id="blobList" class="entry-list"></div>
  </div>

  <div id="detailCard" class="card" style="display:none;">
    <div class="card-header">
      <span class="card-title" id="detailTitle">Blob Details</span>
      <span class="badge" id="chainBadge">Chain: —</span>
    </div>
    <div class="meta-grid" id="detailMeta"></div>
    <div class="entry-list" id="entryList"></div>
  </div>

  <div class="status-bar">
    <span>Server: <code id="serverInfo">—</code></span>
    <span>Analyst: <code id="analystInfo">—</code></span>
    <span>Blobs: <code id="blobCount">0</code></span>
  </div>
</div>

<script>
let blobsData = [];
let currentKey = null;

async function fetchBlobList() {{
  const res = await fetch('/api/blobs');
  if (!res.ok) throw new Error('Failed to fetch blob list');
  return res.json();
}}

async function fetchBlobDetail(name) {{
  const res = await fetch('/api/blob/' + encodeURIComponent(name));
  if (!res.ok) throw new Error('Failed to fetch blob detail');
  return res.json();
}}

function renderBlobList(blobs) {{
  const container = document.getElementById('blobList');
  if (blobs.length === 0) {{
    container.innerHTML = '<div class="empty">No .pqcblob files found in the log directory.</div>';
    return;
  }}
  container.innerHTML = blobs.map(b => {{
    const valid = b.chain_valid;
    return `
      <div class="entry" onclick="loadDetail('${{b.name}}')">
        <span class="badge ${{valid ? 'badge-valid' : 'badge-tampered'}}">
          ${{valid ? '✅ VALID' : '❌ TAMPERED'}}
        </span>
        <div class="entry-meta">
          <span class="entry-type">${{b.name}}</span>
          <span class="entry-time">${{b.entry_count}} entries • ${{b.created_at || '—'}}</span>
        </div>
        <span class="entry-hash">head: ${{b.chain_head ? b.chain_head.slice(0,12)+'...' : '—'}}</span>
      </div>
    `;
  }}).join('');
}}

function renderBlobDetail(detail) {{
  document.getElementById('detailCard').style.display = 'block';
  document.getElementById('detailTitle').textContent = detail.name;
  const badge = document.getElementById('chainBadge');
  badge.textContent = `Chain: ${{detail.chain_valid ? 'VALID' : 'TAMPERED'}}`;
  badge.className = `badge ${{detail.chain_valid ? 'badge-valid' : 'badge-tampered'}}`;

  document.getElementById('detailMeta').innerHTML = `
    <div class="meta-item"><div class="meta-label">Created</div><div class="meta-value">${{detail.created_at || '—'}}</div></div>
    <div class="meta-item"><div class="meta-label">Entries</div><div class="meta-value">${{detail.entry_count}}</div></div>
    <div class="meta-item"><div class="meta-label">Chain Head</div><div class="meta-value">${{detail.chain_head || '—'}}</div></div>
    <div class="meta-item"><div class="meta-label">Broken At</div><div class="meta-value">${{detail.chain_broken_at !== null ? detail.chain_broken_at : '—'}}</div></div>
  `;

  if (detail.entries.length === 0) {{
    document.getElementById('entryList').innerHTML = '<div class="empty">No entries in this blob.</div>';
    return;
  }}
  document.getElementById('entryList').innerHTML = detail.entries.map(e => {{
    const eventHtml = JSON.stringify(e.event, null, 2);
    return `
      <div class="entry">
        <span class="badge ${{e.valid ? 'badge-valid' : 'badge-tampered'}}">
          ${{e.valid ? '✅ VALID' : '❌ TAMPERED'}}
        </span>
        <div class="entry-meta">
          <span class="entry-type">${{e.event_type}}</span>
          <span class="entry-time">${{e.timestamp}}</span>
          <span class="entry-hash">id: ${{e.id}} • hash: ${{e.entry_hash.slice(0,12)}}...</span>
        </div>
        <div class="entry-json" style="flex:1 1 300px;">${{eventHtml.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}}</div>
      </div>
    `;
  }}).join('');
}}

async function loadBlobs() {{
  const btn = document.getElementById('refreshBtn');
  btn.disabled = true;
  btn.textContent = '↻ Loading...';
  try {{
    const data = await fetchBlobList();
    blobsData = data.blobs;
    document.getElementById('blobCount').textContent = blobsData.length;
    document.getElementById('serverInfo').textContent = data.server_info;
    document.getElementById('analystInfo').textContent = data.analyst_info;
    renderBlobList(blobsData);
  }} catch (err) {{
    console.error(err);
    document.getElementById('blobList').innerHTML = `<div class="empty" style="color:{TAMPERED_RED};">Error loading blobs: ${{err.message}}</div>`;
  }} finally {{
    btn.disabled = false;
    btn.textContent = '↻ Refresh';
  }}
}}

async function loadDetail(name) {{
  try {{
    const detail = await fetchBlobDetail(name);
    renderBlobDetail(detail);
  }} catch (err) {{
    console.error(err);
    alert('Error loading blob detail: ' + err.message);
  }}
}}

document.addEventListener('DOMContentLoaded', loadBlobs);
</script>
</body>
</html>
"""


class ViewerRequestHandler(http.server.BaseHTTPRequestHandler):
    blob_dir: Path
    keypair: Keypair

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            self._serve_html()
        elif path == "/api/blobs":
            self._serve_blob_list()
        elif path.startswith("/api/blob/"):
            name = urllib.parse.unquote(path[len("/api/blob/"):])
            self._serve_blob_detail(name)
        else:
            self._404()

    def _serve_html(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(HTML_TEMPLATE.encode("utf-8"))

    def _serve_blob_list(self):
        blobs = find_blobs(self.blob_dir)
        results = []
        for blob in blobs:
            result = decrypt_and_verify_blob(blob, self.keypair.private_bytes())
            if result.get("error"):
                results.append({
                    "name": blob.name,
                    "error": result["error"],
                    "chain_valid": False,
                    "entry_count": 0,
                    "created_at": "",
                    "chain_head": "",
                    "chain_broken_at": None,
                })
            else:
                results.append({
                    "name": blob.name,
                    "chain_valid": result["chain_valid"],
                    "entry_count": result["entry_count"],
                    "created_at": result["created_at"],
                    "chain_head": result["chain_head"],
                    "chain_broken_at": result["chain_broken_at"],
                })

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({
            "blobs": results,
            "server_info": f"{self.server.server_address[0]}:{self.server.server_address[1]}",
            "analyst_info": self.keypair.algorithm,
        }).encode("utf-8"))

    def _serve_blob_detail(self, name: str):
        # Directory traversal protection: reject path separators and ..
        if ".." in name or "/" in name or "\\" in name or not name:
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Invalid blob name"}).encode("utf-8"))
            return
        blob_path = self.blob_dir / name
        # Resolve and confirm the path stays inside blob_dir
        try:
            resolved = blob_path.resolve()
            blob_dir_resolved = self.blob_dir.resolve()
            if not str(resolved).startswith(str(blob_dir_resolved) + os.sep) and resolved != blob_dir_resolved:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Access denied"}).encode("utf-8"))
                return
        except Exception:
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Invalid blob path"}).encode("utf-8"))
            return
        if not blob_path.exists() or not blob_path.name.endswith(BLOB_EXTENSION):
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Blob not found"}).encode("utf-8"))
            return

        result = decrypt_and_verify_blob(blob_path, self.keypair.private_bytes())
        if result.get("error"):
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": result["error"]}).encode("utf-8"))
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({
            "name": result["blob"],
            "chain_valid": result["chain_valid"],
            "entry_count": result["entry_count"],
            "created_at": result["created_at"],
            "chain_head": result["chain_head"],
            "chain_broken_at": result["chain_broken_at"],
            "entries": result["entries"],
        }).encode("utf-8"))

    def _404(self):
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"error": "Not found"}).encode("utf-8"))

    def log_message(self, format, *args):
        # Suppress default log messages
        pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def run_web_server(blob_dir: Path, keypair: Keypair, host: str = "127.0.0.1", port: int = 8080) -> None:
    class Handler(ViewerRequestHandler):
        blob_dir = blob_dir
        keypair = keypair

    server = ThreadedHTTPServer((host, port), Handler)
    print(f"[WEB] Zero-Trust Log Viewer running at http://{host}:{port}")
    print(f"[WEB] Serving blobs from: {blob_dir.resolve()}")
    print(f"[WEB] Analyst key: {keypair.algorithm} ({keypair.mode})")
    print("[WEB] Press Ctrl+C to stop")

    def shutdown(signum, frame):
        print("\n[WEB] Shutting down...")
        server.shutdown()

    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("[WEB] Stopped")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Zero-Trust Read-Only Log Viewer (CLI + optional local Web UI)"
    )
    parser.add_argument("--blob-dir", default="logs",
                        help="Directory containing .pqcblob files (default: logs)")
    parser.add_argument("--key", required=True,
                        help="Analyst keypair JSON (private key for decryption)")
    parser.add_argument("--serve", action="store_true",
                        help="Start local web UI on http://127.0.0.1:8080")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Web UI bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080,
                        help="Web UI port (default: 8080)")

    sub = parser.add_subparsers(dest="command", required=False)

    sub.add_parser("list", help="List all blobs with chain status")
    sub.add_parser("verify", help="Verify all blobs and print entries with badges")
    p_show = sub.add_parser("show", help="Show detailed view of a single blob")
    p_show.add_argument("blob", help="Blob filename (e.g., batch_20241217_120000_5.pqcblob)")

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    blob_dir = Path(args.blob_dir).resolve()
    if not blob_dir.exists():
        print(f"[ERROR] Blob directory not found: {blob_dir}")
        return 1

    try:
        keypair = Keypair.load(args.key)
    except Exception as exc:
        print(f"[ERROR] Failed to load keypair: {exc}")
        return 1

    print(f"[VIEWER] Analyst key: {keypair.algorithm} ({keypair.mode})")
    print(f"[VIEWER] Blob directory: {blob_dir}")

    if args.serve:
        run_web_server(blob_dir, keypair, args.host, args.port)
        return 0

    # Default to 'list' if no subcommand given
    command = args.command or "list"

    if command == "list":
        return cli_list(blob_dir, keypair)
    elif command == "verify":
        return cli_verify(blob_dir, keypair)
    elif command == "show":
        return cli_show(blob_dir, keypair, args.blob)
    else:
        print(f"[ERROR] Unknown command: {command}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
