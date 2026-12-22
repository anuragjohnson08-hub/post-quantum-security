#!/usr/bin/env python3
"""
viewer_app.py - Zero-Trust Read-Only Log Viewer
================================================

Part of: Post-Quantum Security & Anti-Tamper System

Usage
-----
CLI (no server):
  python viewer_app.py --blob-dir logs --key keys/dev_keypair.json list
  python viewer_app.py --blob-dir logs --key keys/dev_keypair.json verify
  python viewer_app.py --blob-dir logs --key keys/dev_keypair.json show batch_20241217_120000_5.pqcblob

Local Web UI (served on http://127.0.0.1:8080):
  python viewer_app.py --serve --blob-dir logs --key keys/dev_keypair.json

Security model
--------------
* Analyst provides their **individual revocable private key** (with ML-KEM-768 /
  X25519 KEM key for decryption). No shared master password exists.
* Each .pqcblob is decrypted with the analyst's KEM private key via ML-KEM-768
  (or X25519) + HKDF-SHA256 + AES-256-GCM (header bound as AAD).
* The SHA-256 hash chain is verified end-to-end across all blobs using
  audit_logger.py logic.
* Events are displayed with [VALID] or [TAMPERED] badges per entry.
* Read-only: write, delete, and modify HTTP methods return 405 Method Not Allowed.
"""

from __future__ import annotations

import argparse
import http.server
import json
import signal
import socketserver
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from .audit_logger import AuditLogger, BLOB_EXTENSION, GENESIS_HASH, HASH_VERSION
    from .crypto_core import (
        EncryptedPackage,
        Keypair,
        _resolve_passphrase,
        decrypt_for_recipient,
        is_encrypted_keypair_file,
        verify_encrypted_package_signature,
    )
except ImportError:
    from audit_logger import AuditLogger, BLOB_EXTENSION, GENESIS_HASH, HASH_VERSION
    from crypto_core import (
        EncryptedPackage,
        Keypair,
        _resolve_passphrase,
        decrypt_for_recipient,
        is_encrypted_keypair_file,
        verify_encrypted_package_signature,
    )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    event_json: str,
    event_type: str = "",
    hash_version: int = HASH_VERSION,
) -> str:
    return AuditLogger.compute_entry_hash(
        prev_hash,
        timestamp,
        event_json,
        event_type=event_type,
        hash_version=hash_version,
    )


def safe_blob_path(blob_dir: Path, blob_name: str) -> Optional[Path]:
    """Validate blob filename and resolve strictly inside blob_dir.

    Returns the resolved Path if safe and ending with `.pqcblob`, else None.
    """
    if (
        not blob_name
        or ".." in blob_name
        or "/" in blob_name
        or "\\" in blob_name
        or "\x00" in blob_name
        or not blob_name.endswith(BLOB_EXTENSION)
    ):
        return None
    try:
        blob_dir_resolved = blob_dir.resolve()
        candidate = (blob_dir_resolved / blob_name).resolve()
        if not candidate.is_relative_to(blob_dir_resolved) or candidate == blob_dir_resolved:
            return None
        return candidate
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Core decryption & verification logic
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
        try:
            parsed_event: Any = json.loads(self.event_json)
        except Exception:
            parsed_event = {"_raw": self.event_json, "_parse_error": True}
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "event": parsed_event,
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
    expected_prev_hash: Optional[str] = None,
    analyst_classical_kem_private_key_bytes: Optional[bytes] = None,
    expected_key_id: Optional[str] = None,
    trusted_signer: Optional[Keypair] = None,
) -> Dict[str, Any]:
    """Decrypt a .pqcblob and verify its optional package signature + hash chain.

    When `trusted_signer` is provided, verifies the Encrypt-then-Sign signature
    against that exact signer key **before** attempting decryption.
    """
    package_signature_status: Optional[bool] = None
    package_mode: Optional[str] = None
    package_key_id: Optional[str] = None

    try:
        blob_text = blob_path.read_text(encoding="utf-8")
        package = EncryptedPackage.from_json(blob_text)
        package_mode = package.mode
        package_key_id = package.key_id

        if trusted_signer is not None:
            sig_ok = verify_encrypted_package_signature(package, trusted_signer=trusted_signer)
            package_signature_status = sig_ok
            if not sig_ok:
                raise ValueError("Package signature missing or invalid for pinned --signer-pub")
        elif package.signature_b64:
            sig_ok = verify_encrypted_package_signature(package, trusted_signer=None)
            package_signature_status = sig_ok
            if not sig_ok:
                raise ValueError("Package Encrypt-then-Sign signature verification failed")

        if expected_key_id and package.key_id and package.key_id != expected_key_id:
            raise ValueError(
                f"Recipient key_id mismatch: blob expects {package.key_id}, got {expected_key_id}"
            )

        batch_bytes = decrypt_for_recipient(
            package,
            analyst_private_key_bytes,
            recipient_classical_kem_private_key_bytes=analyst_classical_kem_private_key_bytes,
        )
        batch = json.loads(batch_bytes.decode("utf-8"))
        if not isinstance(batch, dict):
            raise ValueError("Decrypted batch payload must be a JSON object")
    except Exception as exc:
        return {
            "blob": blob_path.name,
            "error": f"Decryption/auth failed: {exc}",
            "mode": package_mode,
            "key_id": package_key_id,
            "package_signed": package_signature_status,
            "created_at": "",
            "entry_count": 0,
            "first_id": None,
            "last_id": None,
            "prev_chain_head": None,
            "chain_head": None,
            "final_chain_ok": False,
            "links_from_genesis": False,
            "chain_broken_at": None,
            "chain_valid": False,
            "entries": [],
        }

    entries_raw = batch.get("entries", [])
    if not isinstance(entries_raw, list):
        return {
            "blob": blob_path.name,
            "error": "Invalid batch format: entries is not a list",
            "mode": package_mode,
            "key_id": package_key_id,
            "package_signed": package_signature_status,
            "created_at": batch.get("created_at", ""),
            "entry_count": 0,
            "first_id": None,
            "last_id": None,
            "prev_chain_head": batch.get("prev_chain_head"),
            "chain_head": batch.get("chain_head"),
            "final_chain_ok": False,
            "links_from_genesis": False,
            "chain_broken_at": None,
            "chain_valid": False,
            "entries": [],
        }

    hash_version = int(batch.get("hash_version", 1))
    chain_head = batch.get("chain_head")
    declared_prev_head = batch.get("prev_chain_head")

    if expected_prev_hash is not None:
        anchor_prev = expected_prev_hash
    elif declared_prev_head is not None:
        anchor_prev = declared_prev_head
    elif entries_raw and isinstance(entries_raw[0], dict):
        anchor_prev = entries_raw[0].get("prev_hash", GENESIS_HASH)
    else:
        anchor_prev = GENESIS_HASH

    decrypted: List[DecryptedEntry] = []
    prev_hash = anchor_prev
    chain_broken_at: Optional[int] = None

    for idx, e in enumerate(entries_raw):
        if not isinstance(e, dict):
            if chain_broken_at is None:
                chain_broken_at = idx
            continue

        entry_id = e.get("id", idx)
        ts = str(e.get("timestamp", ""))
        event_type = str(e.get("event_type", ""))
        event_json = e.get("event_json", "")
        entry_prev = str(e.get("prev_hash", ""))
        entry_hash = str(e.get("entry_hash", ""))

        event_json_ok = isinstance(event_json, str)
        if event_json_ok:
            try:
                json.loads(event_json)
            except Exception:
                event_json_ok = False
        else:
            event_json = str(event_json)

        expected_hash = compute_entry_hash(
            entry_prev,
            ts,
            event_json,
            event_type=event_type,
            hash_version=hash_version,
        )
        hash_ok = (expected_hash == entry_hash) and event_json_ok
        chain_ok = entry_prev == prev_hash
        entry_valid = hash_ok and chain_ok

        if not entry_valid and chain_broken_at is None:
            chain_broken_at = entry_id

        decrypted.append(
            DecryptedEntry(
                id=entry_id,
                timestamp=ts,
                event_type=event_type,
                event_json=event_json,
                prev_hash=entry_prev,
                entry_hash=entry_hash,
                hash_ok=hash_ok,
                chain_ok=chain_ok,
                valid=entry_valid,
            )
        )
        prev_hash = entry_hash

    if entries_raw:
        final_chain_ok = bool(chain_head) and (prev_hash == chain_head)
    else:
        final_chain_ok = True

    first_prev = decrypted[0].prev_hash if decrypted else anchor_prev
    links_from_genesis = first_prev == GENESIS_HASH
    prev_head_matches = (
        declared_prev_head == first_prev if declared_prev_head is not None else True
    )
    if expected_prev_hash is not None and declared_prev_head is not None:
        prev_head_matches = prev_head_matches and (declared_prev_head == expected_prev_hash)

    chain_valid = (
        chain_broken_at is None
        and final_chain_ok
        and prev_head_matches
    )

    return {
        "blob": blob_path.name,
        "mode": package_mode,
        "key_id": package_key_id,
        "package_signed": package_signature_status,
        "hash_version": hash_version,
        "created_at": batch.get("created_at", ""),
        "entry_count": len(entries_raw),
        "first_id": batch.get("first_id", decrypted[0].id if decrypted else None),
        "last_id": batch.get("last_id", decrypted[-1].id if decrypted else None),
        "prev_chain_head": first_prev,
        "chain_head": chain_head,
        "final_chain_ok": final_chain_ok,
        "links_from_genesis": links_from_genesis,
        "chain_broken_at": chain_broken_at,
        "chain_valid": chain_valid,
        "entries": [d.to_dict() for d in decrypted],
    }


def find_blobs(blob_dir: Path) -> List[Path]:
    if not blob_dir.exists():
        return []
    return sorted(blob_dir.glob(f"*{BLOB_EXTENSION}"))


def verify_blob_chain(
    blob_dir: Path,
    keypair: Keypair,
    trusted_signer: Optional[Keypair] = None,
) -> Dict[str, Any]:
    """Decrypt all blobs and verify optional package signatures + cross-blob chain."""
    blobs = find_blobs(blob_dir)
    if not blobs:
        return {"blobs": [], "cross_chain_valid": True, "error_count": 0}

    kem_priv = keypair.kem_private_bytes()
    cl_kem_priv = keypair.classical_kem_private_bytes()
    decoded: List[Dict[str, Any]] = []
    for blob in blobs:
        decoded.append(
            decrypt_and_verify_blob(
                blob,
                kem_priv,
                expected_prev_hash=None,
                analyst_classical_kem_private_key_bytes=cl_kem_priv,
                expected_key_id=keypair.key_id,
                trusted_signer=trusted_signer,
            )
        )

    ok_blobs = [b for b in decoded if not b.get("error")]
    err_blobs = [b for b in decoded if b.get("error")]
    ok_blobs.sort(
        key=lambda b: (
            b["first_id"] if isinstance(b.get("first_id"), int) else float("inf"),
            b["blob"],
        )
    )

    expected_prev = GENESIS_HASH
    cross_chain_valid = len(err_blobs) == 0

    for b in ok_blobs:
        prev_ok = b.get("prev_chain_head") == expected_prev
        b["cross_link_ok"] = prev_ok
        if not prev_ok:
            b["chain_valid"] = False
            if b["chain_broken_at"] is None and b["entries"]:
                b["chain_broken_at"] = b["entries"][0]["id"]
            cross_chain_valid = False
        if not b["chain_valid"]:
            cross_chain_valid = False
        if b.get("chain_head"):
            expected_prev = b["chain_head"]

    for b in err_blobs:
        b["cross_link_ok"] = False

    return {
        "blobs": ok_blobs + err_blobs,
        "cross_chain_valid": cross_chain_valid,
        "error_count": len(err_blobs),
    }


# ---------------------------------------------------------------------------
# CLI mode
# ---------------------------------------------------------------------------
def cli_list(
    blob_dir: Path, keypair: Keypair, trusted_signer: Optional[Keypair] = None
) -> int:
    blobs = find_blobs(blob_dir)
    if not blobs:
        print(f"[INFO] No .pqcblob files found in {blob_dir}")
        return 0

    summary = verify_blob_chain(blob_dir, keypair, trusted_signer=trusted_signer)
    print(f"Found {len(blobs)} blob(s) in {blob_dir}:")
    for result in summary["blobs"]:
        if result.get("error"):
            print(f"  {TAMPERED_ICON} {result['blob']}: {result['error']}")
        else:
            status = "VALID" if result["chain_valid"] else "TAMPERED"
            icon = VALID_ICON if result["chain_valid"] else TAMPERED_ICON
            sig_tag = " [SIGNED]" if result.get("package_signed") is True else ""
            mode_tag = f" [{result.get('mode')}]" if result.get("mode") else ""
            link_note = "" if result.get("cross_link_ok", True) else " (CHAIN LINK BROKEN)"
            print(
                f"  {icon} {result['blob']} — {result['entry_count']} entries — "
                f"{status}{mode_tag}{sig_tag}{link_note}"
            )
    return 0 if summary["cross_chain_valid"] else 1


def cli_verify(
    blob_dir: Path, keypair: Keypair, trusted_signer: Optional[Keypair] = None
) -> int:
    blobs = find_blobs(blob_dir)
    if not blobs:
        print(f"[INFO] No .pqcblob files found in {blob_dir}")
        return 0

    summary = verify_blob_chain(blob_dir, keypair, trusted_signer=trusted_signer)
    for result in summary["blobs"]:
        if result.get("error"):
            print(f"[ERROR] {result['blob']}: {result['error']}")
            continue

        sig_note = " | signed=OK" if result.get("package_signed") is True else ""
        print(
            f"Blob: {result['blob']} ({result['entry_count']} entries | "
            f"mode={result.get('mode')}{sig_note})"
        )
        for entry in result["entries"]:
            badge = entry["badge"]
            print(f"  {badge} id={entry['id']} ts={entry['timestamp']} type={entry['event_type']}")
        if not result.get("cross_link_ok", True):
            print(f"  {TAMPERED_ICON} Cross-blob chain link broken before {result['blob']}")
        if not result.get("final_chain_ok", True):
            print(f"  {TAMPERED_ICON} Final chain_head mismatch in {result['blob']}")
        elif not result["chain_valid"] and result.get("chain_broken_at") is not None:
            print(f"  {TAMPERED_ICON} Chain broken at entry id={result['chain_broken_at']}")

    return 0 if summary["cross_chain_valid"] else 1


def cli_show(
    blob_dir: Path,
    keypair: Keypair,
    blob_name: str,
    trusted_signer: Optional[Keypair] = None,
) -> int:
    blob_path = safe_blob_path(blob_dir, blob_name)
    if blob_path is None:
        print(f"[ERROR] Invalid blob name: {blob_name}")
        return 1
    if not blob_path.exists():
        print(f"[ERROR] Blob not found: {blob_path}")
        return 1

    result = decrypt_and_verify_blob(
        blob_path,
        keypair.kem_private_bytes(),
        analyst_classical_kem_private_key_bytes=keypair.classical_kem_private_bytes(),
        expected_key_id=keypair.key_id,
        trusted_signer=trusted_signer,
    )
    if result.get("error"):
        print(f"[ERROR] {result['error']}")
        return 1

    chain_head = result.get("chain_head")
    head_preview = f"{chain_head[:16]}..." if chain_head else "—"
    print(f"Blob: {result['blob']}")
    print(f"Mode: {result.get('mode')} | Package signed: {result.get('package_signed')}")
    print(f"Created: {result['created_at']}")
    print(f"Entries: {result['entry_count']}")
    print(f"Chain head: {head_preview}")
    print(f"Links from genesis: {result['links_from_genesis']}")
    print(f"Chain valid: {result['chain_valid']}")
    print()
    for entry in result["entries"]:
        print(f"  {entry['badge']} id={entry['id']} ts={entry['timestamp']} type={entry['event_type']}")
        print(f"    prev_hash: {entry['prev_hash'][:16]}...")
        print(f"    entry_hash: {entry['entry_hash'][:16]}...")
        print(f"    event: {entry['event']}")
    return 0 if result["chain_valid"] else 1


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
.summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px;}}
.summary-card{{background:{CARD_BG};border:1px solid {BORDER_DIM};border-radius:10px;padding:14px;}}
.summary-label{{font-size:0.7rem;text-transform:uppercase;letter-spacing:0.05em;color:{TEXT_MUTED};}}
.summary-value{{font-size:1.35rem;font-weight:700;margin-top:4px;}}
.card{{
  background:{CARD_BG};border:1px solid {BORDER_DIM};
  border-radius:12px;padding:20px;margin-bottom:16px;
  backdrop-filter:blur(4px);
}}
.card-header{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px;}}
.card-title{{font-weight:600;font-size:1rem;}}
.search-input{{
  background:{BG_BLACK};color:{FG_WHITE};border:1px solid {BORDER_DIM};
  border-radius:8px;padding:8px 12px;font-size:0.85rem;min-width:220px;
}}
.search-input:focus{{outline:none;border-color:{PRIMARY_ORANGE};}}
.badge{{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 10px;border-radius:999px;font-size:0.75rem;font-weight:600;
}}
.badge-valid{{background:rgba(74,222,128,0.15);color:{VALID_GREEN};border:1px solid {VALID_GREEN};}}
.badge-tampered{{background:rgba(248,113,113,0.15);color:{TAMPERED_RED};border:1px solid {TAMPERED_RED};}}
.meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px;}}
.meta-item{{background:{BG_BLACK};border:1px solid {BORDER_DIM};border-radius:8px;padding:12px;}}
.meta-label{{font-size:0.7rem;text-transform:uppercase;letter-spacing:0.05em;color:{TEXT_MUTED};margin-bottom:4px;}}
.meta-value{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.85rem;word-break:break-all;}}
.entry-list{{max-height:420px;overflow-y:auto;}}
.entry{{display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center;padding:12px;border-bottom:1px solid {BORDER_DIM};}}
.entry-clickable{{cursor:pointer;transition:background 0.15s;}}
.entry-clickable:hover{{background:#1c1c1c;}}
.entry:last-child{{border-bottom:none;}}
.entry-meta{{display:flex;flex-direction:column;gap:2px;}}
.entry-type{{font-weight:600;font-size:0.9rem;word-break:break-all;}}
.entry-time{{font-size:0.7rem;color:{TEXT_MUTED};font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
.entry-hash{{font-size:0.65rem;color:{TEXT_MUTED};font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
.entry-json{{background:{BG_BLACK};border:1px solid {BORDER_DIM};border-radius:8px;padding:10px;font-size:0.75rem;max-height:140px;overflow:auto;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
.error-text{{color:{TAMPERED_RED};font-size:0.75rem;}}
.empty{{text-align:center;color:{TEXT_MUTED};padding:32px;}}
.refresh-btn{{
  background:{PRIMARY_ORANGE};color:{BG_BLACK};border:none;
  padding:8px 18px;border-radius:8px;font-weight:600;cursor:pointer;
  transition:filter 0.15s;
}}
.refresh-btn:hover{{filter:brightness(1.1);}}
.refresh-btn:disabled{{opacity:0.5;cursor:not-allowed;}}
.status-bar{{display:flex;gap:16px;flex-wrap:wrap;margin-top:16px;padding:12px;background:{CARD_BG};border:1px solid {BORDER_DIM};border-radius:8px;font-size:0.8rem;color:{TEXT_MUTED};}}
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
    <p class="subtitle">Read-only &bull; Analyst KEM key &bull; Cross-blob hash-chain verified</p>
  </header>

  <div class="summary-grid">
    <div class="summary-card"><div class="summary-label">Blobs</div><div class="summary-value" id="sumBlobs">0</div></div>
    <div class="summary-card"><div class="summary-label">Valid Blobs</div><div class="summary-value" id="sumValid" style="color:{VALID_GREEN};">0</div></div>
    <div class="summary-card"><div class="summary-label">Tampered / Errors</div><div class="summary-value" id="sumTampered" style="color:{TAMPERED_RED};">0</div></div>
    <div class="summary-card"><div class="summary-label">Chain Status</div><div class="summary-value" id="sumChain">—</div></div>
  </div>

  <div class="card">
    <div class="card-header">
      <span class="card-title">Blob Index</span>
      <button class="refresh-btn" id="refreshBtn" type="button">↻ Refresh</button>
    </div>
    <div id="blobList" class="entry-list"></div>
  </div>

  <div id="detailCard" class="card" style="display:none;">
    <div class="card-header">
      <span class="card-title" id="detailTitle">Blob Details</span>
      <input class="search-input" id="entryFilter" type="search" placeholder="Filter events by type or text...">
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
let currentEntries = [];

function escapeHtml(value) {{
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}}

async function fetchBlobList() {{
  const res = await fetch('/api/blobs');
  if (!res.ok) throw new Error('Failed to fetch blob list (HTTP ' + res.status + ')');
  return res.json();
}}

async function fetchBlobDetail(name) {{
  const res = await fetch('/api/blob/' + encodeURIComponent(name));
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) throw new Error(data.error || ('Failed to fetch blob detail (HTTP ' + res.status + ')'));
  return data;
}}

function renderBlobList(blobs) {{
  const container = document.getElementById('blobList');
  if (blobs.length === 0) {{
    container.innerHTML = '<div class="empty">No .pqcblob files found in the log directory.</div>';
    return;
  }}
  container.innerHTML = blobs.map(b => {{
    const valid = Boolean(b.chain_valid);
    const errLine = b.error ? `<span class="error-text">${{escapeHtml(b.error)}}</span>` : '';
    const linkWarn = (!b.error && b.cross_link_ok === false)
      ? `<span class="error-text">Cross-blob chain link broken</span>` : '';
    const modeTag = b.mode ? ` &bull; ${{escapeHtml(b.mode)}}` : '';
    const sigTag = b.package_signed === true ? ' &bull; SIGNED' : '';
    const head = b.chain_head ? escapeHtml(String(b.chain_head).slice(0, 12) + '...') : '—';
    return `
      <div class="entry entry-clickable" data-blob="${{escapeHtml(b.name)}}">
        <span class="badge ${{valid ? 'badge-valid' : 'badge-tampered'}}">
          ${{valid ? '✅ VALID' : '❌ TAMPERED'}}
        </span>
        <div class="entry-meta">
          <span class="entry-type">${{escapeHtml(b.name)}}</span>
          <span class="entry-time">${{escapeHtml(b.entry_count)}} entries &bull; ${{escapeHtml(b.created_at || '—')}}${{modeTag}}${{sigTag}}</span>
          ${{errLine}}${{linkWarn}}
        </div>
        <span class="entry-hash">head: ${{head}}</span>
      </div>
    `;
  }}).join('');
}}

function renderEntries(entries) {{
  const listEl = document.getElementById('entryList');
  const query = (document.getElementById('entryFilter').value || '').trim().toLowerCase();
  const filtered = query
    ? entries.filter(e =>
        String(e.event_type || '').toLowerCase().includes(query) ||
        JSON.stringify(e.event || {{}}).toLowerCase().includes(query) ||
        String(e.timestamp || '').toLowerCase().includes(query)
      )
    : entries;

  if (filtered.length === 0) {{
    listEl.innerHTML = '<div class="empty">No matching entries.</div>';
    return;
  }}
  listEl.innerHTML = filtered.map(e => {{
    const eventText = escapeHtml(JSON.stringify(e.event, null, 2));
    const hashPreview = escapeHtml(String(e.entry_hash || '').slice(0, 12) + '...');
    return `
      <div class="entry">
        <span class="badge ${{e.valid ? 'badge-valid' : 'badge-tampered'}}">
          ${{e.valid ? '✅ VALID' : '❌ TAMPERED'}}
        </span>
        <div class="entry-meta">
          <span class="entry-type">${{escapeHtml(e.event_type)}}</span>
          <span class="entry-time">${{escapeHtml(e.timestamp)}}</span>
          <span class="entry-hash">id: ${{escapeHtml(e.id)}} &bull; hash: ${{hashPreview}}</span>
        </div>
        <div class="entry-json" style="flex:1 1 300px;">${{eventText}}</div>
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
    <div class="meta-item"><div class="meta-label">Created</div><div class="meta-value">${{escapeHtml(detail.created_at || '—')}}</div></div>
    <div class="meta-item"><div class="meta-label">Entries</div><div class="meta-value">${{escapeHtml(detail.entry_count)}}</div></div>
    <div class="meta-item"><div class="meta-label">Chain Head</div><div class="meta-value">${{escapeHtml(detail.chain_head || '—')}}</div></div>
    <div class="meta-item"><div class="meta-label">Broken At</div><div class="meta-value">${{detail.chain_broken_at !== null && detail.chain_broken_at !== undefined ? escapeHtml(detail.chain_broken_at) : '—'}}</div></div>
  `;

  currentEntries = Array.isArray(detail.entries) ? detail.entries : [];
  renderEntries(currentEntries);
}}

async function loadBlobs() {{
  const btn = document.getElementById('refreshBtn');
  btn.disabled = true;
  btn.textContent = '↻ Loading...';
  try {{
    const data = await fetchBlobList();
    const blobs = data.blobs || [];
    const validCount = blobs.filter(b => b.chain_valid).length;
    const tamperedCount = blobs.length - validCount;
    document.getElementById('blobCount').textContent = blobs.length;
    document.getElementById('sumBlobs').textContent = blobs.length;
    document.getElementById('sumValid').textContent = validCount;
    document.getElementById('sumTampered').textContent = tamperedCount;
    const chainEl = document.getElementById('sumChain');
    chainEl.textContent = data.cross_chain_valid ? 'VALID' : 'BROKEN';
    chainEl.style.color = data.cross_chain_valid ? '{VALID_GREEN}' : '{TAMPERED_RED}';
    document.getElementById('serverInfo').textContent = data.server_info;
    document.getElementById('analystInfo').textContent = data.analyst_info;
    renderBlobList(blobs);
  }} catch (err) {{
    document.getElementById('blobList').innerHTML =
      `<div class="empty error-text">Error loading blobs: ${{escapeHtml(err.message)}}</div>`;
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
    document.getElementById('detailCard').style.display = 'block';
    document.getElementById('detailTitle').textContent = name;
    document.getElementById('entryList').innerHTML =
      `<div class="empty error-text">Error loading blob detail: ${{escapeHtml(err.message)}}</div>`;
  }}
}}

document.addEventListener('DOMContentLoaded', () => {{
  document.getElementById('refreshBtn').addEventListener('click', loadBlobs);
  document.getElementById('entryFilter').addEventListener('input', () => renderEntries(currentEntries));
  document.getElementById('blobList').addEventListener('click', (ev) => {{
    const row = ev.target.closest('[data-blob]');
    if (row) loadDetail(row.getAttribute('data-blob'));
  }});
  loadBlobs();
}});
</script>
</body>
</html>
"""


class ViewerRequestHandler(http.server.BaseHTTPRequestHandler):
    blob_dir: Path
    keypair: Keypair
    trusted_signer: Optional[Keypair] = None

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "connect-src 'self'; img-src 'self' data:",
        )

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _host_allowed(self) -> bool:
        bound_host = self.server.server_address[0]
        if bound_host not in ("127.0.0.1", "localhost", "::1"):
            return True
        host_header = (self.headers.get("Host") or "").strip().lower()
        if not host_header:
            return True
        hostname = host_header.split(":")[0]
        return hostname in ("127.0.0.1", "localhost", "[::1]")

    def _method_not_allowed(self) -> None:
        self._send_json(405, {"error": "Method not allowed: viewer is strictly read-only"})

    do_POST = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed

    def do_GET(self):
        if not self._host_allowed():
            self._send_json(403, {"error": "Forbidden host header"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._serve_html()
        elif path == "/favicon.ico":
            self.send_response(204)
            self._send_security_headers()
            self.end_headers()
        elif path == "/api/blobs":
            self._serve_blob_list()
        elif path.startswith("/api/blob/"):
            name = urllib.parse.unquote(path[len("/api/blob/"):])
            self._serve_blob_detail(name)
        else:
            self._send_json(404, {"error": "Not found"})

    def _serve_html(self):
        body = HTML_TEMPLATE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _serve_blob_list(self):
        summary = verify_blob_chain(
            self.blob_dir, self.keypair, trusted_signer=self.trusted_signer
        )
        results = []
        for result in summary["blobs"]:
            results.append(
                {
                    "name": result["blob"],
                    "error": result.get("error"),
                    "mode": result.get("mode"),
                    "key_id": result.get("key_id"),
                    "package_signed": result.get("package_signed"),
                    "chain_valid": result["chain_valid"],
                    "cross_link_ok": result.get("cross_link_ok", True),
                    "entry_count": result["entry_count"],
                    "created_at": result["created_at"],
                    "chain_head": result["chain_head"],
                    "chain_broken_at": result["chain_broken_at"],
                }
            )

        analyst_label = f"{self.keypair.algorithm} / {self.keypair.kem_algorithm or 'no-kem'}"
        self._send_json(
            200,
            {
                "blobs": results,
                "cross_chain_valid": summary["cross_chain_valid"],
                "server_info": f"{self.server.server_address[0]}:{self.server.server_address[1]}",
                "analyst_info": analyst_label,
            },
        )

    def _serve_blob_detail(self, name: str):
        blob_path = safe_blob_path(self.blob_dir, name)
        if blob_path is None:
            self._send_json(400, {"error": "Invalid blob name"})
            return
        if not blob_path.exists():
            self._send_json(404, {"error": "Blob not found"})
            return

        result = decrypt_and_verify_blob(
            blob_path,
            self.keypair.kem_private_bytes(),
            analyst_classical_kem_private_key_bytes=self.keypair.classical_kem_private_bytes(),
            expected_key_id=self.keypair.key_id,
            trusted_signer=self.trusted_signer,
        )
        if result.get("error"):
            self._send_json(500, {"error": result["error"]})
            return

        self._send_json(
            200,
            {
                "name": result["blob"],
                "mode": result.get("mode"),
                "key_id": result.get("key_id"),
                "package_signed": result.get("package_signed"),
                "chain_valid": result["chain_valid"],
                "entry_count": result["entry_count"],
                "created_at": result["created_at"],
                "chain_head": result["chain_head"],
                "chain_broken_at": result["chain_broken_at"],
                "links_from_genesis": result["links_from_genesis"],
                "entries": result["entries"],
            },
        )

    def log_message(self, format, *args):
        # Suppress default access log messages
        pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def run_web_server(
    blob_dir: Path,
    keypair: Keypair,
    host: str = "127.0.0.1",
    port: int = 8080,
    trusted_signer: Optional[Keypair] = None,
) -> None:
    class Handler(ViewerRequestHandler):
        pass

    Handler.blob_dir = blob_dir
    Handler.keypair = keypair
    Handler.trusted_signer = trusted_signer

    server = ThreadedHTTPServer((host, port), Handler)
    print(f"[WEB] Zero-Trust Log Viewer running at http://{host}:{port}")
    print(f"[WEB] Serving blobs from: {blob_dir.resolve()}")
    print(f"[WEB] Analyst key: {keypair.algorithm} / {keypair.kem_algorithm} ({keypair.mode})")
    if trusted_signer is not None:
        print(f"[WEB] Pinned blob signer key_id: {trusted_signer.key_id}")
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
                        help="Analyst keypair JSON (with KEM private key for decryption)")
    parser.add_argument("--passphrase-env", default=None,
                        help="Env var holding passphrase if --key is encrypted at rest")
    parser.add_argument("--signer-pub", default=None,
                        help="Optional pinned sender public key bundle JSON to enforce signed blobs")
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
        passphrase = _resolve_passphrase(
            passphrase_env=args.passphrase_env,
            prompt_decrypt=is_encrypted_keypair_file(args.key) and not args.passphrase_env,
        )
        keypair = Keypair.load(args.key, passphrase=passphrase)
        keypair.kem_private_bytes()
        if keypair.mode == "HYBRID" and keypair.classical_kem_private_bytes() is None:
            raise ValueError("HYBRID keypair missing classical X25519 KEM private key")
    except Exception as exc:
        print(f"[ERROR] Failed to load analyst KEM keypair: {exc}")
        return 1

    trusted_signer: Optional[Keypair] = None
    if args.signer_pub:
        try:
            trusted_signer = Keypair.load(args.signer_pub)
        except Exception as exc:
            print(f"[ERROR] Failed to load pinned --signer-pub key: {exc}")
            return 1

    print(f"[VIEWER] Analyst key: {keypair.algorithm} / {keypair.kem_algorithm} ({keypair.mode})")
    print(f"[VIEWER] Blob directory: {blob_dir}")

    if args.serve:
        run_web_server(blob_dir, keypair, args.host, args.port, trusted_signer=trusted_signer)
        return 0

    command = args.command or "list"

    if command == "list":
        return cli_list(blob_dir, keypair, trusted_signer=trusted_signer)
    elif command == "verify":
        return cli_verify(blob_dir, keypair, trusted_signer=trusted_signer)
    elif command == "show":
        return cli_show(blob_dir, keypair, args.blob, trusted_signer=trusted_signer)
    else:
        print(f"[ERROR] Unknown command: {command}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
