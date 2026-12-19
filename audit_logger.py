#!/usr/bin/env python3
"""
audit_logger.py - Encrypted, Tamper-Proof Action Logger
=======================================================

Part of: Post-Quantum Security & Anti-Tamper System

Design
------
* Local SQLite cache at logs/audit_cache.db.
* SHA-256 hash chain: entry_hash = SHA256(prev_hash + timestamp + event_json).
  Any edit or deletion of a past entry breaks the chain at that point, and all
  subsequent entries fail verification.
* Periodic batching: pending entries are collected, serialized, and encrypted
  with ML-KEM-768 + AES-256-GCM (via crypto_core.py) into unreadable
  .pqcblob files inside logs/.
* CloudSyncAdapter base class + LocalMockSync for pluggable S3 / R2 / Supabase
  later — swap the adapter without rewriting the logger.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import threading
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from .crypto_core import Keypair, encrypt_for_recipient
except ImportError:
    from crypto_core import Keypair, encrypt_for_recipient

GENESIS_HASH = "0" * 64
DB_NAME = "audit_cache.db"
BLOB_PREFIX = "batch_"
BLOB_EXTENSION = ".pqcblob"

LOGGING_TABLE_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    encrypted INTEGER DEFAULT 0,
    synced INTEGER DEFAULT 0,
    blob_path TEXT,
    created_at TEXT NOT NULL
);
"""

INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_audit_pending
ON audit_entries(encrypted, synced);
"""


@dataclass
class LogEntry:
    id: Optional[int]
    timestamp: str
    event_type: str
    event_json: str
    prev_hash: str
    entry_hash: str
    encrypted: bool
    synced: bool
    blob_path: Optional[str]
    created_at: str


class CloudSyncAdapter:
    """Pluggable cloud-sync interface.

    Subclass this to upload .pqcblob files to S3, Cloudflare R2, Supabase, or
    any other storage backend. The logger itself never needs to change.
    """

    def upload(self, blob_path: str | Path) -> bool:
        """Upload a .pqcblob file. Return True on success."""
        raise NotImplementedError

    def download(self, blob_name: str) -> Optional[bytes]:
        """Download a .pqcblob file by name. Return bytes or None."""
        raise NotImplementedError

    def list_blobs(self) -> List[str]:
        """List available .pqcblob blob names in the remote store."""
        raise NotImplementedError


class LocalMockSync(CloudSyncAdapter):
    """Mock cloud sync that copies .pqcblob files to a local directory.

    Use this for development/testing. Later, swap in an S3/R2/Supabase
    adapter without changing the logger.
    """

    def __init__(self, mock_cloud_dir: str | Path = "logs/mock_cloud"):
        self.mock_cloud_dir = Path(mock_cloud_dir)
        self.mock_cloud_dir.mkdir(parents=True, exist_ok=True)

    def upload(self, blob_path: str | Path) -> bool:
        blob_path = Path(blob_path)
        if not blob_path.exists():
            return False
        dest = self.mock_cloud_dir / blob_path.name
        dest.write_bytes(blob_path.read_bytes())
        print(f"[MOCK-CLOUD] Uploaded {blob_path.name} -> {dest}")
        return True

    def download(self, blob_name: str) -> Optional[bytes]:
        dest = self.mock_cloud_dir / blob_name
        if dest.exists():
            return dest.read_bytes()
        return None

    def list_blobs(self) -> List[str]:
        return sorted(p.name for p in self.mock_cloud_dir.glob("*.pqcblob"))


class AuditLogger:
    """Encrypted, tamper-evident local action logger."""

    def __init__(
        self,
        log_dir: str | Path = "logs",
        db_name: str = DB_NAME,
    ) -> None:
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.log_dir / db_name
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    # ------------------------------------------------------------------
    # Database
    # ------------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _init_db(self) -> None:
        conn = self._connect()
        with self._lock:
            conn.executescript(LOGGING_TABLE_SCHEMA + INDEX_SQL)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    # ------------------------------------------------------------------
    # Hash chain
    # ------------------------------------------------------------------
    @staticmethod
    def _canonical_event(event: Dict[str, Any]) -> str:
        return json.dumps(event, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def compute_entry_hash(prev_hash: str, timestamp: str, event_json: str) -> str:
        payload = prev_hash + timestamp + event_json
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _get_last_hash(self) -> str:
        conn = self._connect()
        with self._lock:
            row = conn.execute(
                "SELECT entry_hash FROM audit_entries ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return row["entry_hash"] if row else GENESIS_HASH

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------
    def log_event(
        self,
        event_type: str,
        event: Dict[str, Any],
        timestamp: Optional[str] = None,
    ) -> int:
        """Append a new event to the hash-chained SQLite cache.

        Returns the new row id.
        """
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        event_json = self._canonical_event(event)
        prev_hash = self._get_last_hash()
        entry_hash = self.compute_entry_hash(prev_hash, timestamp, event_json)

        conn = self._connect()
        with self._lock:
            cur = conn.execute(
                """
                INSERT INTO audit_entries
                (timestamp, event_type, event_json, prev_hash, entry_hash,
                 encrypted, synced, blob_path, created_at)
                VALUES (?, ?, ?, ?, ?, 0, 0, NULL, ?)
                """,
                (timestamp, event_type, event_json, prev_hash, entry_hash,
                 datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
            )
            conn.commit()
            entry_id = cur.lastrowid

        print(f"[AUDIT] {event_type} -> {entry_hash[:16]}... (id={entry_id})")
        return entry_id

    def log_tamper_attempt(self, detail: str) -> int:
        """Convenience: log a detected tamper event."""
        return self.log_event("tamper_detected", {"detail": detail})

    def log_session_start(self, token_id: str) -> int:
        return self.log_event("session_start", {"token_id": token_id})

    def log_session_end(self, token_id: str, reason: str) -> int:
        return self.log_event("session_end", {"token_id": token_id, "reason": reason})

    def log_lock_event(self, reason: str) -> int:
        return self.log_event("workstation_lock", {"reason": reason})

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------
    def get_all_entries(self) -> List[LogEntry]:
        conn = self._connect()
        with self._lock:
            rows = conn.execute(
                "SELECT * FROM audit_entries ORDER BY id ASC"
            ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def _row_to_entry(self, row: sqlite3.Row) -> LogEntry:
        return LogEntry(
            id=row["id"],
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            event_json=row["event_json"],
            prev_hash=row["prev_hash"],
            entry_hash=row["entry_hash"],
            encrypted=bool(row["encrypted"]),
            synced=bool(row["synced"]),
            blob_path=row["blob_path"],
            created_at=row["created_at"],
        )

    def verify_chain(self) -> Dict[str, Any]:
        """Verify the full SHA-256 hash chain.

        Returns a dict with:
          - valid: bool
          - broken_at: Optional[int] (first broken entry id)
          - total_entries: int
          - details: list of per-entry results
        """
        entries = self.get_all_entries()
        details: List[Dict[str, Any]] = []
        prev_hash = GENESIS_HASH
        broken_at: Optional[int] = None

        for entry in entries:
            expected = self.compute_entry_hash(
                entry.prev_hash, entry.timestamp, entry.event_json
            )
            hash_ok = expected == entry.entry_hash
            chain_ok = entry.prev_hash == prev_hash
            entry_valid = hash_ok and chain_ok

            if not entry_valid and broken_at is None:
                broken_at = entry.id

            details.append(
                {
                    "id": entry.id,
                    "timestamp": entry.timestamp,
                    "event_type": entry.event_type,
                    "hash_ok": hash_ok,
                    "chain_ok": chain_ok,
                    "valid": entry_valid,
                    "expected_hash": expected,
                    "stored_hash": entry.entry_hash,
                    "stored_prev_hash": entry.prev_hash,
                    "expected_prev_hash": prev_hash,
                }
            )

            prev_hash = entry.entry_hash

        return {
            "valid": broken_at is None,
            "broken_at": broken_at,
            "total_entries": len(entries),
            "details": details,
        }

    # ------------------------------------------------------------------
    # Batching + encryption
    # ------------------------------------------------------------------
    def get_pending(self, limit: Optional[int] = None) -> List[LogEntry]:
        """Return unencrypted, unsynced entries, oldest first."""
        conn = self._connect()
        with self._lock:
            if limit is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM audit_entries
                    WHERE synced = 0
                    ORDER BY id ASC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM audit_entries
                    WHERE synced = 0
                    ORDER BY id ASC
                    """
                ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def batch_and_encrypt(
        self,
        recipient_public_key_bytes: bytes,
        batch_size: Optional[int] = None,
        blob_name: Optional[str] = None,
        sync_adapter: Optional[CloudSyncAdapter] = None,
    ) -> Optional[Path]:
        """Collect pending entries, encrypt them as a batch, write a .pqcblob,
        mark entries as encrypted, and optionally upload via sync_adapter.

        Returns the blob path, or None if nothing pending.
        """
        pending = self.get_pending(limit=batch_size)
        if not pending:
            print("[AUDIT] No pending entries to batch.")
            return None

        # Build batch payload.
        batch = {
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "entry_count": len(pending),
            "entries": [
                {
                    "id": e.id,
                    "timestamp": e.timestamp,
                    "event_type": e.event_type,
                    "event_json": e.event_json,
                    "prev_hash": e.prev_hash,
                    "entry_hash": e.entry_hash,
                }
                for e in pending
            ],
            "chain_head": pending[-1].entry_hash,
        }
        batch_bytes = json.dumps(
            batch, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

        # Encrypt with ML-KEM-768 + AES-256-GCM via crypto_core.
        package = encrypt_for_recipient(batch_bytes, recipient_public_key_bytes)

        if blob_name is None:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            blob_name = f"{BLOB_PREFIX}{ts}_{len(pending)}{BLOB_EXTENSION}"
        blob_path = self.log_dir / blob_name
        blob_path.write_text(package.to_json(), encoding="utf-8")
        print(f"[AUDIT] Encrypted batch of {len(pending)} entry(ies) -> {blob_path}")

        # Mark entries encrypted.
        conn = self._connect()
        with self._lock:
            conn.executemany(
                "UPDATE audit_entries SET encrypted = 1 WHERE id = ?",
                [(e.id,) for e in pending],
            )
            conn.commit()

        # Optional cloud sync.
        if sync_adapter is not None:
            if sync_adapter.upload(blob_path):
                with self._lock:
                    conn.executemany(
                        "UPDATE audit_entries SET synced = 1, blob_path = ? WHERE id = ?",
                        [(str(blob_path), e.id) for e in pending],
                    )
                    conn.commit()
                print(
                    f"[AUDIT] Batch uploaded via {sync_adapter.__class__.__name__}"
                )
            else:
                print(
                    "[AUDIT] Upload failed; entries marked encrypted but not synced."
                )

        return blob_path

    # ------------------------------------------------------------------
    # Background batcher (optional)
    # ------------------------------------------------------------------
    def start_background_batcher(
        self,
        recipient_public_key_bytes: bytes,
        interval_seconds: float = 30.0,
        batch_size: Optional[int] = 50,
        sync_adapter: Optional[CloudSyncAdapter] = None,
    ) -> threading.Thread:
        """Start a daemon thread that calls batch_and_encrypt every interval.

        Returns the thread. The thread carries a `stop_event` attribute so the
        caller can signal shutdown.
        """
        stop_event = threading.Event()

        def loop():
            while not stop_event.is_set():
                stop_event.wait(interval_seconds)
                if stop_event.is_set():
                    break
                try:
                    self.batch_and_encrypt(
                        recipient_public_key_bytes,
                        batch_size=batch_size,
                        sync_adapter=sync_adapter,
                    )
                except Exception as exc:  # keep thread alive
                    print(f"[AUDIT] Background batcher error: {exc}")

        thread = threading.Thread(target=loop, daemon=True, name="audit-batcher")
        thread.stop_event = stop_event  # type: ignore[attr-defined]
        thread.start()
        return thread


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        description="Encrypted, tamper-proof audit logger."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_log = sub.add_parser("log", help="Log a test event")
    p_log.add_argument("event_type", help="Event type string")
    p_log.add_argument("event_json", help="Event JSON string or @file")
    p_log.set_defaults(func=_cmd_log)

    p_verify = sub.add_parser("verify", help="Verify the hash chain")
    p_verify.set_defaults(func=_cmd_verify)

    p_batch = sub.add_parser("batch", help="Batch + encrypt pending entries")
    p_batch.add_argument("--pub", required=True, help="Recipient public key JSON (from crypto_core)")
    p_batch.add_argument("--batch-size", type=int, default=None)
    p_batch.add_argument("--mock-sync", action="store_true", help="Also upload via LocalMockSync")
    p_batch.set_defaults(func=_cmd_batch)

    p_entries = sub.add_parser("entries", help="List recent entries")
    p_entries.add_argument("--limit", type=int, default=20)
    p_entries.set_defaults(func=_cmd_entries)

    return parser


def _cmd_log(args):
    event_str = args.event_json
    if event_str.startswith("@"):
        event = json.loads(Path(event_str[1:]).read_text())
    else:
        event = json.loads(event_str)

    logger = AuditLogger()
    try:
        logger.log_event(args.event_type, event)
    finally:
        logger.close()
    return 0


def _cmd_verify(args):
    logger = AuditLogger()
    try:
        result = logger.verify_chain()
    finally:
        logger.close()

    print(f"Chain valid: {result['valid']}")
    print(f"Total entries: {result['total_entries']}")
    if result["broken_at"] is not None:
        print(f"First broken entry id: {result['broken_at']}")
    for d in result["details"][:10]:
        flag = "OK" if d["valid"] else "BROKEN"
        print(f"  [{flag}] id={d['id']} type={d['event_type']} ts={d['timestamp']}")
    return 0 if result["valid"] else 1


def _cmd_batch(args):
    kp = Keypair.load(args.pub)
    logger = AuditLogger()
    try:
        adapter = LocalMockSync() if args.mock_sync else None
        logger.batch_and_encrypt(
            kp.public_bytes(),
            batch_size=args.batch_size,
            sync_adapter=adapter,
        )
    finally:
        logger.close()
    return 0


def _cmd_entries(args):
    logger = AuditLogger()
    try:
        entries = logger.get_all_entries()
    finally:
        logger.close()

    for e in entries[-args.limit:]:
        enc = "E" if e.encrypted else "."
        syn = "S" if e.synced else "."
        print(f"{enc}{syn} id={e.id} ts={e.timestamp} type={e.event_type} hash={e.entry_hash[:12]}...")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
