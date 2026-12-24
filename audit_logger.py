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
import stat
import sys
import threading
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from .crypto_core import (
        Keypair,
        _resolve_passphrase,
        encrypt_for_recipient,
        is_encrypted_keypair_file,
    )
except ImportError:
    from crypto_core import (
        Keypair,
        _resolve_passphrase,
        encrypt_for_recipient,
        is_encrypted_keypair_file,
    )

GENESIS_HASH = "0" * 64
HASH_VERSION = 2
DB_NAME = "audit_cache.db"
BLOB_PREFIX = "batch_"
BLOB_EXTENSION = ".pqcblob"


def _chmod_owner_only(path: Path) -> None:
    """Best-effort chmod 0600 for local audit cache DB on POSIX systems."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _is_safe_blob_name(name: str) -> bool:
    return bool(name) and ".." not in name and "/" not in name and "\\" not in name and "\x00" not in name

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
        if not blob_path.exists() or not _is_safe_blob_name(blob_path.name):
            return False
        dest = self.mock_cloud_dir / blob_path.name
        dest.write_bytes(blob_path.read_bytes())
        print(f"[MOCK-CLOUD] Uploaded {blob_path.name} -> {dest}")
        return True

    def download(self, blob_name: str) -> Optional[bytes]:
        if not _is_safe_blob_name(blob_name):
            return None
        base = self.mock_cloud_dir.resolve()
        dest = (self.mock_cloud_dir / blob_name).resolve()
        if not dest.is_relative_to(base):
            return None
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
        _chmod_owner_only(self.db_path)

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
    def compute_entry_hash(
        prev_hash: str,
        timestamp: str,
        event_json: str,
        event_type: str = "",
        hash_version: int = HASH_VERSION,
    ) -> str:
        if hash_version == 1:
            payload = prev_hash + timestamp + event_json
        else:
            payload = json.dumps(
                [prev_hash, timestamp, event_type, event_json],
                separators=(",", ":"),
            )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _get_last_hash_unlocked(self) -> str:
        conn = self._connect()
        row = conn.execute(
            "SELECT entry_hash FROM audit_entries ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row["entry_hash"] if row else GENESIS_HASH

    def _get_last_hash(self) -> str:
        with self._lock:
            return self._get_last_hash_unlocked()

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------
    def log_event(
        self,
        event_type: str,
        event: Dict[str, Any],
        timestamp: Optional[str] = None,
    ) -> int:
        """Append a new event atomically to the hash-chained SQLite cache.

        Returns the new row id.
        """
        if not isinstance(event_type, str) or not event_type:
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(event, dict):
            raise ValueError("event must be a JSON object (dict)")
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        event_json = self._canonical_event(event)
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        conn = self._connect()
        with self._lock:
            prev_hash = self._get_last_hash_unlocked()
            entry_hash = self.compute_entry_hash(
                prev_hash, timestamp, event_json, event_type=event_type
            )
            cur = conn.execute(
                """
                INSERT INTO audit_entries
                (timestamp, event_type, event_json, prev_hash, entry_hash,
                 encrypted, synced, blob_path, created_at)
                VALUES (?, ?, ?, ?, ?, 0, 0, NULL, ?)
                """,
                (timestamp, event_type, event_json, prev_hash, entry_hash, created_at),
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

    def verify_chain(self, hash_version: int = HASH_VERSION) -> Dict[str, Any]:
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
                entry.prev_hash,
                entry.timestamp,
                entry.event_json,
                event_type=entry.event_type,
                hash_version=hash_version,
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
    def get_pending(
        self,
        limit: Optional[int] = None,
        include_encrypted: bool = False,
    ) -> List[LogEntry]:
        """Return unencrypted (and unsynced) entries, oldest first.

        Set `include_encrypted=True` to include entries that were encrypted into
        a local blob whose upload has not yet succeeded.
        """
        conn = self._connect()
        with self._lock:
            if include_encrypted:
                if limit is not None:
                    rows = conn.execute(
                        "SELECT * FROM audit_entries WHERE synced = 0 ORDER BY id ASC LIMIT ?",
                        (limit,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM audit_entries WHERE synced = 0 ORDER BY id ASC"
                    ).fetchall()
            else:
                if limit is not None:
                    rows = conn.execute(
                        "SELECT * FROM audit_entries "
                        "WHERE encrypted = 0 AND synced = 0 "
                        "ORDER BY id ASC LIMIT ?",
                        (limit,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM audit_entries "
                        "WHERE encrypted = 0 AND synced = 0 "
                        "ORDER BY id ASC"
                    ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def batch_and_encrypt(
        self,
        recipient_public_key_bytes: bytes,
        batch_size: Optional[int] = None,
        blob_name: Optional[str] = None,
        sync_adapter: Optional[CloudSyncAdapter] = None,
        mode: Optional[str] = None,
        recipient_classical_kem_public_key_bytes: Optional[bytes] = None,
        recipient_key_id: Optional[str] = None,
        signer: Optional[Keypair] = None,
    ) -> Optional[Path]:
        """Collect unencrypted pending entries, encrypt them as a batch, write a
        .pqcblob, record its path, mark entries as encrypted, and optionally
        upload via sync_adapter.

        Returns the blob path, or None if nothing pending.
        """
        with self._lock:
            pending = self.get_pending(limit=batch_size)
            if not pending:
                print("[AUDIT] No pending entries to batch.")
                return None

            # Build batch payload with cross-blob chain linkage metadata.
            now = datetime.now(timezone.utc)
            batch = {
                "hash_version": HASH_VERSION,
                "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "entry_count": len(pending),
                "first_id": pending[0].id,
                "last_id": pending[-1].id,
                "prev_chain_head": pending[0].prev_hash,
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

            # Encrypt with Hybrid X25519+ML-KEM-768 (or PQC / X25519) + HKDF-SHA256 + AES-256-GCM.
            package = encrypt_for_recipient(
                batch_bytes,
                recipient_public_key_bytes,
                mode=mode,
                recipient_classical_kem_public_key_bytes=recipient_classical_kem_public_key_bytes,
                recipient_key_id=recipient_key_id,
                signer=signer,
            )

            if blob_name is None:
                ts = now.strftime("%Y%m%d_%H%M%S_%f")
                suffix = uuid.uuid4().hex[:6]
                blob_name = f"{BLOB_PREFIX}{ts}_{len(pending)}_{suffix}{BLOB_EXTENSION}"
            elif not _is_safe_blob_name(blob_name):
                raise ValueError(f"Invalid blob name: {blob_name!r}")

            blob_path = self.log_dir / blob_name
            blob_path.write_text(package.to_json(), encoding="utf-8")
            signed_tag = " (signed)" if signer is not None else ""
            print(
                f"[AUDIT] Encrypted batch of {len(pending)} entry(ies) "
                f"[{package.mode}]{signed_tag} -> {blob_path}"
            )

            # Mark entries encrypted and persist blob_path so failed uploads can be retried.
            conn = self._connect()
            conn.executemany(
                "UPDATE audit_entries SET encrypted = 1, blob_path = ? WHERE id = ?",
                [(str(blob_path), e.id) for e in pending],
            )
            conn.commit()

        # Optional cloud sync (outside DB write lock for responsiveness).
        if sync_adapter is not None:
            if sync_adapter.upload(blob_path):
                with self._lock:
                    conn.executemany(
                        "UPDATE audit_entries SET synced = 1 WHERE id = ?",
                        [(e.id,) for e in pending],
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

    def sync_pending_blobs(self, sync_adapter: CloudSyncAdapter) -> int:
        """Retry uploading encrypted-but-unsynced local .pqcblob files.

        Returns the number of blobs successfully uploaded.
        """
        conn = self._connect()
        with self._lock:
            rows = conn.execute(
                """
                SELECT DISTINCT blob_path FROM audit_entries
                WHERE encrypted = 1 AND synced = 0 AND blob_path IS NOT NULL
                """
            ).fetchall()

        uploaded = 0
        for row in rows:
            blob_path = Path(row["blob_path"])
            if blob_path.exists() and sync_adapter.upload(blob_path):
                with self._lock:
                    conn.execute(
                        "UPDATE audit_entries SET synced = 1 WHERE blob_path = ?",
                        (row["blob_path"],),
                    )
                    conn.commit()
                uploaded += 1
        return uploaded

    # ------------------------------------------------------------------
    # Background batcher (optional)
    # ------------------------------------------------------------------
    def start_background_batcher(
        self,
        recipient_public_key_bytes: bytes,
        interval_seconds: float = 30.0,
        batch_size: Optional[int] = 50,
        sync_adapter: Optional[CloudSyncAdapter] = None,
        mode: Optional[str] = None,
        recipient_classical_kem_public_key_bytes: Optional[bytes] = None,
        recipient_key_id: Optional[str] = None,
        signer: Optional[Keypair] = None,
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
                        mode=mode,
                        recipient_classical_kem_public_key_bytes=recipient_classical_kem_public_key_bytes,
                        recipient_key_id=recipient_key_id,
                        signer=signer,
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
    parser.add_argument(
        "--log-dir",
        default="logs",
        help="Directory for SQLite cache and .pqcblob files (default: logs)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_log = sub.add_parser("log", help="Log a test event")
    p_log.add_argument("event_type", help="Event type string")
    p_log.add_argument("event_json", help="Event JSON string or @file")
    p_log.set_defaults(func=_cmd_log)

    p_verify = sub.add_parser("verify", help="Verify the hash chain")
    p_verify.set_defaults(func=_cmd_verify)

    p_batch = sub.add_parser("batch", help="Batch + encrypt pending entries")
    p_batch.add_argument(
        "--pub",
        required=True,
        help="Recipient public key bundle JSON (with KEM public key, from crypto_core)",
    )
    p_batch.add_argument(
        "--sign-key",
        default=None,
        help="Optional sender signing keypair JSON for Encrypt-then-Sign blob authentication",
    )
    p_batch.add_argument(
        "--sign-passphrase-env",
        default=None,
        help="Env var holding passphrase if --sign-key is encrypted",
    )
    p_batch.add_argument("--batch-size", type=int, default=None)
    p_batch.add_argument("--mock-sync", action="store_true", help="Also upload via LocalMockSync")
    p_batch.set_defaults(func=_cmd_batch)

    p_sync = sub.add_parser("sync", help="Retry uploading encrypted unsynced blobs via LocalMockSync")
    p_sync.set_defaults(func=_cmd_sync)

    p_entries = sub.add_parser("entries", help="List recent entries")
    p_entries.add_argument("--limit", type=int, default=20)
    p_entries.set_defaults(func=_cmd_entries)

    return parser


def _cmd_log(args):
    event_str = args.event_json
    if event_str.startswith("@"):
        event = json.loads(Path(event_str[1:]).read_text(encoding="utf-8"))
    else:
        event = json.loads(event_str)

    logger = AuditLogger(log_dir=args.log_dir)
    try:
        logger.log_event(args.event_type, event)
    finally:
        logger.close()
    return 0


def _cmd_verify(args):
    logger = AuditLogger(log_dir=args.log_dir)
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
    kem_pub = kp.kem_public_bytes()
    signer: Optional[Keypair] = None
    if args.sign_key:
        passphrase = _resolve_passphrase(
            passphrase_env=args.sign_passphrase_env,
            prompt_decrypt=is_encrypted_keypair_file(args.sign_key)
            and not args.sign_passphrase_env,
        )
        signer = Keypair.load(args.sign_key, passphrase=passphrase)

    logger = AuditLogger(log_dir=args.log_dir)
    try:
        adapter = (
            LocalMockSync(Path(args.log_dir) / "mock_cloud")
            if args.mock_sync
            else None
        )
        logger.batch_and_encrypt(
            kem_pub,
            batch_size=args.batch_size,
            sync_adapter=adapter,
            mode=kp.mode,
            recipient_classical_kem_public_key_bytes=kp.classical_kem_public_bytes(),
            recipient_key_id=kp.key_id,
            signer=signer,
        )
    finally:
        logger.close()
    return 0


def _cmd_sync(args):
    logger = AuditLogger(log_dir=args.log_dir)
    try:
        adapter = LocalMockSync(Path(args.log_dir) / "mock_cloud")
        count = logger.sync_pending_blobs(adapter)
        print(f"[AUDIT] Uploaded {count} pending blob(s).")
    finally:
        logger.close()
    return 0


def _cmd_entries(args):
    logger = AuditLogger(log_dir=args.log_dir)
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
    try:
        return args.func(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
