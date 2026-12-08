"""Content-addressed evidence vault and hash-chained custody journal.

This is a demonstration. A hash chain without an independently held signed
checkpoint cannot by itself prove provenance or prevent malicious rewriting.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def connect(vault: Path) -> sqlite3.Connection:
    vault = Path(vault)
    vault.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(vault / "evidence.sqlite")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("""CREATE TABLE IF NOT EXISTS artifacts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL,
        classification TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        collected_at TEXT NOT NULL,
        actor TEXT NOT NULL,
        media_type TEXT NOT NULL,
        title TEXT NOT NULL,
        collector TEXT NOT NULL,
        UNIQUE(source,sha256)
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS custody (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_json TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        signature TEXT
    )""")
    # Preserve records from the first, fully offline version of the lab.
    legacy = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence'").fetchone()
    if legacy:
        for row in conn.execute("SELECT source,classification,sha256,collected_at FROM evidence"):
            exists = conn.execute("SELECT 1 FROM artifacts WHERE source=? AND sha256=?", (row["source"], row["sha256"])).fetchone()
            if not exists:
                conn.execute("""INSERT INTO artifacts
                    (source,classification,sha256,collected_at,actor,media_type,title,collector)
                    VALUES (?,?,?,?,?,?,?,?)""", (row["source"], row["classification"], row["sha256"], row["collected_at"],
                    "legacy-import", "application/octet-stream", Path(row["source"]).name, "fixture-v1"))
                _append(conn, "IMPORT_LEGACY", "legacy-import", row["source"], row["sha256"], {"origin": "v1 index"})
    conn.commit()
    return conn


def _append(conn: sqlite3.Connection, action: str, actor: str, source: str, digest: str, details: dict[str, Any]) -> dict:
    previous = conn.execute("SELECT event_hash FROM custody ORDER BY id DESC LIMIT 1").fetchone()
    count = conn.execute("SELECT COUNT(*) FROM custody").fetchone()[0]
    event = {
        "sequence": count + 1,
        "recorded_at": utcnow(),
        "action": action,
        "actor": actor,
        "source": source,
        "sha256": digest,
        "details": details,
        "previous_hash": previous["event_hash"] if previous else "0" * 64,
    }
    payload = _canonical(event)
    event_hash = sha256(payload)
    key = os.environ.get("PERMISSION_LAB_AUDIT_KEY", "").encode("utf-8")
    signature = hmac.new(key, payload, hashlib.sha256).hexdigest() if key else None
    conn.execute("INSERT INTO custody(event_json,event_hash,signature) VALUES(?,?,?)",
                 (payload.decode("utf-8"), event_hash, signature))
    return {**event, "event_hash": event_hash, "signed": signature is not None}


def ingest(vault: Path, *, source: str, content: bytes, classification: str, actor: str,
           media_type: str = "application/octet-stream", title: str = "", collector: str = "fixture") -> dict:
    """Store original bytes once and journal their acquisition without modifying existing originals."""
    if not source or not actor or not isinstance(content, bytes):
        raise ValueError("source, actor and byte content are required")
    digest = sha256(content)
    vault = Path(vault)
    obj = vault / "objects" / digest
    obj.parent.mkdir(parents=True, exist_ok=True)
    if obj.exists():
        if sha256(obj.read_bytes()) != digest:
            raise ValueError("Stored evidence object failed SHA-256 validation")
    else:
        obj.write_bytes(content)
    conn = connect(vault)
    try:
        exists = conn.execute("SELECT id FROM artifacts WHERE source=? AND sha256=?", (source, digest)).fetchone()
        if not exists:
            conn.execute("""INSERT INTO artifacts
                (source,classification,sha256,collected_at,actor,media_type,title,collector)
                VALUES (?,?,?,?,?,?,?,?)""", (source, classification, digest, utcnow(), actor, media_type, title, collector))
            _append(conn, "ACQUIRE", actor, source, digest,
                    {"classification": classification, "media_type": media_type, "collector": collector})
        conn.commit()
        return {"source": source, "classification": classification, "sha256": digest,
                "new": not bool(exists), "actor": actor}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def add_custody_note(vault: Path, *, actor: str, action: str, note: str, digest: str = "") -> dict:
    if action not in {"REVIEW", "HANDOFF", "EXPORT", "VERIFY"}:
        raise ValueError("Unknown custody action")
    if not actor.strip() or not note.strip() or len(note) > 2000:
        raise ValueError("A named actor and a short note are required")
    conn = connect(vault)
    try:
        if digest and not conn.execute("SELECT 1 FROM artifacts WHERE sha256=?", (digest,)).fetchone():
            raise ValueError("Unknown evidence SHA-256")
        event = _append(conn, action, actor, "", digest, {"note": note})
        conn.commit()
        return event
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def list_artifacts(vault: Path) -> list[dict]:
    conn = connect(vault)
    try:
        return [dict(row) for row in conn.execute("SELECT * FROM artifacts ORDER BY id DESC")]
    finally:
        conn.close()


def list_custody(vault: Path) -> list[dict]:
    conn = connect(vault)
    try:
        return [{**json.loads(row["event_json"]), "event_hash": row["event_hash"],
                 "signed": bool(row["signature"])}
                for row in conn.execute("SELECT * FROM custody ORDER BY id DESC")]
    finally:
        conn.close()


def verify(vault: Path) -> dict:
    vault = Path(vault)
    conn = connect(vault)
    try:
        artifacts = [dict(row) for row in conn.execute("SELECT * FROM artifacts ORDER BY id")]
        events = list(conn.execute("SELECT * FROM custody ORDER BY id"))
    finally:
        conn.close()
    failed = []
    for row in artifacts:
        obj = vault / "objects" / row["sha256"]
        try:
            intact = obj.is_file() and sha256(obj.read_bytes()) == row["sha256"]
        except OSError:
            # Antivirus may block access to an indexed test object.
            intact = False
        if not intact:
            failed.append(row["source"])
    problems = []
    acquired: set[tuple[str, str]] = set()
    prior = "0" * 64
    key = os.environ.get("PERMISSION_LAB_AUDIT_KEY", "").encode("utf-8")
    for index, row in enumerate(events, 1):
        try:
            event = json.loads(row["event_json"])
            payload = _canonical(event)
            if event["sequence"] != index or event["previous_hash"] != prior or sha256(payload) != row["event_hash"]:
                problems.append(f"Invalid custody chain at event {index}")
            if event["action"] in ("ACQUIRE", "IMPORT_LEGACY"):
                acquired.add((event["source"], event["sha256"]))
            if row["signature"] and (not key or not hmac.compare_digest(hmac.new(key, payload, hashlib.sha256).hexdigest(), row["signature"])):
                problems.append(f"HMAC verification failed or key unavailable at event {index}")
        except (KeyError, ValueError, TypeError):
            problems.append(f"Unreadable custody event {index}")
        prior = row["event_hash"]
    for record in artifacts:
        if (record["source"], record["sha256"]) not in acquired:
            problems.append(f"Evidence index has no acquisition event: {record['source']}")
    signed = sum(bool(e["signature"]) for e in events)
    return {"total": len(artifacts), "verified": len(artifacts) - len(failed), "failed": failed,
            "custody": {"valid": not problems, "events": len(events), "signed_events": signed,
                        "errors": problems, "head": prior}}
