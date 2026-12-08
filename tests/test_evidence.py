import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from permission_lab.evidence import add_custody_note, connect, ingest, list_artifacts, list_custody, verify


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Path(self.tmp.name) / "vault"

    def ingest(self, content=b"original bytes", source="https://example.org/file.pdf"):
        return ingest(self.vault, source=source, content=content, classification="public",
                      actor="test-agent", media_type="application/pdf", collector="public-web")

    def test_idempotent_collection(self):
        a = self.ingest()
        b = self.ingest()
        self.assertTrue(a["new"])
        self.assertFalse(b["new"])
        self.assertEqual(len(list_artifacts(self.vault)), 1)
        self.assertEqual(len(list_custody(self.vault)), 1)

    def test_changed_document_is_new_version(self):
        a = self.ingest()
        b = self.ingest(content=b"revised bytes")
        self.assertNotEqual(a["sha256"], b["sha256"])
        self.assertEqual(verify(self.vault)["verified"], 2)
        self.assertEqual(verify(self.vault)["custody"]["events"], 2)

    def test_antivirus_blocked_object_reports_failure_without_crashing(self):
        self.ingest()
        with patch.object(Path, "read_bytes", side_effect=PermissionError("Antivirus blocked read")):
            result = verify(self.vault)
        self.assertEqual(result["verified"], 0)
        self.assertEqual(result["failed"], ["https://example.org/file.pdf"])
        self.assertTrue(result["custody"]["valid"])

    def test_custody_note_and_verification(self):
        record = self.ingest()
        add_custody_note(self.vault, actor="case-officer", action="REVIEW", note="Reviewed test exhibit",
                         digest=record["sha256"])
        result = verify(self.vault)
        self.assertTrue(result["custody"]["valid"])
        self.assertEqual(result["custody"]["events"], 2)

    def test_custody_edit_detected(self):
        self.ingest()
        conn = sqlite3.connect(self.vault / "evidence.sqlite")
        conn.execute("UPDATE custody SET event_json=? WHERE id=1", ('{"sequence":1,"action":"HANDOFF"}',))
        conn.commit()
        conn.close()
        self.assertFalse(verify(self.vault)["custody"]["valid"])

    def test_signed_custody_hmac(self):
        with patch.dict(os.environ, {"PERMISSION_LAB_AUDIT_KEY": "lab-test-only-secret"}):
            self.ingest()
            report = verify(self.vault)
            self.assertTrue(report["custody"]["valid"])
            self.assertEqual(report["custody"]["signed_events"], 1)
        self.assertFalse(verify(self.vault)["custody"]["valid"])

    def test_legacy_v1_import_preserves_records(self):
        self.vault.mkdir()
        data = b"legacy"
        digest = hashlib.sha256(data).hexdigest()
        objects = self.vault / "objects"
        objects.mkdir()
        (objects / digest).write_bytes(data)
        conn = sqlite3.connect(self.vault / "evidence.sqlite")
        conn.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY, source TEXT UNIQUE, classification TEXT, sha256 TEXT, collected_at TEXT)")
        conn.execute("INSERT INTO evidence(source,classification,sha256,collected_at) VALUES(?,?,?,?)",
                     ("public/legacy.txt", "public", digest, "2026-12-08T00:00:00+00:00"))
        conn.commit()
        conn.close()
        self.assertEqual(verify(self.vault)["verified"], 1)
        self.assertEqual(verify(self.vault)["custody"]["events"], 1)
        self.assertEqual(verify(self.vault)["custody"]["events"], 1)

    def test_invalid_action_rejected(self):
        with self.assertRaises(ValueError):
            add_custody_note(self.vault, actor="agent", action="DELETE", note="bad")

    def test_missing_artifact_detected(self):
        record = self.ingest()
        (self.vault / "objects" / record["sha256"]).unlink()
        self.assertEqual(verify(self.vault)["failed"], [record["source"]])

    def test_unaudited_insert_detected(self):
        self.ingest()
        conn = sqlite3.connect(self.vault / "evidence.sqlite")
        conn.execute("INSERT INTO artifacts(source,classification,sha256,collected_at,actor,media_type,title,collector) VALUES(?,?,?,?,?,?,?,?)",
                     ("https://example.org/unlogged.pdf", "public", "0" * 64,
                      "2026-12-08T00:00:00+00:00", "attacker", "application/pdf", "unlogged", "unknown"))
        conn.commit()
        conn.close()
        self.assertFalse(verify(self.vault)["custody"]["valid"])
