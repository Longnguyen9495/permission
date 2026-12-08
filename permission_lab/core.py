"""Offline synthetic evidence collection. No target URL fetching or exploit facilities."""
from __future__ import annotations
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()

def generate(root: Path) -> None:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    records = root / 'records'
    records.mkdir(exist_ok=True)
    items = [
        ('public', 'loan_terms.txt', 'Synthetic loan terms, example interest 10 percent per year. No real institution.'),
        ('public', 'privacy_notice.txt', 'Synthetic privacy notice and retention policy.'),
        ('restricted', 'internal_memo.txt', 'Synthetic internal memo. Test-only internal classification.'),
        ('restricted', 'sample_contract.txt', 'Synthetic contract, customer name: TEST CUSTOMER, account: TEST-0001.'),
        ('deleted', 'draft_revision.txt', 'Synthetic deleted draft recovered only from authorized backup.'),
    ]
    manifests = []
    for classification, filename, contents in items:
        path = records / classification / filename
        path.parent.mkdir(exist_ok=True)
        path.write_text(contents + '\n', encoding='utf-8')
        manifests.append({'classification': classification, 'relative_path': str(path.relative_to(root)), 'sha256': sha256(path.read_bytes())})
    (root / 'manifest.json').write_text(json.dumps(manifests, indent=2), encoding='utf-8')

def collect(root: Path, vault: Path, roles: set[str], include_backup: bool = False) -> list[dict]:
    root, vault = Path(root), Path(vault)
    vault.mkdir(parents=True, exist_ok=True)
    manifests = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    conn = sqlite3.connect(vault / 'evidence.sqlite')
    conn.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, source TEXT UNIQUE, classification TEXT, sha256 TEXT, collected_at TEXT)')
    found = []
    for item in manifests:
        level = item['classification']
        permitted = level == 'public' or (level == 'restricted' and 'investigator' in roles) or (level == 'deleted' and 'investigator' in roles and include_backup)
        if not permitted:
            continue
        relative = Path(item['relative_path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('Unsafe relative path')
        source = (root / relative).resolve()
        if not source.is_relative_to(root.resolve()):
            raise ValueError('Path escapes fixture root')
        content = source.read_bytes()
        digest = sha256(content)
        if digest != item['sha256']:
            raise ValueError('Fixture integrity mismatch: ' + relative.as_posix())
        blob = vault / 'objects' / digest
        blob.parent.mkdir(exist_ok=True)
        if blob.exists() and sha256(blob.read_bytes()) != digest:
            raise ValueError('Evidence vault object tampered')
        if not blob.exists():
            blob.write_bytes(content)
        event = {'source': relative.as_posix(), 'classification': level, 'sha256': digest, 'collected_at': utcnow()}
        conn.execute('INSERT OR IGNORE INTO evidence (source,classification,sha256,collected_at) VALUES (?,?,?,?)', tuple(event.values()))
        found.append(event)
    conn.commit()
    conn.close()
    (vault / 'collection-report.json').write_text(json.dumps(found, indent=2), encoding='utf-8')
    return found

def verify(vault: Path) -> dict:
    vault = Path(vault)
    conn = sqlite3.connect(vault / 'evidence.sqlite')
    records = conn.execute('SELECT source,sha256 FROM evidence ORDER BY source').fetchall()
    conn.close()
    failed = [source for source,digest in records if not (vault / 'objects' / digest).is_file() or sha256((vault / 'objects' / digest).read_bytes()) != digest]
    return {'total': len(records), 'verified': len(records)-len(failed), 'failed': failed}
