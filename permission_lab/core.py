"""Local, synthetic fixture generation and role-scoped acquisition."""
from __future__ import annotations
import json
from pathlib import Path
from .evidence import ingest, sha256, verify


def generate(root: Path) -> None:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    records = root / "records"
    records.mkdir(exist_ok=True)
    items = [
        ("public", "loan_terms.txt", "Synthetic loan terms, example interest 10 percent per year. No real institution."),
        ("public", "privacy_notice.txt", "Synthetic privacy notice and retention policy."),
        ("restricted", "internal_memo.txt", "Synthetic internal memo. Test-only internal classification."),
        ("restricted", "sample_contract.txt", "Synthetic contract, customer name: TEST CUSTOMER, account: TEST-0001."),
        ("deleted", "draft_revision.txt", "Synthetic deleted draft recovered only from authorized backup."),
    ]
    manifest = []
    for classification, filename, contents in items:
        path = records / classification / filename
        path.parent.mkdir(exist_ok=True)
        path.write_text(contents + "\n", encoding="utf-8")
        manifest.append({"classification": classification, "relative_path": str(path.relative_to(root)),
                         "sha256": sha256(path.read_bytes())})
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def collect(root: Path, vault: Path, roles: set[str], include_backup: bool = False) -> list[dict]:
    root, vault = Path(root), Path(vault)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    found = []
    for item in manifest:
        level = item["classification"]
        permitted = level == "public" or (level == "restricted" and "investigator" in roles) or (
            level == "deleted" and "investigator" in roles and include_backup)
        if not permitted:
            continue
        relative = Path(item["relative_path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe relative path")
        source = (root / relative).resolve()
        if not source.is_relative_to(root.resolve()):
            raise ValueError("Path escapes fixture root")
        content = source.read_bytes()
        if sha256(content) != item["sha256"]:
            raise ValueError("Fixture integrity mismatch: " + relative.as_posix())
        result = ingest(vault, source=relative.as_posix(), content=content, classification=level,
                        actor="lab-collector", media_type="text/plain", title=relative.name, collector="fixture")
        found.append(result)
    vault.mkdir(parents=True, exist_ok=True)
    (vault / "collection-report.json").write_text(json.dumps(found, indent=2), encoding="utf-8")
    return found
