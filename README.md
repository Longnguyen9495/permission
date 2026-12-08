# Permission Lab — synthetic digital evidence PoC

A small **fully offline** testbed demonstrating access-controlled collection, authorized backup recovery, SHA-256 integrity verification and an SQLite evidence index. **No external websites are contacted.** All sample identities and documents are fictional.

## Requirements
Python 3.10+; standard library only.

## Run

```bash
python -m permission_lab.cli generate /tmp/permission-fixture
python -m permission_lab.cli collect /tmp/permission-fixture /tmp/permission-public --role public
python -m permission_lab.cli verify /tmp/permission-public
python -m permission_lab.cli collect /tmp/permission-fixture /tmp/permission-investigator --role investigator --include-backup
python -m permission_lab.cli verify /tmp/permission-investigator
python -m unittest discover -s tests -v
```

## Test matrix

| Role | Public | Restricted | Synthetic deleted backup |
|---|---|---|---|
| public | Allowed | Denied | Denied |
| investigator | Allowed | Allowed | Denied unless `--include-backup` |
| investigator + authorized backup | Allowed | Allowed | Allowed |

The collector reads local fixture paths from the manifest; checks source SHA-256; stores content-addressed bytes in `objects/`; records an acquisition timestamp in `evidence.sqlite`; and writes `collection-report.json`. Verification checks for changed or missing objects.

## Scope and limitations

- This is a demonstration, **not a production forensic acquisition system** and not an allegation against a company.
- No malware, password bypass, exploitation, credential harvesting, remote crawler or hidden-file extraction.
- Role and backup flags simulate permissions; they do not provide authentication.
- Production requires authenticated operators, signed chain-of-custody, trusted time, immutable storage, auditable authorization, retention policy and legal review.
- The tool has **no URL input** and cannot be pointed at f88.vn or any third-party website.
