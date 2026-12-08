"""Console entry point for fixture, public-source, custody and dashboard workflows."""
import argparse
import json
from pathlib import Path
from .core import collect, generate
from .dashboard import serve
from .evidence import add_custody_note, verify
from .public_crawler import crawl


def prepare_demo(fixture: Path, vault: Path) -> int:
    """Populate a dedicated sample vault without touching user evidence."""
    if not (fixture / "manifest.json").is_file():
        generate(fixture)
    items = collect(fixture, vault, {"investigator"}, include_backup=True)
    return len(items)


def main():
    p = argparse.ArgumentParser(description="Permission Lab: scoped public evidence and synthetic forensic fixtures")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("generate", "verify"):
        s = sub.add_parser(name)
        s.add_argument("directory", type=Path)
    c = sub.add_parser("collect", help="Collect synthetic local fixtures")
    c.add_argument("fixture", type=Path)
    c.add_argument("vault", type=Path)
    c.add_argument("--role", choices=["public", "investigator"], default="public")
    c.add_argument("--include-backup", action="store_true")
    w = sub.add_parser("crawl", help="Crawl explicitly linked public pages and docs only")
    w.add_argument("url", help="HTTPS public start URL")
    w.add_argument("vault", type=Path)
    w.add_argument("--actor", default="public-investigator")
    w.add_argument("--max-pages", type=int, default=5)
    w.add_argument("--max-documents", type=int, default=10)
    w.add_argument("--delay", type=float, default=1.0)
    d = sub.add_parser("dashboard", help="Read-only, localhost-only evidence dashboard")
    d.add_argument("vault", type=Path)
    d.add_argument("--port", type=int, default=8765)
    demo = sub.add_parser("demo", help="One-command local dashboard with synthetic example evidence")
    demo.add_argument("--port", type=int, default=8765)
    demo.add_argument("--no-browser", action="store_true")
    demo.add_argument("--fixture", type=Path, default=Path("demo_fixture"))
    demo.add_argument("--vault", type=Path, default=Path("demo_vault"))
    n = sub.add_parser("custody-note", help="Append an evidence review/handoff event")
    n.add_argument("vault", type=Path)
    n.add_argument("--actor", required=True)
    n.add_argument("--action", required=True, choices=["REVIEW", "HANDOFF", "EXPORT", "VERIFY"])
    n.add_argument("--note", required=True)
    n.add_argument("--sha256", default="")
    args = p.parse_args()
    if args.command == "generate":
        generate(args.directory)
        print("Synthetic fixtures created:", args.directory)
    elif args.command == "collect":
        result = collect(args.fixture, args.vault, {args.role}, args.include_backup)
        print(json.dumps({"collected": len(result), "classifications": [x["classification"] for x in result]}, indent=2))
    elif args.command == "verify":
        print(json.dumps(verify(args.directory), indent=2))
    elif args.command == "crawl":
        report = crawl(args.url, args.vault, actor=args.actor, max_pages=args.max_pages,
                       max_documents=args.max_documents, delay=args.delay)
        print(json.dumps({"pages": len(report["pages"]), "documents": len(report["documents"]),
                          "skipped": len(report["skipped"]), "errors": report["errors"]}, indent=2))
    elif args.command == "dashboard":
        serve(args.vault, port=args.port)
    elif args.command == "demo":
        count = prepare_demo(args.fixture, args.vault)
        print(f"Demo evidence ready: {count} sample files. Vault: {args.vault}", flush=True)
        try:
            serve(args.vault, port=args.port, open_browser=not args.no_browser)
        except OSError as exc:
            raise SystemExit(
                f"Cannot start dashboard on 127.0.0.1:{args.port}: {exc}. "
                "Close any other process using this port or retry with --port 8766."
            ) from exc
    elif args.command == "custody-note":
        print(json.dumps(add_custody_note(args.vault, actor=args.actor, action=args.action,
                                          note=args.note, digest=args.sha256), indent=2))


if __name__ == "__main__":
    main()
