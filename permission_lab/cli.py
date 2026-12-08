import argparse
import json
from pathlib import Path
from .core import collect, generate, verify

def main():
    p = argparse.ArgumentParser(description='Offline synthetic evidence collection lab; no remote targets')
    sub = p.add_subparsers(dest='command', required=True)
    for name in ('generate', 'verify'):
        s = sub.add_parser(name)
        s.add_argument('directory', type=Path)
    c = sub.add_parser('collect')
    c.add_argument('fixture', type=Path)
    c.add_argument('vault', type=Path)
    c.add_argument('--role', choices=['public', 'investigator'], default='public')
    c.add_argument('--include-backup', action='store_true')
    args = p.parse_args()
    if args.command == 'generate':
        generate(args.directory)
        print('Synthetic fixtures created:', args.directory)
    elif args.command == 'collect':
        result = collect(args.fixture, args.vault, {args.role}, args.include_backup)
        print(json.dumps({'collected':len(result),'classifications':[x['classification'] for x in result]}, indent=2))
    else:
        print(json.dumps(verify(args.directory), indent=2))

if __name__ == '__main__':
    main()
