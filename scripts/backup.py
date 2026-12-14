#!/usr/bin/env python3
"""Write a backup archive of durable state for one tenant (§14).

Usage:
  python scripts/backup.py --tenant NAME --out backup.tar.gz \
      [--call-log call_log.jsonl] [--bindings fixtures/agent_bindings.json] \
      [--did-map fixtures/did_routes.json]
"""
import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))
_sib = _ROOT.parent / "minipae"
if _sib.is_dir():
    sys.path.insert(0, str(_sib))

from agent_phone.backup import BackupError, create_backup  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--call-log", default="call_log.jsonl")
    ap.add_argument("--bindings", default="fixtures/agent_bindings.json")
    ap.add_argument("--did-map", default="fixtures/did_routes.json")
    args = ap.parse_args(argv)
    try:
        out = create_backup(tenant=args.tenant, out_path=args.out,
                            call_log=args.call_log, bindings_path=args.bindings,
                            did_map_path=args.did_map)
    except (BackupError, Exception) as exc:  # named refusal, exit 1
        print(f"backup: fail: {exc}", file=sys.stderr)
        return 1
    print(f"backup: ok: wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
