#!/usr/bin/env python3
"""Health check: ok/fail/skip per item, exit 0/1/3 (§14).

Usage:
  python scripts/health-check.py [--root restored/] [--bindings ...] \
      [--call-log ...] [--did-map ...] [--min-free-mb 100] [--signer HEX]

With --root, paths default to the restored layout under it. Exit codes:
0 all ok, 1 any fail, 3 no fail but at least one skip (skip is never a pass).
"""
import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))
_sib = _ROOT.parent / "minipae"
if _sib.is_dir():
    sys.path.insert(0, str(_sib))

from agent_phone.backup import health_exit_code, run_health_check  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=None)
    ap.add_argument("--bindings", default=None)
    ap.add_argument("--call-log", default=None)
    ap.add_argument("--did-map", default=None)
    ap.add_argument("--min-free-mb", type=float, default=100.0)
    ap.add_argument("--signer", default=None)
    args = ap.parse_args(argv)
    root = Path(args.root) if args.root else None
    bindings = args.bindings or (str(root / "agent_bindings.json") if root else "fixtures/agent_bindings.json")
    calls = args.call_log or (str(root / "call_log.jsonl") if root else "call_log.jsonl")
    dids = args.did_map or (str(root / "did_routes.json") if root else "fixtures/did_routes.json")
    items = run_health_check(bindings_path=bindings, call_log_path=calls,
                             did_map_path=dids, min_free_mb=args.min_free_mb,
                             expected_signer_hex=args.signer,
                             disk_path=str(root or "."))
    counts = {"ok": 0, "fail": 0, "skip": 0}
    for item in items:
        counts[item.status] += 1
        print(f"{item.name}: {item.status}: {item.detail}")
    code = health_exit_code(items)
    print(f"health: ok={counts['ok']} fail={counts['fail']} skip={counts['skip']} exit={code}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
