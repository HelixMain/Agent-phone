#!/usr/bin/env python3
"""Restore a backup archive into a target root and prove it (§14).

Usage:
  python scripts/restore.py --tenant NAME --archive backup.tar.gz \
      --root restored/ [--overwrite] [--signer PUBKEY_HEX]
"""
import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))
_sib = _ROOT.parent / "minipae"
if _sib.is_dir():
    sys.path.insert(0, str(_sib))

from agent_phone.backup import BackupError, restore_backup  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--archive", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--signer", default=None, help="pinned Ed25519 signer pubkey hex")
    args = ap.parse_args(argv)
    try:
        report = restore_backup(args.archive, args.root, tenant=args.tenant,
                                overwrite=args.overwrite, expected_signer_hex=args.signer)
    except BackupError as exc:
        print(f"restore: fail: {exc}", file=sys.stderr)
        return 1
    print(f"restore: ok: tenant={report.tenant} call_records={report.call_records} "
          f"bindings={report.bindings} did_routes={report.did_routes} files={','.join(report.files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
