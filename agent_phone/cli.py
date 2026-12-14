"""
agent-phone CLI — exercise the sovereign telecom stack without a UI.

Commands:
    identity              birth a fresh identity (prints nsec + npub + metadata)
    binding               emit the binding engram (npub -> optional attrs)
    heartbeat             emit a signed presence event
    offer <npub> <sdp>    gift-wrap an offer to another agent
    answer <event.json>   decrypt an incoming offer (prints parsed signal)
    voicemail <npub> ...  emit a voicemail engram referencing a Blossom blob

All commands are offline by default (they build + sign events); pass --relay
to publish. The identity is read from ``AGENT_PHONE_NSEC`` (preferred),
then ``--nsec-file PATH``. ``--nsec`` still works for compatibility but
leaks the key through ``ps``/shell history, so it warns on stderr.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import pathlib
import sys

import minipae

from .identity import Identity, build_binding_engram, build_metadata_event
from .presence import build_heartbeat
from .signaling import build_offer, parse_signal, unwrap_gift_wrap
from .voicemail import build_voicemail_engram


def _read_nsec_file(path: str) -> str:
    """Read an nsec from a file (first non-empty line), warning on open modes."""
    target = pathlib.Path(path).expanduser()
    try:
        mode = target.stat().st_mode & 0o777
        if mode & 0o077:
            print(
                f"warning: {target} is readable by group/other (mode {mode:o}); "
                "chmod 600 it",
                file=sys.stderr,
            )
        for line in target.read_text(encoding="utf-8").splitlines():
            if line.strip():
                return line.strip()
        raise ValueError("file is empty")
    except (OSError, ValueError) as exc:
        print(f"error: cannot read nsec file {target}: {exc}", file=sys.stderr)
        sys.exit(2)


def _load_identity(args) -> Identity:
    """Resolve the agent key: env var, then file, then the deprecated argv flag.

    A key passed as an argument is visible to any local process (`ps`) and in
    shell history, so that path warns; it stays only for compatibility.
    """
    if getattr(args, "nsec_file", None):
        return Identity.from_nsec(_read_nsec_file(args.nsec_file))
    env_nsec = os.environ.get("AGENT_PHONE_NSEC", "").strip()
    if env_nsec:
        return Identity.from_nsec(env_nsec)
    if getattr(args, "nsec", None):
        print(
            "warning: --nsec exposes the secret key to ps and shell history; "
            "use AGENT_PHONE_NSEC or --nsec-file",
            file=sys.stderr,
        )
        return Identity.from_nsec(args.nsec)
    print(
        "error: no identity — set AGENT_PHONE_NSEC or pass --nsec-file "
        "(preferred) or --nsec",
        file=sys.stderr,
    )
    sys.exit(2)


def cmd_identity(args) -> None:
    ident = Identity.generate() if args.generate else _load_identity(args)
    print(json.dumps({"nsec": ident.nsec, "npub": ident.npub, "pubkey": ident.pubkey_hex}, indent=2))
    if args.meta:
        ev = build_metadata_event(ident, args.name or "agent-phone")
        print(json.dumps(ev, indent=2))


def cmd_binding(args) -> None:
    ident = _load_identity(args)
    reticulum = args.reticulum
    if not reticulum:
        # Lazy import: the Reticulum transport is optional, and the hash needs it.
        try:
            from .reticulum import derive_reticulum_hash
        except ImportError:
            print(
                "error: computing the Reticulum hash needs `pip install rns`; "
                "pass --reticulum <hash> instead",
                file=sys.stderr,
            )
            sys.exit(2)
        reticulum = derive_reticulum_hash(ident.seckey)
    ev = build_binding_engram(
        ident,
        nip05=args.nip05,
        suins=args.suins,
        sui_address=args.sui,
        reticulum_hash=reticulum,
    )
    print(json.dumps(ev, indent=2))


def cmd_heartbeat(args) -> None:
    ident = _load_identity(args)
    ev = build_heartbeat(ident, args.relays, note=args.note)
    print(json.dumps(ev, indent=2))


def cmd_offer(args) -> None:
    ident = _load_identity(args)
    callee_pubkey = minipae.npub_decode(args.callee)
    ev = build_offer(ident, callee_pubkey, args.sdp)
    print(json.dumps(ev, indent=2))


def cmd_decrypt(args) -> None:
    ident = _load_identity(args)
    with open(args.event) as f:
        ev = json.load(f)
    if args.parse:
        print(json.dumps(parse_signal(ev, ident).__dict__, indent=2))
    else:
        print(unwrap_gift_wrap(ev, ident))


def cmd_voicemail(args) -> None:
    ident = _load_identity(args)
    ev = build_voicemail_engram(
        ident, args.caller, args.sha256, args.blossom,
        duration_s=args.duration, transcript=args.transcript,
    )
    print(json.dumps(ev, indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-phone", description=__doc__)
    p.add_argument("--nsec", help="DEPRECATED: agent secret key on argv (leaks via ps/history)")
    p.add_argument("--nsec-file", help="path to a file holding the agent nsec (preferred)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("identity")
    s.add_argument("--generate", action="store_true")
    s.add_argument("--meta", action="store_true")
    s.add_argument("--name")
    s.set_defaults(func=cmd_identity)

    s = sub.add_parser("binding")
    s.add_argument("--nip05"); s.add_argument("--suins"); s.add_argument("--sui"); s.add_argument("--reticulum")
    s.set_defaults(func=cmd_binding)

    s = sub.add_parser("heartbeat")
    s.add_argument("--relays", nargs="+", default=["wss://relay.damus.io"])
    s.add_argument("--note", default="")
    s.set_defaults(func=cmd_heartbeat)

    s = sub.add_parser("offer")
    s.add_argument("callee"); s.add_argument("sdp")
    s.set_defaults(func=cmd_offer)

    s = sub.add_parser("decrypt")
    s.add_argument("event"); s.add_argument("--parse", action="store_true")
    s.set_defaults(func=cmd_decrypt)

    s = sub.add_parser("voicemail")
    s.add_argument("caller"); s.add_argument("sha256"); s.add_argument("blossom")
    s.add_argument("--duration", type=float); s.add_argument("--transcript", default="")
    s.set_defaults(func=cmd_voicemail)

    return p


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
