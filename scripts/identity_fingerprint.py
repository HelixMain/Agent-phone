#!/usr/bin/env python3
"""Stable identity/binding fingerprint for the upgrade test (MASTER §14).

Prints one deterministic JSON document (sorted keys, records sorted by
pubkey) describing every shipped telephone-door binding: sid_id, card_id,
the Card.md digest (card_hash), acting_hash, the declared pubkey, its npub,
and the SHA-256 of the canonical signed body. It contains no secret and no
timestamp, so the same input always prints the same bytes — an upgrade that
silently changes identity state changes this output.

Usage:
    python scripts/identity_fingerprint.py [fixtures/agent_bindings.json]
"""
import hashlib
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))
_sibling = _ROOT.parent / "minipae"  # tests/conftest.py does the same
if _sibling.is_dir():
    sys.path.insert(0, str(_sibling))

from agent_phone import AgentBinding, load_agent_bindings  # noqa: E402


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else Path("fixtures/agent_bindings.json")
    registry = load_agent_bindings(path)
    records = []
    for record in registry.to_records():
        binding = AgentBinding.from_record(record)
        records.append(
            {
                "sid_id": binding.sid_id,
                "card_id": binding.card_id,
                "card_hash": binding.card_hash,
                "acting_hash": binding.acting_hash,
                "pubkey": record["pubkey"],
                "agent_pubkey_hex": binding.agent_pubkey_hex,
                "agent_npub": binding.agent_npub,
                "canonical_body_sha256": hashlib.sha256(
                    binding.canonical_body_bytes()
                ).hexdigest(),
            }
        )
    records.sort(key=lambda r: r["agent_pubkey_hex"])
    print(json.dumps({"schema": "agent-phone.identity-fingerprint/1", "bindings": records},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
