"""Bridge-consumption example: how Helixmain/OpenBot uses the DID mapping.

This is the exact consumer pattern for the agent-phone DID fixture. It is
importable (``route_inbound_call``) and runnable from the repo root::

    python examples/did_bridge_consumption.py

Contract shown here:

- Load once with ``load_did_mapping('fixtures/did_routes.json')`` (relative
  to the repo root). Duplicate DIDs or malformed/credential-carrying
  entries raise ``ValueError`` at load time - refuse to bridge at all.
- ``mapping.resolve(did)`` returns the single ``DidRoute`` for a DID.
- An unknown DID raises ``UnmappedDidError`` and the bridge MUST refuse the
  call. There is no default agent and no wildcard route.
- The mapping carries no credentials: only public ``did`` +
  ``agent_pubkey_hex`` (+ optional matching ``agent_npub``) are accepted.

No SIP, carrier, or number purchase is involved; this only decides which
agent pubkey an inbound DID routes to. Shipped fixture numbers are
fictional (+1555010010x).
"""
from __future__ import annotations

import json
import pathlib
import sys

# Allow running as a plain script from any cwd: the package lives in the
# repo root (parent of examples/). When installed/imported normally this
# path insert is a no-op in effect.
REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_phone import UnmappedDidError, load_did_mapping  # noqa: E402

FIXTURE_PATH = REPO_ROOT / "fixtures" / "did_routes.json"


def route_inbound_call(mapping, did: str) -> dict:
    """Bridge decision for one inbound DID: route to one agent, or refuse.

    Returns ``{"action": "route", did, agent_pubkey_hex, agent_npub}`` for a
    mapped DID and ``{"action": "refuse", "reason": "unmapped_did", did}``
    otherwise. A refused call is never handed to a default agent.
    """
    try:
        route = mapping.resolve(did)
    except UnmappedDidError:
        return {"action": "refuse", "reason": "unmapped_did", "did": did}
    return {
        "action": "route",
        "did": route.did,
        "agent_pubkey_hex": route.agent_pubkey_hex,
        "agent_npub": route.agent_npub,
    }


def main() -> int:
    # Exact snippet for Helixmain/OpenBot to copy (from the repo root):
    #   mapping = load_did_mapping('fixtures/did_routes.json')
    # Here FIXTURE_PATH is the same file resolved relative to this script,
    # so the example also runs from any working directory.
    mapping = load_did_mapping(FIXTURE_PATH)
    for did in ("+15550100100", "+15550100199"):  # mapped, then unmapped
        print(json.dumps(route_inbound_call(mapping, did), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
