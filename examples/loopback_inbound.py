"""Loopback inbound routing example: DID -> SID/CARD-bound session -> pipeline.

Runs from the repo root without any PBX, carrier or carrier credentials::

    python examples/loopback_inbound.py

Contract shown here

- Load ``fixtures/did_routes.json`` (DID -> agent pubkey) and
  ``fixtures/agent_bindings.json`` (``helix.agent-identity-binding/1``
  records: SID id, card id, acting hash, declared pubkey).
- A mapped DID creates a ringing ``SipSession`` whose ``sid_id``,
  ``card_id``, ``card_hash``, ``acting_hash`` and ``pubkey`` come from that block.
- An unmapped DID raises ``UnmappedDidError`` and is refused before any audio
  or pipeline work; there is no default agent.
- A mapped DID whose identity has no card raises ``UnboundIdentityError`` and
  is refused the same way.
- ``VoicePipelinePort`` is implemented outside this repo; this example uses a
  tiny fake that just records the calls it was handed.
"""
from __future__ import annotations

import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent_phone import UnmappedDidError, load_agent_bindings, load_did_mapping  # noqa: E402
from agent_phone.inbound import InboundRouter  # noqa: E402

FIXTURE_DIR = REPO_ROOT / "fixtures"


class RecordingPipeline:
    """Stand-in for the shared STT/agent/TTS pipeline (implemented in OMO)."""

    def __init__(self) -> None:
        self.started: list[dict] = []
        self.ended: list[dict] = []

    def start_call(self, session) -> object:
        self.started.append(
            {
                "session_id": session.session_id,
                "sid_id": session.sid_id,
                "card_id": session.card_id,
                "card_hash": session.card_hash,
                "acting_hash": session.acting_hash,
            }
        )
        return {"session_id": session.session_id}

    def end_call(self, session) -> None:
        self.ended.append({"session_id": session.session_id, "outcome": session.outcome})


def main() -> int:
    mapping = load_did_mapping(FIXTURE_DIR / "did_routes.json")
    bindings = load_agent_bindings(FIXTURE_DIR / "agent_bindings.json")
    pipeline = RecordingPipeline()
    router = InboundRouter(mapping, bindings, pipeline=pipeline)

    session = router.route("+15550100100")
    print(json.dumps({
        "action": "accept",
        "session_id": session.session_id,
        "did": session.did,
        "sid_id": session.sid_id,
        "card_id": session.card_id,
        "card_hash": session.card_hash,
        "acting_hash": session.acting_hash,
        "agent_npub": session.agent_npub,
        "state": session.state.value,
    }, indent=2))
    router.hangup(session, reason="example done")

    try:
        router.route("+15550100199")
    except UnmappedDidError as exc:
        print(json.dumps({"action": "refuse", "reason": "unmapped_did", "detail": str(exc)}))
    print(json.dumps({"pipeline": {"started": pipeline.started, "ended": pipeline.ended}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
