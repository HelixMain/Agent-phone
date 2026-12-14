"""Loopback inbound routing: mapped DID -> bound session, refusal before audio.

Uses the shipped fictional fixtures (DIDs +1555010010x, placeholder pubkeys,
``helix.agent-identity-binding/1`` records) and a fake voice pipeline, so no
PBX, carrier or STT/TTS service is needed.
"""
import hashlib
import json
import pathlib
import subprocess
import sys

import pytest

from agent_phone import (
    AgentBinding,
    AgentBindingRegistry,
    DidMapping,
    Identity,
    InboundRouter,
    PubkeyRef,
    SipCallState,
    SipConfigError,
    SipPipelineError,
    UnboundIdentityError,
    UnmappedDidError,
    load_agent_bindings,
    load_did_mapping,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DID_FIXTURE = REPO_ROOT / "fixtures" / "did_routes.json"
BINDING_FIXTURE = REPO_ROOT / "fixtures" / "agent_bindings.json"
EXAMPLE = REPO_ROOT / "examples" / "loopback_inbound.py"


class FakePipeline:
    """Records the sessions the shared STT/agent/TTS pipeline was handed."""

    def __init__(self, fail: bool = False):
        self.fail = fail
        self.started: list = []
        self.ended: list = []

    def start_call(self, session):
        if self.fail:
            raise RuntimeError("pipeline unavailable")
        self.started.append(session)
        return {"handle": session.session_id}

    def end_call(self, session):
        self.ended.append(session)


@pytest.fixture()
def identity():
    return Identity.generate()


@pytest.fixture()
def mapping(identity):
    return DidMapping([{"did": "+15550100100", "agent_pubkey_hex": identity.pubkey_hex}])


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _binding(identity, *, sid_id="sid_test-agent", door="telephone") -> AgentBinding:
    return AgentBinding(
        sid_id=sid_id,
        card_id="dna_test_agent",
        card_hash=_hash("card"),
        acting_hash=_hash("acting"),
        pubkey=PubkeyRef(alg="secp256k1-xonly", encoding="hex", value=identity.pubkey_hex),
        door=door,
    )


@pytest.fixture()
def cards(identity):
    return AgentBindingRegistry([_binding(identity)])


def test_mapped_did_creates_session_bound_to_its_sid_and_card(mapping, cards, identity):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, cards, pipeline=pipeline)

    session = router.route("+1 555-010-0100")

    assert session.state is SipCallState.RINGING
    assert session.did == "+15550100100"
    assert session.agent_pubkey_hex == identity.pubkey_hex
    assert session.sid_id == "sid_test-agent"
    assert session.card_id == "dna_test_agent"      # an id, not a digest (D9)
    assert session.card_hash == _hash("card")       # bare hex, no sha256: prefix
    assert session.acting_hash == _hash("acting")
    assert session.pubkey.alg == "secp256k1-xonly"
    assert session in pipeline.started  # handed to STT/agent/TTS exactly once
    assert router.active_sessions == (session,)
    assert router.adapter.actions[0]["action"] == "register_session"


def test_unmapped_did_is_refused_before_audio(mapping, cards):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, cards, pipeline=pipeline)

    with pytest.raises(UnmappedDidError):
        router.route("+15550100199")

    assert pipeline.started == []          # never reached the pipeline
    assert router.sessions == ()           # no session was created
    assert router.adapter.actions == []    # no PBX session was registered


def test_mapped_identity_without_a_binding_is_refused_before_audio(mapping, identity):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, AgentBindingRegistry(), pipeline=pipeline)

    with pytest.raises(UnboundIdentityError):
        router.route("+15550100100")

    assert pipeline.started == []
    assert router.sessions == ()
    assert router.adapter.actions == []


def test_pipeline_failure_closes_the_session_instead_of_ringing_forever(mapping, cards):
    router = InboundRouter(mapping, cards, pipeline=FakePipeline(fail=True))

    with pytest.raises(SipPipelineError):
        router.route("+15550100100")

    assert router.sessions == ()
    assert router.active_sessions == ()


def test_hangup_notifies_the_pipeline_once(mapping, cards):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, cards, pipeline=pipeline)
    session = router.route("+15550100100")
    router.answer(session)

    router.hangup(session, reason="done")

    assert session.state is SipCallState.ENDED
    assert session.outcome == "hangup"
    assert pipeline.ended == [session]


def test_router_without_a_pipeline_still_routes_and_hangs_up(mapping, cards):
    router = InboundRouter(mapping, cards)
    session = router.route("+15550100100")
    router.answer(session)
    router.hangup(session)
    assert session.outcome == "hangup"


def test_router_requires_mapping_and_registry(cards, mapping):
    with pytest.raises(SipConfigError):
        InboundRouter({"not": "mapping"}, cards)  # type: ignore[arg-type]
    with pytest.raises(SipConfigError):
        InboundRouter(mapping, [])  # type: ignore[arg-type]


# -- binding fixture -------------------------------------------------------


def test_shipped_fixtures_cover_every_mapped_did():
    mapping = load_did_mapping(DID_FIXTURE)
    bindings = load_agent_bindings(BINDING_FIXTURE)

    assert len(mapping) == 2 and len(bindings) == 2
    for did in ("+15550100100", "+15550100101"):
        route = mapping.resolve(did)
        binding = bindings.lookup(route.agent_pubkey_hex)
        assert binding.agent_pubkey_hex == route.agent_pubkey_hex
        assert binding.sid_id.startswith("sid_")
        assert binding.acting_hash == binding.acting_hash.lower()
        assert "sha256:" not in binding.acting_hash

    # Public references only: no card body, no credentials in a record.
    for record in bindings.to_records():
        assert set(record) <= {
            "schema", "sid_id", "card_id", "card_hash", "acting_hash",
            "pubkey", "door",
            "issued_at", "expires_at", "signer_pubkey", "signature", "carrier",
        }
        assert record["door"] == "telephone"


def test_binding_fixture_must_be_a_list():
    with pytest.raises(ValueError):
        AgentBindingRegistry.from_json_text(json.dumps({"not": "a list"}))


def test_loopback_example_runs_from_the_repo_root(subprocess_env):
    completed = subprocess.run(
        [sys.executable, "examples/loopback_inbound.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        env=subprocess_env,
    )
    assert completed.returncode == 0, completed.stderr
    assert '"action": "accept"' in completed.stdout
    assert '"reason": "unmapped_did"' in completed.stdout
    assert '"state": "ringing"' in completed.stdout
