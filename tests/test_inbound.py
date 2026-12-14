"""Loopback inbound routing: mapped DID -> SID/CARD session, refusal before audio.

Uses the shipped fictional fixtures (DIDs +1555010010x, placeholder pubkeys)
and a fake voice pipeline, so no PBX, carrier or STT/TTS service is needed.
"""
import hashlib
import json
import pathlib
import subprocess
import sys

import pytest

from agent_phone import (
    DidMapping,
    Identity,
    InboundRouter,
    SidCard,
    SidCardRegistry,
    SipCallState,
    SipConfigError,
    SipPipelineError,
    UnboundIdentityError,
    UnmappedDidError,
    load_did_mapping,
    load_sid_cards,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DID_FIXTURE = REPO_ROOT / "fixtures" / "did_routes.json"
CARD_FIXTURE = REPO_ROOT / "fixtures" / "sid_cards.json"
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


@pytest.fixture()
def cards(identity):
    return SidCardRegistry([SidCard(
        agent_pubkey_hex=identity.pubkey_hex,
        sid="sid:test-agent",
        card_md="# Test Agent\n\nFictional loopback agent.\n",
    )])


def test_mapped_did_creates_session_bound_to_its_sid_and_card(mapping, cards, identity):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, cards, pipeline=pipeline)

    session = router.route("+1 555-010-0100")

    assert session.state is SipCallState.RINGING
    assert session.did == "+15550100100"
    assert session.agent_pubkey_hex == identity.pubkey_hex
    assert session.sid == "sid:test-agent"
    assert session.card_id == "sha256:" + hashlib.sha256(
        cards.lookup(identity.pubkey_hex).card_md.encode()
    ).hexdigest()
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


def test_mapped_identity_without_a_card_is_refused_before_audio(mapping, identity):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, SidCardRegistry(), pipeline=pipeline)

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


# -- SID/CARD registry rules ----------------------------------------------


def test_registry_rejects_duplicate_bindings_and_extra_fields(identity):
    other = Identity.generate()
    duplicate = [
        {"agent_pubkey_hex": identity.pubkey_hex, "sid": "sid:a", "card_md": "# A"},
        {"agent_pubkey_hex": identity.pubkey_hex, "sid": "sid:b", "card_md": "# B"},
    ]
    with pytest.raises(ValueError):
        SidCardRegistry(duplicate)

    # Credential-shaped or unexpected fields fail closed, as with the DID mapping.
    with pytest.raises(ValueError):
        SidCardRegistry([{
            "agent_pubkey_hex": other.pubkey_hex,
            "sid": "sid:c",
            "card_md": "# C",
            "nsec": "nsec1shouldneverbelikethis",
        }])


def test_card_id_is_the_documented_sha256_hash(identity):
    card = SidCard(agent_pubkey_hex=identity.pubkey_hex, sid="sid:x", card_md="# X\n")
    assert card.card_id == "sha256:" + hashlib.sha256(b"# X\n").hexdigest()
    assert card.to_dict()["card_id"] == card.card_id
    assert card.to_dict()["agent_npub"] == identity.npub
    with pytest.raises(SipConfigError):
        SidCard(agent_pubkey_hex=identity.pubkey_hex, sid="", card_md="# X")
    with pytest.raises(SipConfigError):
        SidCard(agent_pubkey_hex=identity.pubkey_hex, sid="sid:x", card_md="  ")


def test_shipped_fixtures_cover_every_mapped_did():
    mapping = load_did_mapping(DID_FIXTURE)
    cards = load_sid_cards(CARD_FIXTURE)

    assert len(mapping) == 2 and len(cards) == 2
    assert mapping.resolve("+15550100100").agent_pubkey_hex in cards
    assert mapping.resolve("+15550100101").agent_pubkey_hex in cards
    # Public references only: fixtures carry no credentials.
    for entry in cards.to_dicts():
        assert set(entry) == {"agent_pubkey_hex", "sid", "card_id", "agent_npub"}


def test_sid_cards_json_must_be_a_list():
    with pytest.raises(ValueError):
        SidCardRegistry.from_json_text(json.dumps({"not": "a list"}))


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
