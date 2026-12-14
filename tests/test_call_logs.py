"""Call logs + usage accounting: fields, clocks, refusals, export.

Uses a fake clock so durations are exact, and the in-repo fixtures so no PBX
or carrier is needed.
"""
import hashlib
import json
import pathlib

import pytest

from agent_phone import (
    AgentBinding,
    AgentBindingRegistry,
    CallLog,
    CallRecord,
    DidMapping,
    Identity,
    InboundRouter,
    PubkeyRef,
    SipPipelineError,
    SipSessionError,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
RECORD_KEYS = {
    "call_id",
    "direction",
    "did",
    "agent_pubkey_hex",
    "agent_npub",
    "sid_id",
    "card_id",
    "card_hash",
    "acting_hash",
    "started_at",
    "ended_at",
    "duration_s",
    "outcome",
    "detail",
}


class Clock:
    def __init__(self, start=1_700_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakePipeline:
    def __init__(self, fail=False):
        self.fail = fail
        self.started = []
        self.ended = []

    def start_call(self, session):
        if self.fail:
            raise RuntimeError("pipeline down")
        self.started.append(session)
        return object()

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


@pytest.fixture()
def cards(identity):
    return AgentBindingRegistry([AgentBinding(
        sid_id="sid_test-agent",
        card_id="dna_test_agent",
        card_hash=_hash("card"),
        acting_hash=_hash("acting"),
        pubkey=PubkeyRef(alg="secp256k1-xonly", encoding="hex", value=identity.pubkey_hex),
        door="telephone",
    )])


def test_accepted_call_records_start_fields_then_hangup_duration(mapping, cards, identity):
    clock = Clock()
    router = InboundRouter(mapping, cards, pipeline=FakePipeline(), clock=clock)

    session = router.route("+1 555-010-0100")
    open_record = router.log.get(session.session_id)
    assert open_record.open is True
    assert open_record.did == "+15550100100"
    assert open_record.agent_pubkey_hex == identity.pubkey_hex
    assert open_record.agent_npub == identity.npub
    assert open_record.sid_id == "sid_test-agent"
    assert open_record.card_id == "dna_test_agent"
    assert open_record.card_hash == _hash("card")
    assert open_record.acting_hash == _hash("acting")
    assert open_record.outcome == "in_progress"
    assert open_record.ended_at is None
    assert open_record.duration_s == 0.0

    clock.advance(42.5)
    router.answer(session)
    router.hangup(session, reason="caller done")

    record = router.log.get(session.session_id)
    assert record.open is False
    assert record.outcome == "hangup"
    assert record.ended_at == pytest.approx(clock.now)
    assert record.duration_s == pytest.approx(42.5)
    assert len(router.log) == 1


def test_refused_unmapped_call_is_recorded_without_identity(mapping, cards):
    clock = Clock()
    router = InboundRouter(mapping, cards, clock=clock)

    with pytest.raises(LookupError):
        router.route("+15550100199")

    records = router.log.records
    assert len(records) == 1
    refused = records[0]
    assert refused.outcome == "refused_unmapped_did"
    assert refused.did == "+15550100199"
    assert (refused.agent_pubkey_hex is None and refused.sid_id is None
            and refused.card_id is None and refused.card_hash is None
            and refused.acting_hash is None)
    assert refused.ended_at == refused.started_at  # closed at refusal time
    assert refused.duration_s == 0.0
    assert refused.open is False
    assert router.log.refusals == (refused,)


def test_refused_unbound_identity_keeps_the_routed_pubkey(mapping, identity):
    router = InboundRouter(mapping, AgentBindingRegistry())

    with pytest.raises(Exception) as err:
        router.route("+15550100100")
    assert type(err.value).__name__ == "UnboundIdentityError"

    refused = router.log.records[0]
    assert refused.outcome == "refused_unbound_identity"
    assert refused.did == "+15550100100"
    assert refused.agent_pubkey_hex == identity.pubkey_hex
    assert refused.sid_id is None and refused.card_id is None
    assert refused.acting_hash is None


def test_malformed_did_is_recorded_as_invalid_not_routed(mapping, cards):
    router = InboundRouter(mapping, cards)
    with pytest.raises(ValueError):
        router.route("555-0100")
    refused = router.log.records[0]
    assert refused.outcome == "refused_invalid_did"
    assert refused.did is None
    assert refused.agent_pubkey_hex is None


def test_pipeline_failure_closes_the_record(mapping, cards):
    router = InboundRouter(mapping, cards, pipeline=FakePipeline(fail=True))
    with pytest.raises(SipPipelineError):
        router.route("+15550100100")
    record = router.log.records[0]
    assert record.outcome == "failed"
    assert record.ended_at is not None
    assert record.open is False


def test_records_export_as_dicts_jsonl_and_file(mapping, cards, tmp_path):
    router = InboundRouter(mapping, cards)
    session = router.route("+15550100100")
    router.hangup(session)
    with pytest.raises(LookupError):
        router.route("+15550100199")

    dicts = router.log.to_dicts()
    assert len(dicts) == 2
    assert set(dicts[0]) == RECORD_KEYS
    assert dicts[0]["outcome"] == "hangup"
    assert dicts[1]["outcome"] == "refused_unmapped_did"
    assert dicts[0]["started_at"].endswith("+00:00")
    assert isinstance(dicts[0]["duration_s"], float)

    lines = router.log.to_jsonl().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["call_id"] == session.session_id

    target = router.log.write_jsonl(tmp_path / "calls.jsonl")
    assert json.loads(target.read_text().splitlines()[1])["outcome"] == "refused_unmapped_did"


def test_call_log_rejects_double_close_and_unknown_ids():
    log = CallLog()
    record = log.add(CallRecord(
        call_id="abc", did="+15550100100", direction="inbound",
        started_at=100.0, outcome="in_progress",
    ))
    log.close("abc", "hangup", 160.0)
    assert record.duration_s == pytest.approx(60.0)
    with pytest.raises(SipSessionError):
        log.close("abc", "hangup", 200.0)  # already closed
    with pytest.raises(SipSessionError):
        log.get("missing")
    assert log.open_records == ()
