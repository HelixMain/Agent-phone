"""Failure recovery: a PBX restart mid-call closes sessions, logs, never hangs.

The restart path is synchronous bookkeeping, so these tests assert exactly
what happens to state, call records, the voice pipeline and late operations.
"""
import hashlib
import pathlib

import pytest

from agent_phone import (
    AgentBinding,
    AgentBindingRegistry,
    DidMapping,
    Identity,
    InboundRouter,
    InvalidSipStateError,
    PubkeyRef,
    SipCallState,
    UnknownSessionError,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class Clock:
    def __init__(self, start=1_700_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakePipeline:
    def __init__(self, fail_end=False):
        self.started = []
        self.ended = []
        self.fail_end = fail_end

    def start_call(self, session):
        self.started.append(session)
        return object()

    def end_call(self, session):
        if self.fail_end:
            raise RuntimeError("pipeline teardown down")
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


def test_restart_closes_and_logs_every_active_session(mapping, cards):
    clock = Clock()
    pipeline = FakePipeline()
    router = InboundRouter(mapping, cards, pipeline=pipeline, clock=clock)

    ringing = router.route("+15550100100")
    answered = router.route("+15550100100")
    router.answer(answered)
    clock.advance(30)

    closed = router.pbx_restarted()

    assert {s.session_id for s in closed} == {ringing.session_id, answered.session_id}
    for session in closed:
        assert session.state is SipCallState.ENDED
        assert session.outcome == "pbx_restart"
        assert session.ended_at == clock.now
    assert router.active_sessions == ()
    assert router.log.open_records == ()
    for session in closed:
        record = router.log.get(session.session_id)
        assert record.outcome == "pbx_restart"
        assert record.duration_s == pytest.approx(30.0)
    assert tuple(pipeline.ended) == closed


def test_restart_is_idempotent_and_does_not_hang(mapping, cards):
    router = InboundRouter(mapping, cards)
    router.route("+15550100100")

    assert len(router.pbx_restarted()) == 1
    assert router.pbx_restarted() == ()  # second restart: no-op, no exception
    assert len(router.log.records) == 1
    assert router.log.records[0].outcome == "pbx_restart"


def test_late_operations_after_restart_fail_closed(mapping, cards):
    router = InboundRouter(mapping, cards)
    session = router.route("+15550100100")
    router.answer(session)

    router.pbx_restarted()

    with pytest.raises((UnknownSessionError, InvalidSipStateError)):
        router.hangup(session)  # the handle died with the PBX
    with pytest.raises((UnknownSessionError, InvalidSipStateError)):
        router.adapter.send_dtmf(session, "1")
    assert session.state is SipCallState.ENDED
    assert session.outcome == "pbx_restart"


def test_a_new_call_works_after_a_restart(mapping, cards):
    pipeline = FakePipeline()
    router = InboundRouter(mapping, cards, pipeline=pipeline)
    old = router.route("+15550100100")
    router.pbx_restarted()

    new = router.route("+15550100100")
    router.answer(new)
    router.hangup(new)

    assert new.session_id != old.session_id
    assert new.outcome == "hangup"
    assert router.log.get(old.session_id).outcome == "pbx_restart"
    assert router.log.get(new.session_id).outcome == "hangup"
    assert pipeline.ended == [old, new]


def test_pipeline_teardown_failure_does_not_block_restart_logging(mapping, cards):
    router = InboundRouter(mapping, cards, pipeline=FakePipeline(fail_end=True))
    session = router.route("+15550100100")
    router.answer(session)

    closed = router.pbx_restarted()

    assert closed == (session,)
    assert router.log.get(session.session_id).outcome == "pbx_restart"
    assert session.state is SipCallState.ENDED


def test_refused_calls_are_untouched_by_a_restart(mapping, cards):
    router = InboundRouter(mapping, cards)
    with pytest.raises(LookupError):
        router.route("+15550100199")
    session = router.route("+15550100100")

    router.pbx_restarted()

    refusal = router.log.refusals[0]
    assert refusal.outcome == "refused_unmapped_did"
    assert len(router.log.records) == 2
    assert router.log.get(session.session_id).outcome == "pbx_restart"
