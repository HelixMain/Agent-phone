"""§13 rate limiting / abuse counting on the inbound accepted-call path.

Named refusals before session creation, one abuse alert per actor per
window, a second DID unaffected, window expiry frees the actor, and bad
config fails closed by name (never silently unlimited).
"""
import hashlib

import pytest

from agent_phone import (
    RATE_LIMIT_ABUSE_CODE,
    RATE_LIMITED_CODE,
    AbuseAlert,
    AgentBinding,
    AgentBindingRegistry,
    DidMapping,
    Identity,
    InboundRouter,
    PubkeyRef,
    RateLimitConfig,
    RateLimitConfigError,
    RateLimiter,
    RateLimitExceededError,
)

NOW = 1_700_000_000.0
DID = "+15550100100"
DID2 = "+15550100200"


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


class RecordingPipeline:
    def __init__(self):
        self.started = []
        self.ended = []

    def start_call(self, session):
        self.started.append(session)
        return {"session_id": session.session_id}

    def end_call(self, session):
        self.ended.append(session)


def _h(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _router(identity, dids, clock, pipeline=None, **kw):
    mapping = DidMapping([{"did": d, "agent_pubkey_hex": identity.pubkey_hex} for d in dids])
    binding = AgentBinding(sid_id="sid_rate-test", card_id="dna_rate_test",
                           card_hash=_h("card"), acting_hash=_h("acting"),
                           pubkey=PubkeyRef(alg="secp256k1-xonly", encoding="hex",
                                             value=identity.pubkey_hex),
                           door="telephone")
    return InboundRouter(mapping, AgentBindingRegistry([binding]),
                         pipeline=pipeline or RecordingPipeline(), clock=clock, **kw)


@pytest.fixture()
def identity():
    return Identity.generate()


def test_limit_trips_by_name_before_session_or_pipeline(identity):
    clock, pipeline = Clock(), RecordingPipeline()
    router = _router(identity, [DID], clock, pipeline,
                     rate_limit=RateLimitConfig(max_calls=2, window_s=60.0))
    s1 = router.route(DID)
    router.hangup(s1)
    s2 = router.route(DID)
    router.hangup(s2)
    before = len(router.log.records)

    with pytest.raises(RateLimitExceededError) as exc:
        router.route(DID)

    assert exc.value.code == RATE_LIMITED_CODE == "RATE_LIMITED"
    assert "RATE_LIMITED" in str(exc.value)
    # No session, no PBX registration, no audio path side effect.
    assert router.active_sessions == ()
    assert len(router.sessions) == 2
    assert pipeline.started == [s1, s2]
    # Counted refusal in the existing call log, with identity carried.
    refusal = router.log.records[-1]
    assert len(router.log.records) == before + 1
    assert refusal.outcome == "refused_rate_limited"
    assert refusal.did == DID
    assert refusal.agent_pubkey_hex == identity.pubkey_hex
    assert refusal.sid_id == "sid_rate-test"


def test_second_did_unaffected_by_first_did_limit(identity):
    clock, pipeline = Clock(), RecordingPipeline()
    router = _router(identity, [DID, DID2], clock, pipeline,
                     rate_limit={"max_calls": 1, "window_s": 60.0})
    first = router.route(DID)
    router.hangup(first)
    with pytest.raises(RateLimitExceededError):
        router.route(DID)

    other = router.route(DID2)  # different actor: unaffected
    assert other.did == DID2
    assert pipeline.started[-1] is other


def test_window_expiry_frees_actor(identity):
    clock, pipeline = Clock(), RecordingPipeline()
    router = _router(identity, [DID], clock, pipeline,
                     rate_limit=RateLimitConfig(max_calls=1, window_s=30.0))
    router.hangup(router.route(DID))
    with pytest.raises(RateLimitExceededError):
        router.route(DID)

    clock.now += 31  # window passes: budget and offence counter reset
    again = router.route(DID)
    assert router.rate_limiter.offence_count(DID) == 0
    router.hangup(again)
    assert pipeline.started[-1] is again


def test_one_abuse_alert_per_actor_per_window_later_offences_counted(identity):
    clock = Clock()
    alerts = []
    router = _router(identity, [DID], clock, RecordingPipeline(),
                     rate_limit=RateLimitConfig(max_calls=1, window_s=60.0),
                     alert_sink=alerts.append)
    router.hangup(router.route(DID))
    for _ in range(3):
        with pytest.raises(RateLimitExceededError):
            router.route(DID)

    # Exactly one named alert, delivered to the injected sink only.
    assert len(alerts) == 1
    alert = alerts[0]
    assert isinstance(alert, AbuseAlert)
    assert alert.code == RATE_LIMIT_ABUSE_CODE == "RATE_LIMIT_ABUSE"
    assert alert.actor == DID and alert.offences == 1
    # Later offences stay counted, not re-alerted; router mirrors the sink.
    assert router.rate_limiter.offence_count(DID) == 3
    assert router.abuse_alerts == tuple(alerts)
    assert [r.outcome for r in router.log.refusals].count("refused_rate_limited") == 3

    # Next window: a fresh offence alerts again (one per actor per window).
    clock.now += 61
    router.hangup(router.route(DID))
    with pytest.raises(RateLimitExceededError):
        router.route(DID)
    assert len(alerts) == 2 and alerts[1].offences == 1


@pytest.mark.parametrize("bad", [
    lambda: RateLimitConfig(max_calls=0),
    lambda: RateLimitConfig(max_calls=-1),
    lambda: RateLimitConfig(max_calls=True),
    lambda: RateLimitConfig(max_calls=1.5),
    lambda: RateLimitConfig(window_s=0),
    lambda: RateLimitConfig(window_s=-5),
    lambda: RateLimitConfig(window_s=float("inf")),
    lambda: RateLimitConfig(window_s="60"),
    lambda: RateLimitConfig(max_tracked_actors=0),
    {"max_calls": 1, "bogus_key": 2},
    {"window_s": 0},
    "unlimited",
    False,
    42,
])
def test_bad_rate_limit_config_refused_by_name(identity, bad):
    if callable(bad):
        bad = bad  # factory: building it must raise by name below
        with pytest.raises(RateLimitConfigError):
            bad()
        return
    with pytest.raises(RateLimitConfigError):
        _router(identity, [DID], Clock(), rate_limit=bad)


def test_bad_config_via_limiter_directly_and_no_silent_unlimited():
    with pytest.raises(RateLimitConfigError, match="unknown rate-limit config"):
        RateLimiter({"max_calls": 1, "surprise": True})
    with pytest.raises(RateLimitConfigError):
        RateLimiter(False)
    # Default construction is bounded, not unlimited.
    limiter = RateLimiter(clock=Clock())
    assert limiter.config.max_calls >= 1 and limiter.tracked_actors == 0


def test_tracked_actor_state_is_bounded(identity):
    clock = Clock()
    limiter = RateLimiter(RateLimitConfig(max_calls=100, window_s=60.0,
                                          max_tracked_actors=3), clock=clock)
    for i in range(10):
        limiter.check_and_record(f"+155501000{i:02d}")
        assert limiter.tracked_actors <= 3
    assert limiter.tracked_actors == 3
    # Router-level: default limiter exists and is bounded.
    router = _router(identity, [DID], clock)
    assert router.rate_limiter.config.max_tracked_actors >= 1
    assert router.rate_limiter.config.window_s > 0
