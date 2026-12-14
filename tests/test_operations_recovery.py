"""Operations failure recovery (MASTER-CHECKLIST §14).

Four failures this repo can actually have, each proved end to end:

- FreeSWITCH/PBX restart with live calls: every active session is closed and
  logged, late operations are refused by name, and the next call works.
- Unmapped DID: refused by name before audio; after the mapping is corrected
  the same DID routes.
- Expired binding record: refused by name before audio; after renewal it
  routes.
- Binding record for another door: refused by name; after the telephone-door
  record is supplied it routes.
- Relay outage: presence is best-effort (not a refusal); the heartbeat loop
  survives a dead relay and publishes again when it clears.
- Absent/unreachable NIP-46 bunker (no key to sign with): refused by name
  before any event is built; no local-key fallback, ever.
- Inline SIP credentials in a trunk reference: refused by name; a vault
  reference is accepted.

No carrier, SIP stack, PBX or live relay is involved.
"""
import asyncio
import hashlib

import pytest

import agent_phone.nip46 as nip46_module
from agent_phone import (
    AgentBinding,
    AgentBindingRegistry,
    BunkerUnavailableError,
    DidMapping,
    HeartbeatLoop,
    Identity,
    InboundRouter,
    PhoneSigner,
    PubkeyRef,
    SipCallState,
    SipConfigError,
    TrunkConfig,
    UnboundIdentityError,
    UnknownSessionError,
    UnmappedDidError,
)

NOW = 1_700_000_000.0
DID = "+15550100100"
OTHER_DID = "+15550100200"


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


class RecordingPipeline:
    """Stand-in for the shared STT/agent/TTS pipeline (OMO owns the real one)."""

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


@pytest.fixture()
def identity():
    return Identity.generate()


def _binding(identity, **overrides):
    fields = {
        "sid_id": "sid_ops-recovery",
        "card_id": "dna_ops_recovery",
        "card_hash": _h("card"),
        "acting_hash": _h("acting"),
        "pubkey": PubkeyRef(
            alg="secp256k1-xonly", encoding="hex", value=identity.pubkey_hex
        ),
        "door": "telephone",
    }
    fields.update(overrides)
    return AgentBinding(**fields)


def _mapping(identity, *dids):
    return DidMapping([{"did": did, "agent_pubkey_hex": identity.pubkey_hex} for did in dids])


def test_pbx_restart_mid_call_logs_closes_and_recovers(identity):
    clock = Clock()
    pipeline = RecordingPipeline()
    router = InboundRouter(
        _mapping(identity, DID),
        AgentBindingRegistry([_binding(identity)]),
        pipeline=pipeline,
        clock=clock,
    )
    session = router.route(DID)
    router.answer(session)
    clock.now += 42

    closed = router.pbx_restarted()

    assert closed == (session,)
    assert session.state is SipCallState.ENDED
    assert session.outcome == "pbx_restart"
    assert router.log.get(session.session_id).outcome == "pbx_restart"
    assert router.log.get(session.session_id).duration_s == pytest.approx(42.0)
    assert router.active_sessions == ()

    # Late operations on the dead handle are refused by name, not silently.
    with pytest.raises(UnknownSessionError):
        router.answer(session)
    with pytest.raises(UnknownSessionError):
        router.adapter.send_dtmf(session, "1")

    # Recovery: after the restart the next inbound call is accepted, answered
    # and torn down normally.
    fresh = router.route(DID)
    router.answer(fresh)
    router.hangup(fresh, reason="ops-test")

    assert fresh.session_id != session.session_id
    assert router.log.get(fresh.session_id).outcome == "hangup"
    assert pipeline.started == [session, fresh]
    assert pipeline.ended == [session, fresh]


def test_unmapped_did_is_refused_by_name_and_recovers_after_mapping_fix(identity):
    pipeline = RecordingPipeline()
    broken = DidMapping([])  # the operator has not mapped the DID yet
    router = InboundRouter(
        broken, AgentBindingRegistry([_binding(identity)]), pipeline=pipeline, clock=Clock()
    )

    with pytest.raises(UnmappedDidError, match="no agent route"):
        router.route(DID)

    refusal = router.log.records[0]
    assert refusal.outcome == "refused_unmapped_did"
    assert refusal.did == DID
    assert refusal.agent_pubkey_hex is None
    assert pipeline.started == []          # never reached audio

    # Recovery: reload the corrected mapping. The same DID now routes.
    fixed = InboundRouter(
        _mapping(identity, DID),
        AgentBindingRegistry([_binding(identity)]),
        pipeline=pipeline,
        clock=Clock(),
    )
    recovered = fixed.route(DID)
    fixed.hangup(recovered)

    assert recovered.sid_id == "sid_ops-recovery"
    assert fixed.log.get(recovered.session_id).outcome == "hangup"
    assert pipeline.started == [recovered]


def test_expired_binding_is_refused_by_name_and_recovers_after_renewal(identity):
    clock = Clock(now=NOW)
    pipeline = RecordingPipeline()
    expired = AgentBindingRegistry([
        _binding(identity, expires_at=int(NOW) - 1)
    ])
    router = InboundRouter(
        _mapping(identity, DID), expired, pipeline=pipeline, clock=clock
    )

    with pytest.raises(UnboundIdentityError, match="expired"):
        router.route(DID)

    refusal = router.log.records[0]
    assert refusal.outcome == "refused_unbound_identity"
    assert refusal.agent_pubkey_hex == identity.pubkey_hex
    assert pipeline.started == []

    # Recovery: the renewed record (no expiry, or a later one) routes.
    renewed = InboundRouter(
        _mapping(identity, DID),
        AgentBindingRegistry([_binding(identity, expires_at=int(NOW) + 3600)]),
        pipeline=pipeline,
        clock=clock,
    )
    recovered = renewed.route(DID)
    renewed.hangup(recovered)

    assert recovered.acting_hash == _h("acting")
    assert pipeline.started == [recovered]


def test_foreign_door_binding_is_refused_by_name_and_recovers_with_telephone_record(identity):
    pipeline = RecordingPipeline()
    foreign = AgentBindingRegistry([_binding(identity, door="browser")])
    router = InboundRouter(
        _mapping(identity, DID), foreign, pipeline=pipeline, clock=Clock()
    )

    with pytest.raises(UnboundIdentityError, match="door 'browser'"):
        router.route(DID)

    assert router.log.records[0].outcome == "refused_unbound_identity"
    assert pipeline.started == []

    # Recovery: bind the same identity for the telephone door.
    fixed = InboundRouter(
        _mapping(identity, DID),
        AgentBindingRegistry([_binding(identity, door="telephone")]),
        pipeline=pipeline,
        clock=Clock(),
    )
    recovered = fixed.route(DID)
    fixed.hangup(recovered)

    assert recovered.card_id == "dna_ops_recovery"
    assert pipeline.started == [recovered]


def test_relay_outage_does_not_kill_presence_and_recovers(identity):
    """Presence is best-effort by design: a dead relay is skipped, not fatal."""

    async def scenario():
        deliveries = []
        stop = asyncio.Event()

        async def publish(relay, event):
            deliveries.append((relay, event))
            if len(deliveries) == 1:
                raise ConnectionError("relay unreachable")
            stop.set()

        loop = HeartbeatLoop(
            identity,
            ["wss://relay.ops-test.invalid"],
            interval_s=0.01,
            publish=publish,
        )
        # The first publish raises; the loop must survive and publish again.
        await asyncio.wait_for(loop.run(stop), timeout=2.0)
        return deliveries

    deliveries = asyncio.run(scenario())

    assert len(deliveries) == 2
    assert deliveries[0][0] == "wss://relay.ops-test.invalid"
    assert deliveries[1][1]["kind"] == 10002  # NIP-65 relay list = presence
    assert ["r", "wss://relay.ops-test.invalid"] in deliveries[1][1]["tags"]


def test_missing_bunker_is_refused_by_name_before_any_signing(identity):
    # No bunker URI at all: construction itself fails closed, by name.
    with pytest.raises(BunkerUnavailableError, match="no NIP-46 bunker"):
        PhoneSigner("")
    with pytest.raises(BunkerUnavailableError, match="no NIP-46 bunker"):
        PhoneSigner("   ")

    # A URI but no session: reading the npub or signing must refuse by name,
    # never fall back to a local/transport key, and no event is produced.
    signer = PhoneSigner(
        "bunker://" + identity.pubkey_hex + "?relay=wss://relay.ops-test.invalid",
        transport_seckey=bytes([7]) * 32,
        timeout=0.01,
    )
    with pytest.raises(BunkerUnavailableError, match="no NIP-46 bunker session"):
        _ = signer.agent_npub
    with pytest.raises(BunkerUnavailableError, match="no NIP-46 bunker session"):
        asyncio.run(signer.sign_event(1, "x", []))


class _DeadClient:
    def __init__(self, *args, **kwargs):
        pass

    async def connect(self):
        raise ConnectionError("relay unreachable")

    async def get_public_key(self):  # pragma: no cover - never reached
        raise AssertionError("must not be called after a failed connect")

    async def sign_event(self, unsigned):  # pragma: no cover - never reached
        raise AssertionError("must not be called without a session")


def test_unreachable_bunker_connect_is_named_and_recovers_when_restored(identity, monkeypatch):
    bunker_uri = "bunker://" + identity.pubkey_hex + "?relay=wss://relay.ops-test.invalid"
    monkeypatch.setattr(nip46_module.minipae, "Nip46Client", _DeadClient)
    signer = PhoneSigner(bunker_uri, transport_seckey=bytes([7]) * 32, timeout=0.01)

    with pytest.raises(BunkerUnavailableError, match="NIP-46 bunker unavailable"):
        asyncio.run(signer.connect())
    # Still no session afterwards: signing keeps refusing by name.
    with pytest.raises(BunkerUnavailableError, match="no NIP-46 bunker session"):
        asyncio.run(signer.sign_event(1, "x", []))

    # Recovery: the bunker is back (a working client). The same signer object
    # connects, reports the agent npub, and signs through the bunker.
    signed = []

    class _LiveClient:
        def __init__(self, *args, **kwargs):
            pass

        async def connect(self):
            return None

        async def get_public_key(self):
            return identity.pubkey_hex

        async def sign_event(self, unsigned):
            signed.append(unsigned)
            return {**unsigned, "id": "ab" * 32, "sig": "cd" * 64}

    monkeypatch.setattr(nip46_module.minipae, "Nip46Client", _LiveClient)
    signer._client = _LiveClient()
    assert asyncio.run(signer.connect()) == identity.pubkey_hex
    assert signer.agent_npub == identity.npub
    event = asyncio.run(signer.sign_event(1, "recovered", []))
    assert event["pubkey"] == identity.pubkey_hex
    assert signed and signed[0]["content"] == "recovered"


def test_inline_sip_credentials_in_trunk_reference_are_refused_by_name():
    for reference in (
        "sip:user:hunter2@carrier.example:5060",
        "vault://telnyx/trunk-main?password=hunter2",
        "vault://telnyx/trunk-main?token=abc",
        "vault://telnyx/trunk-main?secret=abc",
    ):
        with pytest.raises(SipConfigError, match="inline credentials"):
            TrunkConfig(provider="telnyx", reference=reference)

    # Recovery/shape: a bare vault pointer (no credential in it) is accepted
    # and round-trips without any secret material.
    trunk = TrunkConfig(provider="telnyx", reference="vault://telnyx/trunk-main")
    assert trunk.to_dict() == {
        "provider": "telnyx",
        "reference": "vault://telnyx/trunk-main",
    }
