"""SIP adapter contract: fail-closed stub, lifecycle, DTMF, transfer, errors.

These tests exercise the interface only - no SIP packet is sent and no
carrier is contacted. A session is created directly here; inbound routing
(fixture -> SID/CARD-bound session) is covered in test_inbound.py.
"""
import hashlib

import pytest

from agent_phone import DidMapping, Identity
from agent_phone.sip_adapter import (
    ACTIVE_STATES,
    DtmfEvent,
    IdentityBindingError,
    PubkeyRef,
    SID_ID_GRAMMAR,
    FreeSwitchAdapter,
    InvalidSipStateError,
    OutboundBlockedError,
    SipAdapterError,
    SipCallState,
    SipConfigError,
    SipDtmfError,
    SipRoutingError,
    SipSession,
    SipSessionError,
    SipTransferError,
    TrunkConfig,
    TrunkNotConfiguredError,
    UnboundIdentityError,
    UnknownSessionError,
    UnmappedDidError,
    validate_dtmf,
    validate_transfer_target,
)


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _pubkey(identity: Identity) -> PubkeyRef:
    return PubkeyRef(alg="secp256k1-xonly", encoding="hex", value=identity.pubkey_hex)


def _session(identity: Identity, did="+15550100100", state=SipCallState.RINGING) -> SipSession:
    session = SipSession(
        did=did,
        pubkey=_pubkey(identity),
        sid_id="sid_demo-voice-a",
        card_id="dna_agent_a",
        card_hash=_hash("# Agent A card"),
        acting_hash=_hash("acting-a"),
    )
    session.state = state
    return session


@pytest.fixture()
def identity():
    return Identity.generate()


@pytest.fixture()
def mapping(identity):
    return DidMapping([{"did": "+15550100100", "agent_pubkey_hex": identity.pubkey_hex}])


@pytest.fixture()
def adapter(mapping):
    return FreeSwitchAdapter(mapping)  # no trunk on purpose


# -- fail closed without a trunk -------------------------------------------


def test_no_trunk_means_outbound_refuses_before_any_session_change(adapter, identity):
    session = adapter.register_session(_session(identity, state=SipCallState.ANSWERED))

    assert adapter.trunk_configured is False
    with pytest.raises(TrunkNotConfiguredError):
        adapter.dial("+15550100199")
    with pytest.raises(TrunkNotConfiguredError):
        adapter.transfer(session, "sip:ops@example.invalid")

    # Fail closed means nothing moved: the caller is still connected.
    assert session.state is SipCallState.ANSWERED
    assert session.transfer_target is None
    assert adapter.actions[-1]["action"] != "transfer"


def test_inbound_loopback_works_without_a_trunk(adapter, identity):
    session = adapter.register_session(_session(identity))
    adapter.answer(session)
    event = adapter.send_dtmf(session, "1#")
    adapter.hangup(session, reason="caller hung up")

    assert session.state is SipCallState.ENDED
    assert session.outcome == "hangup"
    assert event == DtmfEvent(session.session_id, "1#", event.at)


def test_outbound_still_blocked_with_a_trunk_configured(adapter, identity, mapping):
    trunk = TrunkConfig(provider="telnyx", reference="vault://telnyx/trunk-main")
    adapter = FreeSwitchAdapter(mapping, trunk)
    assert adapter.trunk_configured is True
    with pytest.raises(OutboundBlockedError):
        adapter.dial("+15550100199")


def test_transfer_with_trunk_marks_session_and_records_reference(adapter, identity, mapping):
    trunk = TrunkConfig(provider="twilio", reference="vault://twilio/trunk-main")
    adapter = FreeSwitchAdapter(mapping, trunk)
    session = adapter.register_session(_session(identity, state=SipCallState.ANSWERED))

    adapter.transfer(session, "sip:human@example.invalid", attended=True)

    assert session.state is SipCallState.TRANSFERRED
    assert session.transfer_target == "sip:human@example.invalid"
    assert adapter.actions[-1] == {
        "action": "transfer",
        "session_id": session.session_id,
        "at": adapter.actions[-1]["at"],
        "target": "sip:human@example.invalid",
        "attended": True,
        "trunk": "vault://twilio/trunk-main",
    }


def test_transfer_target_validation_rejects_credentials_and_bare_numbers():
    for bad in ("+15550100100", "sip:", "http://example.invalid", "sip:a@b password=x"):
        with pytest.raises(SipTransferError):
            validate_transfer_target(bad)
    assert validate_transfer_target(" tel:+15550100100 ") == "tel:+15550100100"
    assert validate_transfer_target("sips:agent@example.invalid") == "sips:agent@example.invalid"


# -- session lifecycle -----------------------------------------------------


def test_lifecycle_transitions_are_checked(adapter, identity):
    session = adapter.register_session(_session(identity))
    assert session.active is True

    adapter.answer(session)
    assert session.state is SipCallState.ANSWERED
    assert session.answered_at is not None

    adapter.hold(session)
    assert session.state is SipCallState.HELD
    adapter.resume(session)
    assert session.state is SipCallState.ANSWERED

    with pytest.raises(InvalidSipStateError):
        adapter.answer(session)  # already answered
    with pytest.raises(InvalidSipStateError):
        adapter.resume(session)  # not held


def test_double_close_fails_closed(adapter, identity):
    session = adapter.register_session(_session(identity, state=SipCallState.ANSWERED))
    first = adapter.hangup(session)
    assert first.state is SipCallState.ENDED
    assert first.ended_at is not None
    with pytest.raises(InvalidSipStateError):
        adapter.hangup(session)


def test_unknown_session_is_refused(adapter, identity):
    stranger = _session(identity)  # never registered with this adapter
    with pytest.raises(UnknownSessionError):
        adapter.answer(stranger)
    assert adapter.actions == []


def test_active_states_are_exactly_ringing_answered_held():
    assert ACTIVE_STATES == {
        SipCallState.RINGING,
        SipCallState.ANSWERED,
        SipCallState.HELD,
    }


def test_session_binding_fields_are_validated(identity):
    pubkey = _pubkey(identity)
    with pytest.raises(IdentityBindingError, match=SID_ID_GRAMMAR.replace("^","").replace("$","")):
        SipSession(did="+15550100100", pubkey=pubkey, sid_id="sid:demo",
                   card_id=_hash("card"), acting_hash=_hash("acting"))
    with pytest.raises(IdentityBindingError, match="card_id"):
        SipSession(did="+15550100100", pubkey=pubkey, sid_id="sid_demo",
                   card_id="no", acting_hash=_hash("acting"))
    with pytest.raises(IdentityBindingError, match="card_id"):
        SipSession(did="+15550100100", pubkey=pubkey, sid_id="sid_demo",
                   card_id="dna_ok, spaced", acting_hash=_hash("acting"))
    with pytest.raises(IdentityBindingError, match="card_hash"):
        SipSession(did="+15550100100", pubkey=pubkey, sid_id="sid_demo",
                   card_id="dna_ok", card_hash="not-a-hash", acting_hash=_hash("acting"))
    with pytest.raises(ValueError):
        SipSession(did="5550100", pubkey=pubkey, sid_id="sid_demo",
                   card_id=_hash("card"), acting_hash=_hash("acting"))
    with pytest.raises(IdentityBindingError):
        SipSession(did="+15550100100", pubkey=identity.pubkey_hex,  # bare string, D6
                   sid_id="sid_demo", card_id=_hash("card"), acting_hash=_hash("acting"))
    session = SipSession(did="+1 555-010-0100", pubkey=pubkey, sid_id="sid_demo",
                         card_id="dna_demo", acting_hash=_hash("acting"))
    assert session.did == "+15550100100"
    assert session.agent_npub.startswith("npub1")
    assert session.agent_pubkey_hex == identity.pubkey_hex
    assert session.sid == "sid_demo"  # alias for sid_id
    assert session.binding["sid_id"] == "sid_demo"
    assert session.binding["pubkey"]["alg"] == "secp256k1-xonly"
    assert "card_hash" in session.binding and session.card_hash is None


def test_legacy_sha256_hash_input_is_normalised_to_bare_hex(identity):
    raw = _hash("card")
    session = SipSession(
        did="+15550100100", pubkey=_pubkey(identity), sid_id="sid_demo",
        card_id="dna_demo", card_hash="sha256:" + raw,
        acting_hash="SHA256:" + _hash("acting").upper(),
    )
    assert session.card_hash == raw
    assert session.binding["card_hash"] == raw
    assert session.acting_hash == _hash("acting")


def test_pubkey_ref_declares_algorithm_and_encoding(identity):
    hex_ref = PubkeyRef(alg="secp256k1-xonly", encoding="hex", value=identity.pubkey_hex)
    npub_ref = PubkeyRef(alg="secp256k1-xonly", encoding="bech32", value=identity.npub)
    assert hex_ref.hex == identity.pubkey_hex
    assert npub_ref.hex == identity.pubkey_hex  # same key, two encodings
    assert hex_ref.npub == identity.npub
    assert hex_ref.to_dict() == {
        "alg": "secp256k1-xonly", "encoding": "hex", "value": identity.pubkey_hex,
    }
    with pytest.raises(IdentityBindingError, match="alg"):
        PubkeyRef(alg="rsa", encoding="hex", value=identity.pubkey_hex)
    with pytest.raises(IdentityBindingError, match="64 lowercase hex"):
        PubkeyRef(alg="ed25519", encoding="hex", value="xyz")
    with pytest.raises(IdentityBindingError, match="npub"):
        PubkeyRef(alg="secp256k1-xonly", encoding="bech32", value="not-an-npub")


# -- DTMF ------------------------------------------------------------------


def test_dtmf_is_normalised_recorded_and_bounded(adapter, identity):
    session = adapter.register_session(_session(identity, state=SipCallState.ANSWERED))
    event = adapter.send_dtmf(session, " 12ab*# ")
    assert event.digits == "12AB*#"
    assert event.session_id == session.session_id
    assert adapter.dtmf_events == [event]
    with pytest.raises(SipDtmfError):
        adapter.send_dtmf(session, "12x")
    with pytest.raises(SipDtmfError):
        adapter.send_dtmf(session, "")
    with pytest.raises(SipDtmfError):
        validate_dtmf("1" * 65)


def test_dtmf_before_answer_is_refused(adapter, identity):
    session = adapter.register_session(_session(identity))  # still ringing
    with pytest.raises(InvalidSipStateError):
        adapter.send_dtmf(session, "1")
    assert adapter.dtmf_events == []


# -- routing + config ------------------------------------------------------


def test_route_inbound_uses_the_mapping_and_fails_closed(adapter, identity):
    route = adapter.route_inbound("+1 555-010-0100")
    assert route.agent_pubkey_hex == identity.pubkey_hex
    with pytest.raises(UnmappedDidError):
        adapter.route_inbound("+15550100199")


def test_trunk_config_carries_a_reference_never_a_secret():
    trunk = TrunkConfig(provider=" Telnyx ", reference="vault://telnyx/trunk-main")
    assert trunk.to_dict() == {
        "provider": "telnyx",
        "reference": "vault://telnyx/trunk-main",
    }
    for bad in (("", "vault://x"), ("telnyx", ""), ("telnyx", "has space"),
                ("t" * 40, "vault://x")):
        with pytest.raises(SipConfigError):
            TrunkConfig(provider=bad[0], reference=bad[1])


def test_error_taxonomy_is_fail_closed_and_stable():
    assert issubclass(TrunkNotConfiguredError, SipConfigError)
    assert issubclass(SipConfigError, SipAdapterError)
    assert issubclass(IdentityBindingError, SipRoutingError)
    assert issubclass(UnboundIdentityError, SipRoutingError)
    assert issubclass(SipRoutingError, SipAdapterError)
    assert issubclass(UnknownSessionError, SipSessionError)
    assert issubclass(InvalidSipStateError, SipSessionError)
    assert issubclass(SipSessionError, SipAdapterError)
    assert issubclass(SipDtmfError, SipAdapterError)
    assert issubclass(SipTransferError, SipAdapterError)
    assert issubclass(OutboundBlockedError, SipAdapterError)
    assert not issubclass(UnmappedDidError, SipAdapterError)  # keeps LookupError
    assert issubclass(UnmappedDidError, LookupError)


def test_adapter_requires_a_mapping():
    with pytest.raises(SipConfigError):
        FreeSwitchAdapter(mapping={"not": "a mapping"})  # type: ignore[arg-type]
