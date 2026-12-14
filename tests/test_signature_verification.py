"""Nostr signature verification on the receive path.

Covers the three-layer NIP-17 seal and the legacy one-layer wrap, plus the
general ``verify_event`` helper: a correct sender is accepted, and forged,
unsigned or tampered events are rejected before any state changes.
"""
import copy
import json
import time

import minipae
import pytest

from agent_phone import (
    Identity,
    InvalidEventError,
    SignalType,
    build_answer,
    build_offer,
    build_signal_wrap,
    parse_signal_verified,
    unwrap_gift_wrap_verified,
    verify_event,
)
from agent_phone.signaling import CallSession


def _conv(a: Identity, b_pubkey: bytes) -> bytes:
    return minipae.conversation_key(a.seckey, b_pubkey)


def _three_layer(alice: Identity, bob: Identity, plaintext: str, tamper=None, drop=None) -> dict:
    """Build a proper 3-layer wrap with a known throwaway key, optionally tampered."""
    rumor = {
        "kind": 14,
        "content": plaintext,
        "tags": [["p", bob.pubkey_hex]],
        "created_at": int(time.time()),
        "pubkey": alice.pubkey_hex,
    }
    seal = minipae.sign_event(
        13,
        minipae.nip44_encrypt(json.dumps(rumor, separators=(",", ":")), _conv(alice, bob.pubkey)),
        [],
        alice.seckey,
    )
    if tamper is not None:
        seal = tamper(copy.deepcopy(seal))
    if drop is not None:
        seal.pop(drop, None)
    throwaway = Identity.generate()
    return minipae.sign_event(
        1059,
        minipae.nip44_encrypt(json.dumps(seal, separators=(",", ":")), _conv(throwaway, bob.pubkey)),
        [["p", bob.pubkey_hex]],
        throwaway.seckey,
    )


def _flip_sig(event: dict) -> dict:
    sig = bytearray(bytes.fromhex(event["sig"]))
    sig[0] ^= 0xFF
    event["sig"] = sig.hex()
    return event


# -- the general verifier ---------------------------------------------------


def test_valid_event_is_accepted_with_its_signer():
    alice, bob = Identity.generate(), Identity.generate()
    event = build_answer(bob, alice.pubkey, "sdp", "call-1")

    verified = verify_event(event)

    assert verified.pubkey == bob.pubkey
    assert verified.pubkey_hex == bob.pubkey_hex
    assert verified.npub == bob.npub
    assert verified.event_id == event["id"]
    assert verified.kind == 1059


def test_unsigned_event_is_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    event = build_answer(bob, alice.pubkey, "sdp", "call-1")
    del event["sig"]

    with pytest.raises(InvalidEventError, match="missing fields"):
        verify_event(event)
    with pytest.raises(ValueError):
        parse_signal_verified(event, alice)


def test_tampered_content_is_rejected_by_the_id_check():
    alice, bob = Identity.generate(), Identity.generate()
    event = build_answer(bob, alice.pubkey, "sdp", "call-1")
    event["content"] = event["content"][:-4] + "AAAA"  # ciphertext changed, id stale

    with pytest.raises(InvalidEventError, match="id does not match"):
        verify_event(event)
    with pytest.raises(ValueError, match="id does not match"):
        parse_signal_verified(event, alice)


def test_forged_signature_is_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    event = _flip_sig(build_answer(bob, alice.pubkey, "sdp", "call-1"))

    with pytest.raises(InvalidEventError, match="signature does not verify"):
        verify_event(event)
    with pytest.raises(ValueError):
        parse_signal_verified(event, alice)


def test_claiming_another_pubkey_does_not_verify():
    """Eve signs, then rewrites pubkey to Alice and fixes up the id."""
    alice, eve, bob = Identity.generate(), Identity.generate(), Identity.generate()
    event = build_answer(eve, alice.pubkey, "sdp", "call-1")
    event["pubkey"] = alice.pubkey_hex
    event["id"] = minipae.event_id(event)  # id now consistent with the body

    with pytest.raises(InvalidEventError, match="signature does not verify"):
        verify_event(event)


def test_malformed_events_are_rejected_without_crashing():
    for bad in (None, [], "event", {"kind": 1059}):
        with pytest.raises(InvalidEventError):
            verify_event(bad)
    event = build_answer(Identity.generate(), Identity.generate().pubkey, "sdp", "c")
    for field, value in (("id", "zz"), ("pubkey", 5), ("created_at", "now"),
                         ("tags", {}), ("content", 7)):
        broken = dict(event)
        broken[field] = value
        with pytest.raises(InvalidEventError):
            verify_event(broken)


# -- three-layer NIP-17 path -------------------------------------------------


def test_three_layer_forged_seal_signature_is_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    wrap = _three_layer(alice, bob, "sdp", tamper=_flip_sig)

    with pytest.raises(ValueError, match="signature does not verify"):
        unwrap_gift_wrap_verified(wrap, bob)


def test_three_layer_unsigned_seal_is_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    wrap = _three_layer(alice, bob, "sdp", drop="sig")

    with pytest.raises(ValueError, match="missing fields"):
        unwrap_gift_wrap_verified(wrap, bob)


def test_three_layer_tampered_seal_body_is_rejected():
    alice, bob = Identity.generate(), Identity.generate()

    def tamper(seal):
        seal["content"] = seal["content"][:-4] + "AAAA"
        return seal

    wrap = _three_layer(alice, bob, "sdp", tamper=tamper)
    with pytest.raises(ValueError, match="id does not match"):
        unwrap_gift_wrap_verified(wrap, bob)


def test_three_layer_correct_sender_is_still_accepted():
    alice, bob = Identity.generate(), Identity.generate()
    wrap = _three_layer(alice, bob, json.dumps({"type": "answer", "call_id": "c", "sdp": "s"}))

    verified = parse_signal_verified(wrap, bob)

    assert verified.layer == "nip17-seal"
    assert verified.sender_pubkey == alice.pubkey
    assert verified.signal.type is SignalType.ANSWER


def test_three_layer_unsigned_outer_wrap_is_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    wrap = _three_layer(alice, bob, "sdp", drop=None)
    del wrap["sig"]

    with pytest.raises(ValueError, match="missing fields"):
        unwrap_gift_wrap_verified(wrap, bob)


# -- legacy one-layer path ---------------------------------------------------


def test_legacy_tampered_content_is_rejected_before_decryption():
    alice, bob = Identity.generate(), Identity.generate()
    event = build_signal_wrap(bob, alice.pubkey, json.dumps({"type": "hangup", "call_id": "c"}))
    event["content"] = event["content"][:-2] + "ZZ"

    with pytest.raises(ValueError, match="id does not match"):
        unwrap_gift_wrap_verified(event, alice)


def test_legacy_correct_sender_is_accepted():
    alice, bob = Identity.generate(), Identity.generate()
    event = build_answer(bob, alice.pubkey, "bob-sdp", "c")

    verified = parse_signal_verified(event, alice)

    assert verified.layer == "legacy-direct"
    assert verified.sender_pubkey == bob.pubkey
    assert verified.sender_pubkey_hex == bob.pubkey_hex


# -- state must not move on a rejected event ---------------------------------


def test_rejected_event_cannot_change_call_state():
    alice, bob = Identity.generate(), Identity.generate()
    session = CallSession(bob)
    offer = CallSession(alice).offer(bob.pubkey, "sdp")
    session.on_signal_verified(parse_signal_verified(offer, bob))
    call_id = session.call_id
    assert session.state.value == "ringing"

    forged = _flip_sig(build_signal_wrap(
        Identity.generate(), bob.pubkey,
        json.dumps({"type": "hangup", "call_id": call_id, "reason": "spoof"}),
    ))
    with pytest.raises(ValueError):
        session.on_signal_verified(parse_signal_verified(forged, bob))
    assert session.state.value == "ringing"


def test_build_offer_wrap_verifies_after_round_trip():
    alice, bob = Identity.generate(), Identity.generate()
    offer = build_offer(alice, bob.pubkey, "alice-sdp")

    assert verify_event(offer).kind == 1059
    with pytest.raises(InvalidEventError):
        verify_event(_flip_sig(dict(offer)))
