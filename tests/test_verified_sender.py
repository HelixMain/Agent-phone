"""Verified-sender extraction (audit P0-1/T04).

The authenticated sender must survive unwrapping so a consumer can route
answer/ICE/teardown to the real peer key:

- 3-layer NIP-17: sender = kind:13 seal signer (verified); the outer
  kind:1059 signer is a throwaway and must never be reported as the sender.
- legacy 1-layer (build_signal_wrap, used for answer/ICE/hangup): sender =
  the signature-verified kind:1059 wrap signer.

Each path is tested independently, plus CallSession end-to-end routing.
"""
import copy
import json
import time

import minipae
import pytest

from agent_phone import (
    CallState,
    Identity,
    SignalType,
    build_answer,
    build_hangup,
    build_ice,
    build_offer,
    parse_signal,
    parse_signal_verified,
    unwrap_gift_wrap,
    unwrap_gift_wrap_verified,
)
from agent_phone.signaling import CallSession, build_signal_wrap


# -- 3-layer NIP-17 path -------------------------------------------------------

def test_three_layer_sender_is_seal_signer_not_throwaway_wrap():
    alice, bob = Identity.generate(), Identity.generate()
    offer_ev = build_offer(alice, bob.pubkey, "alice-sdp-offer")

    unwrapped = unwrap_gift_wrap_verified(offer_ev, bob)
    assert unwrapped.layer == "nip17-seal"
    assert unwrapped.sender_pubkey == alice.pubkey
    assert unwrapped.sender_pubkey_hex == alice.pubkey_hex
    assert unwrapped.sender_npub == alice.npub
    # Outer wrap is signed by a throwaway key: never the sender.
    assert offer_ev["pubkey"] != alice.pubkey_hex
    assert json.loads(unwrapped.plaintext)["sdp"] == "alice-sdp-offer"
    # Legacy API unchanged.
    assert unwrap_gift_wrap(offer_ev, bob) == unwrapped.plaintext


def test_three_layer_parse_signal_verified_offer():
    alice, bob = Identity.generate(), Identity.generate()
    offer_ev = build_offer(alice, bob.pubkey, "sdp")

    verified = parse_signal_verified(offer_ev, bob)
    assert verified.signal.type is SignalType.OFFER
    assert verified.signal.sdp == "sdp"
    assert verified.sender_pubkey == alice.pubkey
    assert verified.sender_pubkey_hex == alice.pubkey_hex
    assert verified.sender_npub == alice.npub
    assert verified.layer == "nip17-seal"


def test_three_layer_rumor_seal_pubkey_mismatch_rejected():
    alice, eve, bob = Identity.generate(), Identity.generate(), Identity.generate()
    rumor = {
        "kind": 14,
        "content": "spoofed",
        "tags": [["p", bob.pubkey_hex]],
        "created_at": int(time.time()),
        "pubkey": eve.pubkey_hex,  # claims Eve, but the seal below is Alice's
    }
    seal = minipae.sign_event(
        13,
        minipae.nip44_encrypt(
            json.dumps(rumor, separators=(",", ":")),
            minipae.conversation_key(alice.seckey, bob.pubkey),
        ),
        [],
        alice.seckey,
    )
    throwaway = Identity.generate()
    wrap = minipae.sign_event(
        1059,
        minipae.nip44_encrypt(
            json.dumps(seal, separators=(",", ":")),
            minipae.conversation_key(throwaway.seckey, bob.pubkey),
        ),
        [["p", bob.pubkey_hex]],
        throwaway.seckey,
    )
    with pytest.raises(ValueError, match="rumor pubkey does not match seal sender"):
        unwrap_gift_wrap_verified(wrap, bob)


# -- legacy 1-layer path --------------------------------------------------------

def test_legacy_answer_and_hangup_sender_is_wrap_signer():
    alice, bob = Identity.generate(), Identity.generate()
    offer_ev = build_offer(alice, bob.pubkey, "offer-sdp")
    call_id = parse_signal_verified(offer_ev, bob).signal.call_id

    answer_ev = build_answer(bob, alice.pubkey, "bob-sdp-answer", call_id)
    assert answer_ev["pubkey"] == bob.pubkey_hex  # 1-layer: signed by sender
    verified = parse_signal_verified(answer_ev, alice)
    assert verified.layer == "legacy-direct"
    assert verified.signal.type is SignalType.ANSWER
    assert verified.sender_pubkey == bob.pubkey
    assert verified.sender_pubkey_hex == bob.pubkey_hex
    assert verified.sender_npub == bob.npub

    hangup_ev = build_hangup(bob, alice.pubkey, call_id, reason="done")
    verified = parse_signal_verified(hangup_ev, alice)
    assert verified.layer == "legacy-direct"
    assert verified.signal.type is SignalType.HANGUP
    assert verified.sender_pubkey == bob.pubkey


def test_legacy_ice_and_raw_plaintext_sender():
    alice, bob = Identity.generate(), Identity.generate()

    ice_ev = build_ice(bob, alice.pubkey, "call-1", {"candidate": "cand", "sdpMid": "0"})
    verified = parse_signal_verified(ice_ev, alice)
    assert verified.signal.type is SignalType.ICE
    assert verified.sender_pubkey == bob.pubkey
    assert verified.layer == "legacy-direct"

    raw_ev = build_signal_wrap(bob, alice.pubkey, "not-json-plaintext")
    unwrapped = unwrap_gift_wrap_verified(raw_ev, alice)
    assert unwrapped.plaintext == "not-json-plaintext"
    assert unwrapped.sender_pubkey == bob.pubkey
    assert unwrapped.layer == "legacy-direct"


def test_legacy_tampered_signature_rejected():
    alice, bob = Identity.generate(), Identity.generate()
    ev = build_answer(bob, alice.pubkey, "sdp", "call-1")
    tampered = copy.deepcopy(ev)
    sig = bytearray(bytes.fromhex(tampered["sig"]))
    sig[0] ^= 0xFF
    tampered["sig"] = sig.hex()
    with pytest.raises(ValueError, match="gift-wrap signature does not verify"):
        parse_signal_verified(tampered, alice)


def test_verified_wrong_recipient_rejected_both_layers():
    alice, bob, eve = Identity.generate(), Identity.generate(), Identity.generate()
    with pytest.raises(ValueError):
        parse_signal_verified(build_offer(alice, bob.pubkey, "sdp"), eve)
    with pytest.raises(ValueError):
        parse_signal_verified(build_answer(bob, alice.pubkey, "sdp", "c1"), eve)


# -- CallSession end to end ------------------------------------------------------

def test_call_session_routes_to_verified_sender_without_supplied_peer():
    alice, bob = Identity.generate(), Identity.generate()
    alice_session, bob_session = CallSession(alice), CallSession(bob)

    offer_ev = alice_session.offer(bob.pubkey, "alice-sdp")
    bob_session.on_signal_verified(parse_signal_verified(offer_ev, bob))
    assert bob_session.state is CallState.RINGING
    assert bob_session.peer_pubkey == alice.pubkey  # from the seal, not an argument

    answer_ev = bob_session.answer("bob-sdp")
    alice_session.on_signal_verified(parse_signal_verified(answer_ev, alice))
    assert alice_session.state is CallState.ANSWERED
    assert alice_session.peer_pubkey == bob.pubkey

    hangup_ev = bob_session.hangup("done")
    alice_session.on_signal_verified(parse_signal_verified(hangup_ev, alice))
    assert alice_session.state is CallState.ENDED


def test_call_session_rejects_non_peer_verified_teardown():
    alice, bob, eve = Identity.generate(), Identity.generate(), Identity.generate()
    alice_session, bob_session = CallSession(alice), CallSession(bob)

    offer_ev = alice_session.offer(bob.pubkey, "alice-sdp")
    call_id = alice_session.call_id
    bob_session.on_signal_verified(parse_signal_verified(offer_ev, bob))
    answer_ev = bob_session.answer("bob-sdp")
    alice_session.on_signal_verified(parse_signal_verified(answer_ev, alice))
    assert alice_session.state is CallState.ANSWERED

    # Eve knows the call_id and sends a hangup: verified sender is Eve, not Bob.
    spoof_ev = build_hangup(eve, alice.pubkey, call_id, reason="spoofed-teardown")
    verified = parse_signal_verified(spoof_ev, alice)
    assert verified.sender_pubkey == eve.pubkey
    with pytest.raises(ValueError, match="verified sender does not match call peer"):
        alice_session.on_signal_verified(verified)
    assert alice_session.state is CallState.ANSWERED  # teardown did not land
