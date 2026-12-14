"""agent-identity-binding/1 on the telephone door (D3-D6).

D3  explicit per-tenant block (no Card.md parsing at call time), absent = refuse
D4  one hash spelling: bare hex stored/compared, ``sha256:`` accepted as input
D5  sid_id underscore grammar, colon form refused naming the grammar
D6  pubkey object {alg, encoding, value}, never a bare hex string
"""
import hashlib
import json
import pathlib

import pytest

from agent_phone import (
    AgentBinding,
    AgentBindingRegistry,
    DidMapping,
    Identity,
    InboundRouter,
    IdentityBindingError,
    PubkeyRef,
    SID_ID_GRAMMAR,
    SipCallState,
    UnboundIdentityError,
    load_agent_bindings,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "fixtures" / "agent_bindings.json"


def _h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _record(identity, **overrides) -> dict:
    record = {
        "sid_id": "sid_acme-voice",
        "card_id": _h("card"),
        "acting_hash": _h("acting"),
        "pubkey": {
            "alg": "secp256k1-xonly",
            "encoding": "hex",
            "value": identity.pubkey_hex,
        },
        "door": "telephone",
        "issued_at": 1765660000,
    }
    record.update(overrides)
    return record


class Clock:
    def __init__(self, now=1_700_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture()
def identity():
    return Identity.generate()


@pytest.fixture()
def mapping(identity):
    return DidMapping([{"did": "+15550100100", "agent_pubkey_hex": identity.pubkey_hex}])


# -- D3: explicit binding block, nothing re-parsed at call time -------------


def test_record_is_parsed_once_into_explicit_fields(identity):
    binding = AgentBinding.from_record(_record(identity))

    assert binding.sid_id == "sid_acme-voice"
    assert binding.card_id == _h("card")
    assert binding.acting_hash == _h("acting")
    assert binding.agent_pubkey_hex == identity.pubkey_hex
    assert binding.agent_npub == identity.npub
    assert binding.door == "telephone"
    assert binding.issued_at == 1765660000


def test_absent_binding_block_refuses_the_call(mapping, identity):
    router = InboundRouter(mapping, AgentBindingRegistry())

    with pytest.raises(UnboundIdentityError, match="no helix.agent-identity-binding/1"):
        router.route("+15550100100")

    refused = router.log.refusals[0]
    assert refused.outcome == "refused_unbound_identity"
    assert refused.agent_pubkey_hex == identity.pubkey_hex


def test_record_without_required_block_fields_is_rejected_at_load(identity):
    for missing in ("sid_id", "card_id", "acting_hash", "pubkey", "door"):
        record = _record(identity)
        del record[missing]
        with pytest.raises(IdentityBindingError, match="missing fields"):
            AgentBinding.from_record(record)


def test_card_md_parsing_is_gone(identity):
    """A Card.md body is no longer a valid input: hashes must be explicit."""
    with pytest.raises(IdentityBindingError, match="unsupported fields"):
        AgentBinding.from_record(_record(identity, card_md="# Agent A\n"))
    with pytest.raises(IdentityBindingError, match="unsupported fields"):
        AgentBinding.from_record(_record(identity, sid="sid:legacy"))


def test_router_session_carries_the_explicit_block(mapping, identity):
    binding = AgentBinding.from_record(_record(identity))
    router = InboundRouter(mapping, AgentBindingRegistry([binding]))

    session = router.route("+15550100100")

    assert session.sid_id == "sid_acme-voice"
    assert session.card_id == _h("card")
    assert session.acting_hash == _h("acting")
    assert session.pubkey.to_dict() == binding.pubkey.to_dict()
    assert session.binding["sid_id"] == "sid_acme-voice"
    assert session.state is SipCallState.RINGING


def test_duplicate_binding_for_one_pubkey_is_rejected(identity):
    records = [_record(identity), _record(identity, sid_id="sid_other")]
    with pytest.raises(IdentityBindingError, match="duplicate"):
        AgentBindingRegistry(records)


# -- D4: one hash spelling ---------------------------------------------------


def test_prefixed_hashes_are_accepted_as_input_and_stored_bare(identity):
    binding = AgentBinding.from_record(_record(
        identity,
        card_id="sha256:" + _h("card"),
        acting_hash="SHA256:" + _h("acting").upper(),
    ))

    assert binding.card_id == _h("card")
    assert binding.acting_hash == _h("acting")
    # The signed body stays byte-for-byte as issued (rewriting it would break a
    # signature check); only the parsed values used at call time are bare.
    assert binding.canonical_body()["acting_hash"].lower().endswith(_h("acting"))


def test_prefixed_and_bare_values_compare_equal(identity):
    bare = AgentBinding.from_record(_record(identity))
    prefixed = AgentBinding.from_record(_record(
        identity, card_id="sha256:" + _h("card"), acting_hash="sha256:" + _h("acting"),
    ))
    assert bare.acting_hash == prefixed.acting_hash
    assert bare.card_id == prefixed.card_id


def test_prefixed_stored_values_stay_bare_in_sessions_and_records(mapping, identity):
    router = InboundRouter(mapping, AgentBindingRegistry([AgentBinding.from_record(_record(
        identity, acting_hash="sha256:" + _h("acting"),
    ))]))
    session = router.route("+15550100100")

    assert not session.acting_hash.startswith("sha256:")
    assert router.log.records[0].acting_hash == _h("acting")


def test_bad_hashes_are_refused(identity):
    for field in ("card_id", "acting_hash"):
        for bad in ("", "not-a-hash", "abc123", "sha256:" + "z" * 64):
            with pytest.raises(IdentityBindingError, match=field):
                AgentBinding.from_record(_record(identity, **{field: bad}))


# -- D5: sid_id grammar ------------------------------------------------------


def test_underscore_sid_id_is_accepted(identity):
    binding = AgentBinding.from_record(_record(identity, sid_id="sid_acme-voice-2"))
    assert binding.sid_id == "sid_acme-voice-2"


def test_colon_sid_id_is_refused_naming_the_grammar(identity):
    with pytest.raises(IdentityBindingError) as err:
        AgentBinding.from_record(_record(identity, sid_id="sid:acme-voice"))
    message = str(err.value)
    assert "sid:acme-voice" in message
    assert "sid_acme" in message or SID_ID_GRAMMAR in message
    assert "colon" in message


def test_sid_grammar_rejects_uppercase_and_empty(identity):
    for bad in ("sid_", "sid_Acme", "sid-acme", "sidacme", ""):
        with pytest.raises(IdentityBindingError):
            AgentBinding.from_record(_record(identity, sid_id=bad))
    # Surrounding whitespace is trimmed, the grammar itself is strict.
    assert AgentBinding.from_record(_record(identity, sid_id=" sid_ok ")).sid_id == "sid_ok"


# -- D6: declared key algorithm ---------------------------------------------


def test_pubkey_object_hex_and_bech32_name_the_same_key(identity):
    hex_binding = AgentBinding.from_record(_record(identity))
    npub_binding = AgentBinding.from_record(_record(identity, pubkey={
        "alg": "secp256k1-xonly", "encoding": "bech32", "value": identity.npub,
    }))
    assert hex_binding.agent_pubkey_hex == identity.pubkey_hex
    assert npub_binding.agent_pubkey_hex == identity.pubkey_hex
    assert npub_binding.pubkey.encoding == "bech32"
    assert npub_binding.agent_npub == identity.npub


def test_bare_string_pubkey_is_refused(identity):
    record = _record(identity)
    record["pubkey"] = identity.pubkey_hex
    with pytest.raises(IdentityBindingError, match="never a bare hex string"):
        AgentBinding.from_record(record)


def test_pubkey_alg_and_encoding_are_validated(identity):
    with pytest.raises(IdentityBindingError, match="alg"):
        PubkeyRef(alg="ed25519-x", encoding="hex", value=identity.pubkey_hex)
    with pytest.raises(IdentityBindingError, match="encoding"):
        PubkeyRef(alg="secp256k1-xonly", encoding="base58", value=identity.pubkey_hex)
    with pytest.raises(IdentityBindingError, match="npub"):
        PubkeyRef(alg="ed25519", encoding="bech32", value=identity.npub)
    ed = PubkeyRef(alg="ed25519", encoding="hex", value="11" * 32)
    assert ed.alg == "ed25519" and ed.hex == "11" * 32


def test_unknown_pubkey_fields_are_refused(identity):
    with pytest.raises(IdentityBindingError, match="unsupported fields"):
        AgentBinding.from_record(_record(identity, pubkey={
            "alg": "secp256k1-xonly", "encoding": "hex",
            "value": identity.pubkey_hex, "nsec": "nsec1nope",
        }))


# -- door, expiry, signature, canonical body --------------------------------


def test_binding_for_another_door_is_refused(mapping, identity):
    registry = AgentBindingRegistry([AgentBinding.from_record(_record(identity, door="browser"))])
    router = InboundRouter(mapping, registry)

    with pytest.raises(UnboundIdentityError, match="door 'browser'"):
        router.route("+15550100100")


def test_expired_binding_refuses_the_call(mapping, identity):
    clock = Clock(now=1_800_000_000)
    binding = AgentBinding.from_record(_record(
        identity, issued_at=1_700_000_000, expires_at=1_750_000_000,
    ))
    router = InboundRouter(mapping, AgentBindingRegistry([binding]), clock=clock)

    with pytest.raises(UnboundIdentityError, match="expired"):
        router.route("+15550100100")
    assert router.sessions == ()

    clock.now = 1_740_000_000
    assert router.route("+15550100100").outcome is None


def test_signature_and_carrier_are_excluded_from_the_signed_body(identity):
    record = _record(
        identity,
        signature="ab" * 64,
        carrier={"provider": "telnyx", "reference": "vault://telnyx/trunk"},
    )
    binding = AgentBinding.from_record(record)

    body = binding.canonical_body()
    assert "signature" not in body and "carrier" not in body
    assert body["sid_id"] == "sid_acme-voice"
    parsed = json.loads(binding.canonical_json())
    assert parsed == body
    assert binding.canonical_json() == json.dumps(
        parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )


def test_bad_signature_or_timestamps_are_refused(identity):
    with pytest.raises(IdentityBindingError, match="signature"):
        AgentBinding.from_record(_record(identity, signature="abc"))
    with pytest.raises(IdentityBindingError, match="issued_at"):
        AgentBinding.from_record(_record(identity, issued_at="yesterday"))
    with pytest.raises(IdentityBindingError, match="expires_at"):
        AgentBinding.from_record(_record(identity, expires_at=-5))


def test_credential_shaped_fields_are_refused(identity):
    for extra in ({"nsec": "nsec1nope"}, {"password": "hunter2hunter2"},
                  {"api_key": "sk-live-abcdefgh"}):
        with pytest.raises(IdentityBindingError, match="unsupported fields"):
            AgentBinding.from_record(_record(identity, **extra))


def test_shipped_fixture_uses_the_contract_grammar():
    registry = load_agent_bindings(FIXTURE)
    assert len(registry) == 2
    for pubkey in (
        "aabfe5b8b1b76d1794e4865fea755f652cdbe10b412df6d86a2f12002c432589",
        "3ad81a52d564f6b04eaa37ffaac4fdd80f42c21fe18b7ba52d477ccc06da72ee",
    ):
        binding = registry.lookup(pubkey)
        assert binding.sid_id.startswith("sid_")
        assert binding.door == "telephone"
        assert len(binding.card_id) == 64 and len(binding.acting_hash) == 64
        assert binding.pubkey.alg == "secp256k1-xonly"
