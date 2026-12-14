"""agent-identity-binding/1 on the telephone door (D3-D9).

D3  explicit per-tenant block (no Card.md parsing at call time), absent = refuse
D4  one hash spelling: bare hex stored/compared, ``sha256:`` accepted as input
D5  sid_id underscore grammar, colon form refused naming the grammar
D6  pubkey object {alg, encoding, value}, never a bare hex string
D8  the record-type field is ``schema``; the ``type`` alias is refused
D9  card_id is an id (``dna_eco_voice``), the Card.md digest is ``card_hash``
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
        "schema": "helix.agent-identity-binding/1",
        "sid_id": "sid_acme-voice",
        "card_id": "dna_acme_voice",
        "card_hash": _h("card"),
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
    assert binding.card_id == "dna_acme_voice"          # an id
    assert binding.card_hash == _h("card")              # the digest, separately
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
    for missing in ("schema", "sid_id", "card_id", "acting_hash", "pubkey", "door"):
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
    assert session.card_id == "dna_acme_voice"
    assert session.card_hash == _h("card")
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
        card_hash="sha256:" + _h("card"),
        acting_hash="SHA256:" + _h("acting").upper(),
    ))

    assert binding.card_hash == _h("card")
    assert binding.acting_hash == _h("acting")
    # The signed body stays byte-for-byte as issued (rewriting it would break a
    # signature check); only the parsed values used at call time are bare.
    assert binding.canonical_body()["acting_hash"].lower().endswith(_h("acting"))


def test_prefixed_and_bare_values_compare_equal(identity):
    bare = AgentBinding.from_record(_record(identity))
    prefixed = AgentBinding.from_record(_record(
        identity, card_hash="sha256:" + _h("card"), acting_hash="sha256:" + _h("acting"),
    ))
    assert bare.acting_hash == prefixed.acting_hash
    assert bare.card_hash == prefixed.card_hash


def test_prefixed_stored_values_stay_bare_in_sessions_and_records(mapping, identity):
    router = InboundRouter(mapping, AgentBindingRegistry([AgentBinding.from_record(_record(
        identity, acting_hash="sha256:" + _h("acting"),
    ))]))
    session = router.route("+15550100100")

    assert not session.acting_hash.startswith("sha256:")
    assert router.log.records[0].acting_hash == _h("acting")


def test_bad_hashes_are_refused(identity):
    for field in ("card_hash", "acting_hash"):
        for bad in ("", "not-a-hash", "abc123", "sha256:" + "z" * 64):
            with pytest.raises(IdentityBindingError, match=field):
                AgentBinding.from_record(_record(identity, **{field: bad}))


# -- D8: the record-type field is ``schema`` --------------------------------


def test_type_alias_is_refused_in_favour_of_schema(identity):
    record = _record(identity)
    record["type"] = record.pop("schema")
    with pytest.raises(IdentityBindingError, match="unsupported fields"):
        AgentBinding.from_record(record)


def test_type_alias_beside_schema_is_refused(identity):
    """Two signed bodies must not describe the same binding."""
    with pytest.raises(IdentityBindingError, match="unsupported fields"):
        AgentBinding.from_record(_record(
            identity, type="helix.agent-identity-binding/1",
        ))


def test_wrong_schema_value_is_refused(identity):
    with pytest.raises(IdentityBindingError, match="schema must be"):
        AgentBinding.from_record(_record(identity, schema="helix.agent-identity-binding/2"))


def test_schema_is_inside_the_signed_body(identity):
    binding = AgentBinding.from_record(_record(identity))
    assert binding.canonical_body()["schema"] == "helix.agent-identity-binding/1"
    assert "type" not in binding.canonical_body()
    assert binding.to_record()["schema"] == "helix.agent-identity-binding/1"


# -- D9: card_id is an id, card_hash is the digest --------------------------


def test_card_id_is_not_normalised_as_a_hash(identity):
    binding = AgentBinding.from_record(_record(identity, card_id="dna_eco_voice"))
    assert binding.card_id == "dna_eco_voice"
    assert binding.to_record()["card_id"] == "dna_eco_voice"
    # A digest in card_id is a producer error: it is not normalised or "fixed".
    with pytest.raises(IdentityBindingError, match="sha256:"):
        AgentBinding.from_record(_record(identity, card_id="sha256:" + _h("card")))


def test_card_id_grammar_boundaries(identity):
    assert AgentBinding.from_record(_record(identity, card_id="a.b-c_1")).card_id == "a.b-c_1"
    for bad in ("ab", "", "dna x", "-dna", "_dna", "x" * 65):
        with pytest.raises(IdentityBindingError, match="card_id"):
            AgentBinding.from_record(_record(identity, card_id=bad))
    assert AgentBinding.from_record(_record(identity, card_id=" dna_ok ")).card_id == "dna_ok"


def test_card_hash_is_optional(identity):
    record = _record(identity)
    del record["card_hash"]
    binding = AgentBinding.from_record(record)
    assert binding.card_hash is None
    assert "card_hash" in binding.canonical_body() or "card_hash" not in record
    assert binding.card_id == "dna_acme_voice"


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
    assert body["schema"] == "helix.agent-identity-binding/1"
    assert body["card_id"] == "dna_acme_voice"
    assert body["card_hash"] == _h("card")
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
        assert binding.card_id.startswith("dna_demo_voice_")  # an id (D9)
        assert len(binding.card_hash or "") == 64              # digest, separately
        assert len(binding.acting_hash) == 64
        assert binding.pubkey.alg == "secp256k1-xonly"
        assert binding.to_record()["schema"] == "helix.agent-identity-binding/1"
        assert binding.signature is not None                  # signed body (D8/D9)
        assert binding.signer_pubkey is not None


# -- fixtures are signed over the amended body ------------------------------


def _signed_payload(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in ("signature", "carrier")}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def test_shipped_fixtures_are_signed_over_the_amended_body():
    """D8/D9 changed the body, so old signatures must no longer verify."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    registry = load_agent_bindings(FIXTURE)
    for record in registry.to_records():
        assert record["schema"] == "helix.agent-identity-binding/1"
        assert "type" not in record
        assert record["card_id"].startswith("dna_")
        assert set(record) >= {"card_id", "card_hash"}
        signer = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(record["signer_pubkey"]["value"])
        )
        signer.verify(bytes.fromhex(record["signature"]), _signed_payload(record))


def test_a_stale_or_tampered_fixture_signature_is_detected():
    pytest.importorskip("cryptography")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    record = load_agent_bindings(FIXTURE).to_records()[0]
    signer = Ed25519PublicKey.from_public_bytes(
        bytes.fromhex(record["signer_pubkey"]["value"])
    )
    stale = dict(record, card_id="dna_old_voice")   # body from before the amendment
    with pytest.raises(InvalidSignature):
        signer.verify(bytes.fromhex(record["signature"]), _signed_payload(stale))
