"""DID -> agent identity mapping fixture: fail closed, no credentials.

A DID resolves to exactly one agent pubkey; unmapped and duplicate DIDs
fail closed; entries carrying anything beyond public identifiers (above
all credentials) are rejected.
"""
import pathlib

import pytest

from agent_phone import (
    DidMapping,
    DidRoute,
    Identity,
    UnmappedDidError,
    load_did_mapping,
    normalize_did,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "fixtures" / "did_routes.json"


def test_did_resolves_to_exactly_one_agent():
    alice, bob = Identity.generate(), Identity.generate()
    mapping = DidMapping([
        {"did": "+15550100100", "agent_pubkey_hex": alice.pubkey_hex},
        {"did": "+15550100101", "pubkey_hex": bob.pubkey_hex},  # alias accepted
    ])
    assert len(mapping) == 2
    assert mapping.resolve("+15550100100").agent_pubkey_hex == alice.pubkey_hex
    route = mapping.resolve("+15550100101")
    assert route.agent_pubkey_hex == bob.pubkey_hex
    assert route.agent_npub == bob.npub
    assert route.pubkey == bob.pubkey
    assert mapping.resolve_pubkey_hex("+15550100100") == alice.pubkey_hex
    assert "+15550100100" in mapping
    assert "+15550100199" not in mapping


def test_did_normalisation():
    assert normalize_did("+1 555-010-0100") == "+15550100100"
    assert normalize_did(" +1 (555) 010.0100 ") == "+15550100100"
    mapping = DidMapping.from_dicts(
        [{"did": "+1-555-010-0100", "agent_pubkey_hex": "ab" * 32}]
    )
    assert mapping.resolve("+15550100100").did == "+15550100100"


def test_unmapped_did_fails_closed():
    mapping = DidMapping.from_dicts(
        [{"did": "+15550100100", "agent_pubkey_hex": "ab" * 32}]
    )
    with pytest.raises(UnmappedDidError):
        mapping.resolve("+15550100199")  # no default/wildcard route
    with pytest.raises(UnmappedDidError):
        DidMapping().resolve("+15550100100")  # empty mapping routes nothing


def test_duplicate_did_fails_closed_at_load():
    alice, bob = Identity.generate(), Identity.generate()
    with pytest.raises(ValueError, match="duplicate DID"):
        DidMapping([
            {"did": "+15550100100", "agent_pubkey_hex": alice.pubkey_hex},
            {"did": "+1 555-010-0100", "agent_pubkey_hex": bob.pubkey_hex},
        ])


@pytest.mark.parametrize("bad_did", ["15550100100", "+05550100100", "+1", "not-a-did", "", 15550100100])
def test_invalid_did_rejected(bad_did):
    with pytest.raises(ValueError):
        normalize_did(bad_did)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_key", ["ab" * 16, "zz" * 32, "", "ab" * 33])
def test_invalid_pubkey_rejected(bad_key):
    with pytest.raises(ValueError):
        DidRoute(did="+15550100100", agent_pubkey_hex=bad_key)


@pytest.mark.parametrize("extra", [
    {"nsec": "nsec1fixture"},
    {"seckey": "ab" * 32},
    {"password": "hunter2"},
    {"token": "abc"},
    {"sip_password_ref": "vault://tenant/telephony"},  # even refs don't belong here
    {"unexpected": "field"},
])
def test_entries_with_extra_or_credential_fields_rejected(extra):
    entry = {"did": "+15550100100", "agent_pubkey_hex": "ab" * 32, **extra}
    with pytest.raises(ValueError, match="unsupported fields"):
        DidMapping.from_dicts([entry])


def test_mapping_serialises_without_credentials():
    mapping = DidMapping.from_dicts(
        [{"did": "+15550100100", "agent_pubkey_hex": "AB" * 32}]  # case-normalised
    )
    assert mapping.to_dicts() == [
        {"did": "+15550100100", "agent_pubkey_hex": "ab" * 32}
    ]


def test_agent_npub_must_match_pubkey():
    alice, bob = Identity.generate(), Identity.generate()
    ok = DidMapping.from_dicts([{
        "did": "+15550100100",
        "agent_pubkey_hex": alice.pubkey_hex,
        "agent_npub": alice.npub,
    }])
    assert ok.resolve("+15550100100").agent_npub == alice.npub
    with pytest.raises(ValueError, match="does not match"):
        DidMapping.from_dicts([{
            "did": "+15550100100",
            "agent_pubkey_hex": alice.pubkey_hex,
            "agent_npub": bob.npub,
        }])


def test_shipped_fixture_loads_and_resolves():
    mapping = load_did_mapping(FIXTURE)
    assert len(mapping) == 2
    for route_dict in mapping.to_dicts():
        assert set(route_dict) == {"did", "agent_pubkey_hex"}  # no credentials
        route = mapping.resolve(route_dict["did"])
        assert route.agent_pubkey_hex == route_dict["agent_pubkey_hex"]
        assert route.agent_npub.startswith("npub1")
    # Fixture numbers are fictional 555 numbers, not real assigned DIDs.
    assert all(d["did"].startswith("+1555") for d in mapping.to_dicts())


def test_fixture_duplicate_did_fails_closed(tmp_path):
    path = tmp_path / "dup.json"
    path.write_text(
        '[{"did": "+15550100100", "agent_pubkey_hex": "%s"},'
        ' {"did": "+15550100100", "agent_pubkey_hex": "%s"}]'
        % ("ab" * 32, "cd" * 32)
    )
    with pytest.raises(ValueError, match="duplicate DID"):
        load_did_mapping(path)
