"""DID-to-agent-identity mapping fixture (interface only, fail closed).

Layer-3 support for a telephony bridge: an inbound DID (E.164 number, e.g.
``+15550100100``) routes to exactly one agent identity, addressed by its
Nostr pubkey. This module is the agent-phone side of that interface only -
there is no SIP stack, no carrier, and no number purchase here (those stay
with the telephony adapter / remain blocked on the user).

Fail-closed rules:

- A DID maps to at most one ``agent_pubkey_hex``. Duplicate DIDs are rejected
  at load/construct time - there is no first-wins or last-wins fallback.
- Resolving an unmapped DID raises :class:`UnmappedDidError`. There is no
  default route and no wildcard.
- The mapping carries **no credentials**: entries may contain only ``did``,
  ``agent_pubkey_hex`` (alias ``pubkey_hex``) and optionally ``agent_npub``
  (which must decode to the same pubkey). Any other key - including anything
  credential-shaped such as ``nsec``/``seckey``/``token`` - is rejected.
- DIDs are normalised to E.164 (``+`` followed by country code and number,
  separators stripped) and pubkeys must be 32 bytes encoded as 64 hex chars.

Example fixture: ``fixtures/did_routes.json`` (fictional 555 numbers and
placeholder pubkeys; no real DID is assigned or bought by this repo).

Usage (consumer side, e.g. a SIP bridge in another repo)::

    mapping = load_did_mapping("fixtures/did_routes.json")
    route = mapping.resolve("+1 555-010-0100")  # UnmappedDidError if absent
    peer_pubkey_hex = route.agent_pubkey_hex
"""
from __future__ import annotations

import json
import pathlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

import minipae

# E.164: '+' then a non-zero country-code digit, 7-14 more digits (15 max total).
_E164_RE = re.compile(r"^\+[1-9]\d{7,14}$")
_PUBKEY_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SEPARATORS_RE = re.compile(r"[\s\-().]")
_ALLOWED_ENTRY_KEYS = {"did", "agent_pubkey_hex", "pubkey_hex", "agent_npub"}


class UnmappedDidError(LookupError):
    """No route exists for a DID. Fail closed: refuse the call/lookup."""


def normalize_did(raw: str) -> str:
    """Normalise a DID to canonical E.164, or raise ValueError."""
    if not isinstance(raw, str):
        raise ValueError("DID must be a string")
    normalized = _SEPARATORS_RE.sub("", raw.strip())
    if not _E164_RE.match(normalized):
        raise ValueError(f"not an E.164 DID: {raw!r}")
    return normalized


def normalize_pubkey_hex(raw: str) -> str:
    """Normalise a 64-char hex pubkey (32 bytes), or raise ValueError."""
    if not isinstance(raw, str):
        raise ValueError("agent_pubkey_hex must be a string")
    normalized = raw.strip().lower()
    if not _PUBKEY_HEX_RE.match(normalized):
        raise ValueError("agent_pubkey_hex must be 32 bytes as 64 hex chars")
    return normalized


# Backwards-compatible private alias (existing internal call sites).
_normalize_pubkey_hex = normalize_pubkey_hex


@dataclass(frozen=True)
class DidRoute:
    """One DID -> one agent identity. Public identifiers only, no secrets."""

    did: str
    agent_pubkey_hex: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "did", normalize_did(self.did))
        object.__setattr__(self, "agent_pubkey_hex", _normalize_pubkey_hex(self.agent_pubkey_hex))

    @property
    def pubkey(self) -> bytes:
        return bytes.fromhex(self.agent_pubkey_hex)

    @property
    def agent_npub(self) -> str:
        return minipae.npub_encode(self.pubkey)

    def to_dict(self) -> dict:
        return {"did": self.did, "agent_pubkey_hex": self.agent_pubkey_hex}


def _route_from_entry(entry: object) -> DidRoute:
    if isinstance(entry, DidRoute):
        return entry
    if not isinstance(entry, Mapping):
        raise ValueError("DID mapping entries must be objects with did/agent_pubkey_hex")
    unknown = set(entry) - _ALLOWED_ENTRY_KEYS
    if unknown:
        # Fail closed on any extra field - in particular credentials must
        # never be carried by the mapping (keys belong in a vault/reference).
        raise ValueError(
            f"DID mapping entry has unsupported fields {sorted(unknown)}; "
            "mappings carry public identifiers only, never credentials"
        )
    pubkey_hex = entry.get("agent_pubkey_hex", entry.get("pubkey_hex"))
    if "did" not in entry or pubkey_hex is None:
        raise ValueError("DID mapping entry requires 'did' and 'agent_pubkey_hex'")
    route = DidRoute(did=entry["did"], agent_pubkey_hex=pubkey_hex)
    agent_npub = entry.get("agent_npub")
    if agent_npub is not None:
        try:
            decoded = minipae.npub_decode(agent_npub)
        except Exception as exc:
            raise ValueError("agent_npub does not decode") from exc
        if decoded != route.pubkey:
            raise ValueError("agent_npub does not match agent_pubkey_hex")
    return route


class DidMapping:
    """An immutable, fail-closed set of DID -> agent pubkey routes."""

    def __init__(self, routes: Iterable[DidRoute | Mapping] = ()):
        by_did: dict[str, DidRoute] = {}
        for entry in routes:
            route = _route_from_entry(entry)
            if route.did in by_did:
                raise ValueError(f"duplicate DID in mapping: {route.did}")
            by_did[route.did] = route
        self._by_did = by_did

    @classmethod
    def from_dicts(cls, entries: Iterable[Mapping]) -> "DidMapping":
        return cls(entries)

    @classmethod
    def from_json_text(cls, text: str) -> "DidMapping":
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError("DID mapping JSON must be a list of route objects")
        return cls(data)

    @classmethod
    def from_json_file(cls, path: str | pathlib.Path) -> "DidMapping":
        return cls.from_json_text(pathlib.Path(path).read_text(encoding="utf-8"))

    def resolve(self, did: str) -> DidRoute:
        """Return the single route for ``did`` or raise UnmappedDidError."""
        normalized = normalize_did(did)
        try:
            return self._by_did[normalized]
        except KeyError:
            raise UnmappedDidError(f"no agent route for DID {normalized}") from None

    def resolve_pubkey_hex(self, did: str) -> str:
        return self.resolve(did).agent_pubkey_hex

    def __contains__(self, did: object) -> bool:
        try:
            return normalize_did(did) in self._by_did  # type: ignore[arg-type]
        except ValueError:
            return False

    def __len__(self) -> int:
        return len(self._by_did)

    def to_dicts(self) -> list[dict]:
        """Serialise back to credential-free dicts (did + pubkey hex only)."""
        return [self._by_did[did].to_dict() for did in sorted(self._by_did)]


def load_did_mapping(path: str | pathlib.Path) -> DidMapping:
    """Load a DID mapping fixture from a JSON file (fail closed on any error)."""
    return DidMapping.from_json_file(path)
