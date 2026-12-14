"""agent-identity-binding/1 — the telephone door's per-tenant binding block.

Canonical record landed in OMO at ``9cf5108``
(``agent-os/contracts/agent-identity-binding.{json,md}``). This module is the
agent-phone side only: it validates the record's fields against the contract
grammar and hands the parsed values to the call router, so nothing has to be
re-parsed out of Card.md at call time.

Record fields (all required unless marked optional):

    schema        the record type, ``helix.agent-identity-binding/1``
    sid_id        SID certificate id verbatim, ``^sid_[a-z0-9][a-z0-9-]*$``
    card_id       the card id, ``^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$``
                  (e.g. ``dna_eco_voice``), NOT a digest
    acting_hash   bare 64-char lowercase hex
    card_hash     optional Card.md digest, bare 64-char lowercase hex
    pubkey        {"alg": ed25519|secp256k1-xonly, "encoding": hex|bech32,
                   "value": ...}
    door          browser | mesh | telephone
    issued_at     optional integer (unix seconds)
    expires_at    optional integer (unix seconds)
    signer_pubkey optional pubkey object (the issuer that pinned the record)
    signature     optional Ed25519 signature hex
    carrier       optional object (excluded from the signed body)

Fail-closed rules:

- A record with a missing required field, an unknown field (including the
  retired ``type`` alias for ``schema``), a colon-form ``sid:`` id, a hash
  where a card id belongs, or a bare-string pubkey is rejected at load.
- ``lookup`` raises :class:`UnboundIdentityError` for an unknown pubkey, an
  expired record, or a record for another door.
- The legacy ``sha256:`` hash spelling is accepted as *input* only and
  normalised to bare hex, so a prefixed value is never stored or compared.

Signature verification of the record is the issuer's (OMO/SID) job: the
telephone door consumes an already-admitted record from its trusted control
plane and refuses anything structurally invalid here. Records are kept
verbatim (``AgentBinding.record``) with a canonical body helper for consumers
that verify the signature themselves.
"""
from __future__ import annotations

import json
import pathlib
from collections.abc import Iterable, Mapping as MappingABC
from dataclasses import dataclass, field

from .did_mapping import normalize_pubkey_hex
from .sip_adapter import (
    IdentityBindingError,
    PubkeyRef,
    UnboundIdentityError,
    normalize_hash_hex,
    validate_card_id,
    validate_sid_id,
)

__all__ = [
    "AgentBinding",
    "AgentBindingRegistry",
    "BindingDoor",
    "load_agent_bindings",
    "RECORD_TYPE",
]

RECORD_TYPE = "helix.agent-identity-binding/1"

_REQUIRED = ("schema", "sid_id", "card_id", "acting_hash", "pubkey", "door")
_OPTIONAL = ("card_hash", "issued_at", "expires_at", "signer_pubkey", "signature", "carrier")
# Only fields the contract names may appear in a signed body: no ``type``
# alias, no door-specific extras.
_ALLOWED = set(_REQUIRED) | set(_OPTIONAL)
_SIGNED_EXCLUDED = ("signature", "carrier")

DOORS = frozenset({"browser", "mesh", "telephone"})
TELEPHONE_DOOR = "telephone"


class BindingDoor(str):
    """Contract door values (kept as plain strings for JSON friendliness)."""

    BROWSER = "browser"
    MESH = "mesh"
    TELEPHONE = "telephone"
    ALL = DOORS


def _validate_time(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise IdentityBindingError(f"{name} must be an integer unix timestamp")
    if value < 0:
        raise IdentityBindingError(f"{name} must not be negative")
    return value


def _validate_signature(value: object) -> str:
    if not isinstance(value, str):
        raise IdentityBindingError("signature must be a hex string")
    normalized = value.strip().lower()
    if len(normalized) != 128 or any(c not in "0123456789abcdef" for c in normalized):
        raise IdentityBindingError("signature must be 64 bytes as 128 lowercase hex chars")
    return normalized


@dataclass(frozen=True)
class AgentBinding:
    """One parsed agent-identity-binding/1 record for a single tenant.

    Carries public identifiers, hashes and the declared key algorithm only.
    ``record`` holds the record exactly as issued so a consumer can re-derive
    the signed body; no field is recovered from Card.md at call time.
    """

    sid_id: str
    card_id: str
    acting_hash: str
    pubkey: PubkeyRef
    door: str
    card_hash: str | None = None
    issued_at: int | None = None
    expires_at: int | None = None
    signer_pubkey: PubkeyRef | None = None
    signature: str | None = None
    carrier: dict | None = None
    record: dict = field(default_factory=dict, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "sid_id", validate_sid_id(self.sid_id))
        object.__setattr__(self, "card_id", validate_card_id(self.card_id))
        object.__setattr__(self, "acting_hash", normalize_hash_hex(self.acting_hash, "acting_hash"))
        if self.card_hash is not None:
            object.__setattr__(self, "card_hash", normalize_hash_hex(self.card_hash, "card_hash"))
        if not isinstance(self.pubkey, PubkeyRef):
            raise IdentityBindingError(
                "pubkey must be an object {alg, encoding, value}, never a bare string"
            )
        door = self.door.strip().lower() if isinstance(self.door, str) else ""
        if door not in DOORS:
            raise IdentityBindingError(f"door must be one of {sorted(DOORS)}, got {self.door!r}")
        object.__setattr__(self, "door", door)
        if self.issued_at is not None:
            object.__setattr__(self, "issued_at", _validate_time(self.issued_at, "issued_at"))
        if self.expires_at is not None:
            object.__setattr__(self, "expires_at", _validate_time(self.expires_at, "expires_at"))
        if self.signer_pubkey is not None and not isinstance(self.signer_pubkey, PubkeyRef):
            raise IdentityBindingError("signer_pubkey must be a pubkey object")
        if self.signature is not None:
            object.__setattr__(self, "signature", _validate_signature(self.signature))
        if self.carrier is not None and not isinstance(self.carrier, MappingABC):
            raise IdentityBindingError("carrier must be an object")

    @classmethod
    def from_record(cls, record: MappingABC) -> "AgentBinding":
        """Validate one contract record (fail closed on any grammar violation)."""
        if not isinstance(record, MappingABC):
            raise IdentityBindingError(f"{RECORD_TYPE} records must be objects")
        unknown = set(record) - _ALLOWED
        if unknown:
            raise IdentityBindingError(
                f"{RECORD_TYPE} record has unsupported fields {sorted(unknown)}; "
                "bindings carry public references only, never credentials"
            )
        missing = [name for name in _REQUIRED if name not in record]
        if missing:
            raise IdentityBindingError(f"{RECORD_TYPE} record is missing fields {missing}")
        schema = record["schema"]
        if schema != RECORD_TYPE:
            raise IdentityBindingError(
                f"record schema must be {RECORD_TYPE!r}, got {schema!r}"
            )
        return cls(
            sid_id=record["sid_id"],
            card_id=record["card_id"],
            card_hash=record.get("card_hash"),
            acting_hash=record["acting_hash"],
            pubkey=PubkeyRef.from_dict(record["pubkey"]),
            door=record["door"],
            issued_at=record.get("issued_at"),
            expires_at=record.get("expires_at"),
            signer_pubkey=(
                PubkeyRef.from_dict(record["signer_pubkey"])
                if record.get("signer_pubkey") is not None else None
            ),
            signature=record.get("signature"),
            carrier=dict(record["carrier"]) if record.get("carrier") is not None else None,
            record=dict(record),
        )

    @property
    def agent_pubkey_hex(self) -> str:
        return self.pubkey.hex

    @property
    def agent_npub(self) -> str:
        return self.pubkey.npub

    def expired(self, now: float) -> bool:
        return self.expires_at is not None and now > self.expires_at

    def canonical_body(self) -> dict:
        """The signed body: record minus ``signature`` and ``carrier``."""
        return {k: v for k, v in self.record.items() if k not in _SIGNED_EXCLUDED}

    def canonical_json(self) -> str:
        """Compact, key-sorted canonical serialisation of the signed body."""
        return json.dumps(
            self.canonical_body(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )

    def canonical_body_bytes(self) -> bytes:
        return self.canonical_json().encode("utf-8")

    def to_record(self) -> dict:
        """The full record as issued (round-trip; used by fixtures/export)."""
        if self.record:
            return dict(self.record)
        record = {
            "schema": RECORD_TYPE,
            "sid_id": self.sid_id,
            "card_id": self.card_id,
            "acting_hash": self.acting_hash,
            "pubkey": self.pubkey.to_dict(),
            "door": self.door,
        }
        if self.card_hash is not None:
            record["card_hash"] = self.card_hash
        return record


class AgentBindingRegistry:
    """Immutable pubkey -> AgentBinding map for the telephone door."""

    def __init__(self, bindings: Iterable[AgentBinding | MappingABC] = ()):
        by_pubkey: dict[str, AgentBinding] = {}
        for entry in bindings:
            binding = entry if isinstance(entry, AgentBinding) else AgentBinding.from_record(entry)
            key = normalize_pubkey_hex(binding.agent_pubkey_hex)
            if key in by_pubkey:
                raise IdentityBindingError(f"duplicate binding for agent {key}")
            by_pubkey[key] = binding
        self._by_pubkey = by_pubkey

    @classmethod
    def from_records(cls, records: Iterable[MappingABC]) -> "AgentBindingRegistry":
        return cls(records)

    @classmethod
    def from_json_text(cls, text: str) -> "AgentBindingRegistry":
        data = json.loads(text)
        if not isinstance(data, list):
            raise IdentityBindingError("binding fixtures must be a JSON list of records")
        return cls(data)

    @classmethod
    def from_json_file(cls, path: str | pathlib.Path) -> "AgentBindingRegistry":
        return cls.from_json_text(pathlib.Path(path).read_text(encoding="utf-8"))

    def lookup(
        self,
        agent_pubkey_hex: str,
        *,
        now: float | None = None,
        door: str = TELEPHONE_DOOR,
    ) -> AgentBinding:
        """Return the telephone-door binding for a pubkey, or refuse the call.

        Missing, expired and wrong-door records all raise
        :class:`UnboundIdentityError`; there is no default binding.
        """
        normalized = normalize_pubkey_hex(agent_pubkey_hex)
        try:
            binding = self._by_pubkey[normalized]
        except KeyError:
            raise UnboundIdentityError(
                f"no {RECORD_TYPE} record for agent {normalized}"
            ) from None
        if binding.door != door:
            raise UnboundIdentityError(
                f"binding for agent {normalized} is for door {binding.door!r}, "
                f"not {door!r}"
            )
        if now is not None and binding.expired(now):
            raise UnboundIdentityError(
                f"binding for agent {normalized} expired at {binding.expires_at}"
            )
        return binding

    def __contains__(self, agent_pubkey_hex: object) -> bool:
        try:
            return normalize_pubkey_hex(agent_pubkey_hex) in self._by_pubkey  # type: ignore[arg-type]
        except ValueError:
            return False

    def __len__(self) -> int:
        return len(self._by_pubkey)

    def to_records(self) -> list[dict]:
        return [binding.to_record() for _, binding in sorted(self._by_pubkey.items())]


def load_agent_bindings(path: str | pathlib.Path) -> AgentBindingRegistry:
    """Load agent-identity-binding/1 records from JSON (fail closed)."""
    return AgentBindingRegistry.from_json_file(path)
