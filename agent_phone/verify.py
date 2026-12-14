"""NIP-01 event verification: canonical id + BIP-340 signature.

Any Nostr event that crosses a trust boundary (a relay, a browser caller, a
telephony bridge, a stored engram) must be verified before it can change
state. Verify, in this order:

1. shape — a mapping with string ``id``/``pubkey``/``sig`` and the NIP-01
   fields ``created_at``, ``kind``, ``tags``, ``content``;
2. id — the lowercase hex id must equal the SHA-256 of the canonical
   serialisation (``minipae.event_id``), so a tampered body cannot keep an
   old id;
3. signature — a valid BIP-340 Schnorr signature by ``pubkey`` over the id.

Any failure raises :class:`InvalidEventError` (a ``ValueError``), so callers
that already treat ``ValueError`` as "drop this message" keep working.
"""
from __future__ import annotations

import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass

import minipae

__all__ = ["InvalidEventError", "VerifiedEvent", "verify_event"]

_REQUIRED_FIELDS = ("id", "pubkey", "created_at", "kind", "tags", "content", "sig")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")


class InvalidEventError(ValueError):
    """The event is malformed, its id does not match, or its signature is bad."""


@dataclass(frozen=True)
class VerifiedEvent:
    """An event whose id and signature both verified.

    ``pubkey`` is the only identity a consumer may act on; nothing else in
    the event (including tag values) is trusted.
    """

    event: dict
    event_id: str
    pubkey: bytes
    kind: int

    @property
    def pubkey_hex(self) -> str:
        return self.pubkey.hex()

    @property
    def npub(self) -> str:
        return minipae.npub_encode(self.pubkey)


def verify_event(event: object) -> VerifiedEvent:
    """Verify a Nostr event's canonical id and signature, or raise."""
    if not isinstance(event, Mapping):
        raise InvalidEventError("event must be a mapping")
    missing = [field for field in _REQUIRED_FIELDS if field not in event]
    if missing:
        raise InvalidEventError(f"event is missing fields: {missing}")

    for field in ("id", "pubkey", "sig"):
        if not isinstance(event[field], str):
            raise InvalidEventError(f"event field {field!r} must be a hex string")
    if not isinstance(event["content"], str):
        raise InvalidEventError("event field 'content' must be a string")
    if not isinstance(event["tags"], list):
        raise InvalidEventError("event field 'tags' must be a list")
    for field in ("created_at", "kind"):
        if not isinstance(event[field], int) or isinstance(event[field], bool):
            raise InvalidEventError(f"event field {field!r} must be an integer")

    event_id = event["id"].strip().lower()
    pubkey_hex = event["pubkey"].strip().lower()
    sig_hex = event["sig"].strip().lower()
    if not _HEX64_RE.match(event_id):
        raise InvalidEventError("event id must be 32 bytes as 64 lowercase hex chars")
    if not _HEX64_RE.match(pubkey_hex):
        raise InvalidEventError("event pubkey must be 32 bytes as 64 lowercase hex chars")
    if not _HEX128_RE.match(sig_hex):
        raise InvalidEventError("event sig must be 64 bytes as 128 lowercase hex chars")

    try:
        expected_id = minipae.event_id(dict(event))
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidEventError("event cannot be hashed as NIP-01") from exc
    if not hmac.compare_digest(expected_id, event_id):
        raise InvalidEventError("event id does not match its content")

    if not minipae.schnorr_verify(
        bytes.fromhex(event_id), bytes.fromhex(pubkey_hex), bytes.fromhex(sig_hex)
    ):
        raise InvalidEventError("event signature does not verify")

    return VerifiedEvent(
        event=dict(event),
        event_id=event_id,
        pubkey=bytes.fromhex(pubkey_hex),
        kind=event["kind"],
    )
