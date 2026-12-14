"""Loopback inbound routing: mapped DID -> SID/CARD-bound session -> pipeline.

Layer-3 glue between the telephony adapter and the shared voice pipeline:

    inbound DID --(DidMapping)--> agent pubkey --(SidCardRegistry)--> SID + CARD
                                                          |
                                                          v
                                              SipSession (ringing)
                                                          |
                                            VoicePipelinePort.start_call

Two refusals happen *before* any audio or pipeline work:

- unmapped DID -> :class:`~agent_phone.did_mapping.UnmappedDidError`
- mapped DID whose identity has no SID/CARD -> :class:`UnboundIdentityError`

The SID/CARD fixture only holds public references: the agent pubkey, the
identity-binding service's ``sid`` and the agent's Card.md text (whose hash
is the ``card_id``). No keys and no credentials live here; the same
fail-closed field rules as the DID mapping apply.
"""
from __future__ import annotations

import json
import pathlib
import time
from collections.abc import Callable, Iterable, Mapping as MappingABC
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

import minipae

from .did_mapping import (
    DidMapping,
    UnmappedDidError,
    normalize_pubkey_hex,
)
from .sip_adapter import (
    FreeSwitchAdapter,
    SipCallState,
    SipConfigError,
    SipPipelineError,
    SipSession,
    TelephonyAdapter,
    UnboundIdentityError,
    card_id_for,
    validate_sid,
)

__all__ = [
    "SidCard",
    "SidCardRegistry",
    "VoicePipelinePort",
    "InboundRouter",
    "load_sid_cards",
    "UnmappedDidError",
    "UnboundIdentityError",
]

_ALLOWED_CARD_KEYS = {"agent_pubkey_hex", "pubkey_hex", "sid", "card_md"}


@dataclass(frozen=True)
class SidCard:
    """One agent's public identity binding: pubkey -> SID + Card.md hash.

    ``card_md`` is the agent's public Card.md document; ``card_id`` is its
    content hash, which is what a session and a call record carry.
    """

    agent_pubkey_hex: str
    sid: str
    card_md: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "agent_pubkey_hex", normalize_pubkey_hex(self.agent_pubkey_hex))
        object.__setattr__(self, "sid", validate_sid(self.sid))
        if not isinstance(self.card_md, str) or not self.card_md.strip():
            raise SipConfigError("card_md must be a non-empty Card.md document")
        card_id_for(self.card_md)  # validates hashability/shape early

    @property
    def card_id(self) -> str:
        return card_id_for(self.card_md)

    @property
    def agent_npub(self) -> str:
        return minipae.npub_encode(bytes.fromhex(self.agent_pubkey_hex))

    def to_dict(self) -> dict:
        return {
            "agent_pubkey_hex": self.agent_pubkey_hex,
            "sid": self.sid,
            "card_id": self.card_id,
            "agent_npub": self.agent_npub,
        }


def _card_from_entry(entry: object) -> SidCard:
    if isinstance(entry, SidCard):
        return entry
    if not isinstance(entry, MappingABC):
        raise ValueError("SID/CARD entries must be objects with agent_pubkey_hex/sid/card_md")
    unknown = set(entry) - _ALLOWED_CARD_KEYS
    if unknown:
        # Fail closed: keys and carrier credentials never live in this fixture.
        raise ValueError(
            f"SID/CARD entry has unsupported fields {sorted(unknown)}; "
            "bindings carry public identifiers only, never credentials"
        )
    pubkey_hex = entry.get("agent_pubkey_hex", entry.get("pubkey_hex"))
    if pubkey_hex is None or "sid" not in entry or "card_md" not in entry:
        raise ValueError("SID/CARD entry requires agent_pubkey_hex, sid and card_md")
    return SidCard(
        agent_pubkey_hex=pubkey_hex,
        sid=entry["sid"],
        card_md=entry["card_md"],
    )


class SidCardRegistry:
    """Immutable pubkey -> SidCard map; unknown identities fail closed."""

    def __init__(self, cards: Iterable[SidCard | MappingABC] = ()):
        by_pubkey: dict[str, SidCard] = {}
        for entry in cards:
            card = _card_from_entry(entry)
            if card.agent_pubkey_hex in by_pubkey:
                raise ValueError(
                    f"duplicate SID/CARD binding for {card.agent_pubkey_hex}"
                )
            by_pubkey[card.agent_pubkey_hex] = card
        self._by_pubkey = by_pubkey

    @classmethod
    def from_dicts(cls, entries: Iterable[MappingABC]) -> "SidCardRegistry":
        return cls(entries)

    @classmethod
    def from_json_text(cls, text: str) -> "SidCardRegistry":
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError("SID/CARD JSON must be a list of binding objects")
        return cls(data)

    @classmethod
    def from_json_file(cls, path: str | pathlib.Path) -> "SidCardRegistry":
        return cls.from_json_text(pathlib.Path(path).read_text(encoding="utf-8"))

    def lookup(self, agent_pubkey_hex: str) -> SidCard:
        """Return the binding for a pubkey, or raise UnboundIdentityError."""
        normalized = normalize_pubkey_hex(agent_pubkey_hex)
        try:
            return self._by_pubkey[normalized]
        except KeyError:
            raise UnboundIdentityError(
                f"no SID/CARD binding for agent {normalized}"
            ) from None

    def __contains__(self, agent_pubkey_hex: object) -> bool:
        try:
            return normalize_pubkey_hex(agent_pubkey_hex) in self._by_pubkey  # type: ignore[arg-type]
        except ValueError:
            return False

    def __len__(self) -> int:
        return len(self._by_pubkey)

    def to_dicts(self) -> list[dict]:
        return [self._by_pubkey[k].to_dict() for k in sorted(self._by_pubkey)]


def load_sid_cards(path: str | pathlib.Path) -> SidCardRegistry:
    """Load a SID/CARD fixture from JSON (fail closed on any error)."""
    return SidCardRegistry.from_json_file(path)


@runtime_checkable
class VoicePipelinePort(Protocol):
    """The shared STT -> agent -> TTS pipeline, implemented outside this repo.

    agent-phone only calls it with an accepted, identity-bound session, so a
    refused call can never reach audio. Implementations must be safe to call
    once per session; ``start_call`` may return a handle that the router
    keeps for the life of the call.
    """

    def start_call(self, session: SipSession) -> object: ...

    def end_call(self, session: SipSession) -> None: ...


class InboundRouter:
    """Accept or refuse an inbound call, then own the session lifecycle.

    Mapping and SID/CARD lookups both fail closed; a refused DID never
    creates a session, never reaches the voice pipeline, and (once logging is
    enabled) is still recorded as a refusal.
    """

    def __init__(
        self,
        mapping: DidMapping,
        cards: SidCardRegistry,
        adapter: TelephonyAdapter | None = None,
        pipeline: VoicePipelinePort | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ):
        if not isinstance(mapping, DidMapping):
            raise SipConfigError("InboundRouter requires a DidMapping")
        if not isinstance(cards, SidCardRegistry):
            raise SipConfigError("InboundRouter requires a SidCardRegistry")
        self._mapping = mapping
        self._cards = cards
        self._clock = clock or time.time
        if adapter is not None:
            self._adapter: TelephonyAdapter = adapter
        elif clock is None:
            self._adapter = FreeSwitchAdapter(mapping)
        else:
            self._adapter = FreeSwitchAdapter(mapping, clock=clock)
        self._pipeline = pipeline
        self._sessions: dict[str, SipSession] = {}
        self._handles: dict[str, object] = {}

    @property
    def adapter(self) -> TelephonyAdapter:
        return self._adapter

    @property
    def sessions(self) -> tuple[SipSession, ...]:
        return tuple(self._sessions.values())

    @property
    def active_sessions(self) -> tuple[SipSession, ...]:
        return tuple(s for s in self._sessions.values() if s.active)

    def _now(self) -> float:
        return self._clock()

    def route(self, did: str) -> SipSession:
        """Create a ringing session for a mapped DID, or refuse before audio."""
        route = self._adapter.route_inbound(did)          # UnmappedDidError
        card = self._cards.lookup(route.agent_pubkey_hex)  # UnboundIdentityError

        session = SipSession(
            did=route.did,
            agent_pubkey_hex=route.agent_pubkey_hex,
            sid=card.sid,
            card_id=card.card_id,
            created_at=self._now(),
        )
        self._adapter.register_session(session)
        self._sessions[session.session_id] = session

        if self._pipeline is not None:
            try:
                self._handles[session.session_id] = self._pipeline.start_call(session)
            except Exception as exc:  # pipeline down: close, never leave ringing
                session.close(outcome="failed", at=self._now())
                self._sessions.pop(session.session_id, None)
                raise SipPipelineError(
                    f"voice pipeline refused the accepted call: {exc}"
                ) from exc
        return session

    def answer(self, session: SipSession) -> SipSession:
        return self._adapter.answer(session)

    def hangup(self, session: SipSession, reason: str = "bye") -> SipSession:
        closed = self._adapter.hangup(session, reason)
        self._notify_end(closed)
        return closed

    def _notify_end(self, session: SipSession) -> None:
        if self._pipeline is not None and session.session_id in self._handles:
            handle = self._handles.pop(session.session_id)
            try:
                self._pipeline.end_call(session)
            except Exception:
                # A pipeline teardown failure must never block hangup logging.
                pass
            del handle
