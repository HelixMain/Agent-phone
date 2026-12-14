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
import uuid
from collections.abc import Callable, Iterable, Mapping as MappingABC
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable

import minipae

from .did_mapping import (
    DidMapping,
    UnmappedDidError,
    normalize_did,
    normalize_pubkey_hex,
)
from .sip_adapter import (
    FreeSwitchAdapter,
    SipConfigError,
    SipPipelineError,
    SipSession,
    SipSessionError,
    TelephonyAdapter,
    UnboundIdentityError,
    card_id_for,
    validate_sid,
)

__all__ = [
    "SidCard",
    "SidCardRegistry",
    "VoicePipelinePort",
    "CallRecord",
    "CallLog",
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


# -- call records / usage accounting ---------------------------------------


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


@dataclass
class CallRecord:
    """One inbound call or refusal, as a usage/accounting fact.

    Records carry public identifiers and timings only: no SDP, no audio, no
    credentials. A refusal has ``agent_pubkey_hex``/``sid`` set only when the
    DID routed and the identity binding was the thing that failed.
    """

    call_id: str
    did: str | None
    direction: str
    started_at: float
    outcome: str
    ended_at: float | None = None
    agent_pubkey_hex: str | None = None
    sid: str | None = None
    card_id: str | None = None
    detail: str | None = None

    @property
    def agent_npub(self) -> str | None:
        if self.agent_pubkey_hex is None:
            return None
        return minipae.npub_encode(bytes.fromhex(self.agent_pubkey_hex))

    @property
    def open(self) -> bool:
        return self.ended_at is None and self.outcome == "in_progress"

    @property
    def duration_s(self) -> float:
        if self.ended_at is None:
            return 0.0
        return max(0.0, self.ended_at - self.started_at)

    def to_dict(self) -> dict:
        return {
            "call_id": self.call_id,
            "direction": self.direction,
            "did": self.did,
            "agent_pubkey_hex": self.agent_pubkey_hex,
            "agent_npub": self.agent_npub,
            "sid": self.sid,
            "card_id": self.card_id,
            "started_at": _iso(self.started_at),
            "ended_at": _iso(self.ended_at),
            "duration_s": round(self.duration_s, 3),
            "outcome": self.outcome,
            "detail": self.detail,
        }


class CallLog:
    """Append-only call records; exportable as dicts or JSONL."""

    def __init__(self) -> None:
        self._records: list[CallRecord] = []

    def add(self, record: CallRecord) -> CallRecord:
        if not isinstance(record, CallRecord):
            raise SipSessionError("CallLog only accepts CallRecord instances")
        self._records.append(record)
        return record

    def get(self, call_id: str) -> CallRecord:
        try:
            return next(r for r in self._records if r.call_id == call_id)
        except StopIteration:
            raise SipSessionError(f"no call record for {call_id!r}") from None

    def close(self, call_id: str, outcome: str, at: float) -> CallRecord:
        record = self.get(call_id)
        if not record.open:
            raise SipSessionError(f"call record {call_id!r} is already closed")
        record.ended_at = at
        record.outcome = outcome
        return record

    @property
    def records(self) -> tuple[CallRecord, ...]:
        return tuple(self._records)

    @property
    def open_records(self) -> tuple[CallRecord, ...]:
        return tuple(r for r in self._records if r.open)

    @property
    def refusals(self) -> tuple[CallRecord, ...]:
        return tuple(r for r in self._records if r.outcome.startswith("refused_"))

    def to_dicts(self) -> list[dict]:
        return [r.to_dict() for r in self._records]

    def to_jsonl(self) -> str:
        return "".join(json.dumps(r.to_dict(), sort_keys=True) + "\n" for r in self._records)

    def write_jsonl(self, path: str | pathlib.Path) -> pathlib.Path:
        target = pathlib.Path(path)
        target.write_text(self.to_jsonl(), encoding="utf-8")
        return target

    def __len__(self) -> int:
        return len(self._records)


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
        log: CallLog | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ):
        if not isinstance(mapping, DidMapping):
            raise SipConfigError("InboundRouter requires a DidMapping")
        if not isinstance(cards, SidCardRegistry):
            raise SipConfigError("InboundRouter requires a SidCardRegistry")
        if log is not None and not isinstance(log, CallLog):
            raise SipConfigError("log must be a CallLog or None")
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
        self._log = log if log is not None else CallLog()
        self._sessions: dict[str, SipSession] = {}
        self._handles: dict[str, object] = {}

    @property
    def adapter(self) -> TelephonyAdapter:
        return self._adapter

    @property
    def log(self) -> CallLog:
        return self._log

    @property
    def sessions(self) -> tuple[SipSession, ...]:
        return tuple(self._sessions.values())

    @property
    def active_sessions(self) -> tuple[SipSession, ...]:
        return tuple(s for s in self._sessions.values() if s.active)

    def _now(self) -> float:
        return self._clock()

    @staticmethod
    def _safe_did(did: object) -> str | None:
        try:
            return normalize_did(did)  # type: ignore[arg-type]
        except ValueError:
            return None

    def route(self, did: str) -> SipSession:
        """Create a ringing session for a mapped DID, or refuse before audio.

        Both refusals are recorded in the call log and never reach the voice
        pipeline.
        """
        at = self._now()
        safe_did = self._safe_did(did)
        if safe_did is None:
            self._log.add(CallRecord(
                call_id=uuid.uuid4().hex,
                did=None,
                direction="inbound",
                started_at=at,
                ended_at=at,
                outcome="refused_invalid_did",
                detail="DID is not valid E.164",
            ))
            raise ValueError(f"not an E.164 DID: {did!r}")
        try:
            route = self._adapter.route_inbound(did)          # UnmappedDidError
        except UnmappedDidError as exc:
            self._log.add(CallRecord(
                call_id=uuid.uuid4().hex,
                did=safe_did,
                direction="inbound",
                started_at=at,
                ended_at=at,
                outcome="refused_unmapped_did",
                detail=str(exc),
            ))
            raise

        try:
            card = self._cards.lookup(route.agent_pubkey_hex)  # UnboundIdentityError
        except UnboundIdentityError as exc:
            self._log.add(CallRecord(
                call_id=uuid.uuid4().hex,
                did=route.did,
                direction="inbound",
                started_at=at,
                ended_at=at,
                outcome="refused_unbound_identity",
                agent_pubkey_hex=route.agent_pubkey_hex,
                detail=str(exc),
            ))
            raise

        session = SipSession(
            did=route.did,
            agent_pubkey_hex=route.agent_pubkey_hex,
            sid=card.sid,
            card_id=card.card_id,
            created_at=at,
        )
        self._adapter.register_session(session)
        self._sessions[session.session_id] = session
        self._log.add(CallRecord(
            call_id=session.session_id,
            did=session.did,
            direction="inbound",
            started_at=at,
            outcome="in_progress",
            agent_pubkey_hex=session.agent_pubkey_hex,
            sid=session.sid,
            card_id=session.card_id,
        ))

        if self._pipeline is not None:
            try:
                self._handles[session.session_id] = self._pipeline.start_call(session)
            except Exception as exc:  # pipeline down: close, never leave ringing
                session.close(outcome="failed", at=self._now())
                self._sessions.pop(session.session_id, None)
                self._log.close(session.session_id, "failed", self._now())
                raise SipPipelineError(
                    f"voice pipeline refused the accepted call: {exc}"
                ) from exc
        return session

    def answer(self, session: SipSession) -> SipSession:
        return self._adapter.answer(session)

    def hangup(self, session: SipSession, reason: str = "bye") -> SipSession:
        closed = self._adapter.hangup(session, reason)
        self._close_record(closed, "hangup")
        self._notify_end(closed)
        return closed

    def pbx_restarted(self, reason: str = "pbx_restart") -> tuple[SipSession, ...]:
        """Close every active session after a PBX restart, and log each one.

        Synchronous and idempotent: it never waits on the PBX, never resumes
        a caller, and a second call is a no-op. Sessions keep their ended
        state so a late hangup fails closed instead of hanging.
        """
        at = self._now()
        closed: list[SipSession] = []
        for session in list(self._sessions.values()):
            if not session.active:
                continue
            session.close(outcome=reason, at=at)
            self._close_record(session, reason)
            self._notify_end(session)
            closed.append(session)
        self._adapter.on_transport_reset()
        return tuple(closed)

    def _close_record(self, session: SipSession, outcome: str) -> None:
        try:
            self._log.close(session.session_id, outcome,
                            session.ended_at if session.ended_at is not None else self._now())
        except SipSessionError:
            # A session without an open record (e.g. adopted from elsewhere)
            # must not break teardown; the session state is already closed.
            pass

    def _notify_end(self, session: SipSession) -> None:
        if self._pipeline is not None and session.session_id in self._handles:
            self._handles.pop(session.session_id)
            try:
                self._pipeline.end_call(session)
            except Exception:
                # A pipeline teardown failure must never block hangup logging.
                pass
