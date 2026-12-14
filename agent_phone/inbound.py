"""Loopback inbound routing: mapped DID -> bound session -> voice pipeline.

Layer-3 glue between the telephony adapter and the shared voice pipeline:

    inbound DID --(DidMapping)--> agent pubkey --(AgentBindingRegistry)--> binding
                                                                  |
                                                                  v
                                                      SipSession (ringing)
                                                                  |
                                                VoicePipelinePort.start_call

Refusals happen *before* any audio or pipeline work:

- unmapped DID -> :class:`~agent_phone.did_mapping.UnmappedDidError`
- mapped DID with no ``helix.agent-identity-binding/1`` record, an expired
  record, or a record for another door -> :class:`UnboundIdentityError`
- per-DID accepted-call budget exhausted -> :class:`RateLimitExceededError`
  (code ``RATE_LIMITED``), before session/PBX/pipeline; first offence in a
  window emits one ``RATE_LIMIT_ABUSE`` alert to the injected sink

The binding block is explicit per tenant (``sid_id``, ``card_id``,
``acting_hash``, declared pubkey); nothing is parsed out of Card.md at call
time. No keys and no credentials live in a record; the same fail-closed field
rules as the DID mapping apply.
"""
from __future__ import annotations

import json
import pathlib
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable

import minipae

from .binding import AgentBinding, AgentBindingRegistry, load_agent_bindings
from .did_mapping import DidMapping, UnmappedDidError, normalize_did
from .rate_limit import AbuseAlert, RateLimitConfig, RateLimiter, RateLimitExceededError
from .sip_adapter import (
    FreeSwitchAdapter,
    SipConfigError,
    SipPipelineError,
    SipSession,
    SipSessionError,
    TelephonyAdapter,
    UnboundIdentityError,
)

__all__ = [
    "AgentBinding",
    "AgentBindingRegistry",
    "VoicePipelinePort",
    "CallRecord",
    "CallLog",
    "InboundRouter",
    "load_agent_bindings",
    "UnmappedDidError",
    "UnboundIdentityError",
    "AbuseAlert",
    "RateLimitConfig",
    "RateLimiter",
    "RateLimitExceededError",
]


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
    credentials. A refusal has ``agent_pubkey_hex``/``sid_id`` set only when
    the DID routed and the identity binding was the thing that failed.
    """

    call_id: str
    did: str | None
    direction: str
    started_at: float
    outcome: str
    ended_at: float | None = None
    agent_pubkey_hex: str | None = None
    sid_id: str | None = None
    card_id: str | None = None
    card_hash: str | None = None
    acting_hash: str | None = None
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
            "sid_id": self.sid_id,
            "card_id": self.card_id,
            "card_hash": self.card_hash,
            "acting_hash": self.acting_hash,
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

    Mapping and binding lookups both fail closed; a refused DID never creates
    a session, never reaches the voice pipeline, and is still recorded as a
    refusal.
    """

    def __init__(
        self,
        mapping: DidMapping,
        bindings: AgentBindingRegistry,
        adapter: TelephonyAdapter | None = None,
        pipeline: VoicePipelinePort | None = None,
        log: CallLog | None = None,
        *,
        clock: Callable[[], float] | None = None,
        rate_limit: RateLimitConfig | object | None = None,
        alert_sink: Callable[[AbuseAlert], None] | None = None,
    ):
        # Bounded by default (§13): None means the default config, never
        # unlimited. A RateLimiter instance may be injected directly.
        if isinstance(rate_limit, RateLimiter):
            self._rate_limiter = rate_limit
        else:
            self._rate_limiter = RateLimiter(
                rate_limit, clock=clock or time.time, alert_sink=alert_sink
            )
        if not isinstance(mapping, DidMapping):
            raise SipConfigError("InboundRouter requires a DidMapping")
        if not isinstance(bindings, AgentBindingRegistry):
            raise SipConfigError("InboundRouter requires an AgentBindingRegistry")
        if log is not None and not isinstance(log, CallLog):
            raise SipConfigError("log must be a CallLog or None")
        self._mapping = mapping
        self._bindings = bindings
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
    def bindings(self) -> AgentBindingRegistry:
        return self._bindings

    @property
    def rate_limiter(self) -> RateLimiter:
        return self._rate_limiter

    @property
    def abuse_alerts(self) -> tuple[AbuseAlert, ...]:
        return tuple(self._rate_limiter.alerts)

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
            binding = self._bindings.lookup(route.agent_pubkey_hex, now=at)  # UnboundIdentityError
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

        try:
            self._rate_limiter.check_and_record(route.did, now=at)
        except RateLimitExceededError as exc:
            self._log.add(CallRecord(
                call_id=uuid.uuid4().hex,
                did=route.did,
                direction="inbound",
                started_at=at,
                ended_at=at,
                outcome="refused_rate_limited",
                agent_pubkey_hex=route.agent_pubkey_hex,
                sid_id=binding.sid_id,
                card_id=binding.card_id,
                card_hash=binding.card_hash,
                acting_hash=binding.acting_hash,
                detail=str(exc),
            ))
            raise

        session = SipSession(
            did=route.did,
            pubkey=binding.pubkey,
            sid_id=binding.sid_id,
            card_id=binding.card_id,
            card_hash=binding.card_hash,
            acting_hash=binding.acting_hash,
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
            sid_id=session.sid_id,
            card_id=session.card_id,
            card_hash=session.card_hash,
            acting_hash=session.acting_hash,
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
