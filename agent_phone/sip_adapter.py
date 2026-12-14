"""SIP/telephony adapter contract for the telephone door.

This module is the interface between the phone/PBX world and the
Nostr-native agent identity used everywhere else in agent-phone. It is
deliberately *small* and *fail closed*: no SIP stack, no carrier account,
no number purchase, and no media engine live here. A real telephony
adapter (FreeSWITCH, a SIP trunk, a PBX) implements this surface and owns
all carrier credentials in its own vault.

Ports (see ``docs/sip-adapter-contract.md`` for the full contract)::

    inbound route   DID --(DidMapping)--> one agent pubkey
    session         SipSession state machine, bound to SID + CARD
    answer/hold     local PBX operations on an active session
    DTMF            digits on an answered session
    transfer        blind/attended hand-off (needs a trunk for PSTN targets)
    termination     hangup closes the session exactly once
    restart         PBX restart closes active sessions cleanly (no hang)

Fail-closed rules implemented here:

- No trunk configured -> outbound dial, PSTN transfer and any carrier
  action raise :class:`TrunkNotConfiguredError`. Inbound loopback routing,
  answer, hold, DTMF and hangup still work because they need no carrier.
- Outbound calling is blocked on the user (no number purchased, no carrier
  authorization): ``dial()`` always refuses, with or without a trunk.
- A DID with no route raises :class:`~agent_phone.did_mapping.UnmappedDidError`
  before any audio is touched.
- A session operation in the wrong state raises :class:`InvalidSipStateError`;
  a session the adapter never registered raises :class:`UnknownSessionError`.
- Credentials are carried by reference (``TrunkConfig.reference``, e.g.
  ``vault://telnyx/trunk-main``), never inline.

Nothing here sends a SIP packet. The stub records what it would do so the
routing, logging and recovery layers can be tested without a PBX.
"""
from __future__ import annotations

import abc
import hashlib
import re
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

import minipae

from .did_mapping import (
    DidMapping,
    DidRoute,
    UnmappedDidError,
    normalize_did,
    normalize_pubkey_hex,
)

__all__ = [
    "SipAdapterError",
    "SipConfigError",
    "TrunkNotConfiguredError",
    "OutboundBlockedError",
    "SipRoutingError",
    "UnboundIdentityError",
    "SipSessionError",
    "UnknownSessionError",
    "InvalidSipStateError",
    "SipDtmfError",
    "SipTransferError",
    "SipPipelineError",
    "SipCallState",
    "ACTIVE_STATES",
    "SipSession",
    "DtmfEvent",
    "TrunkConfig",
    "TelephonyAdapter",
    "FreeSwitchAdapter",
    "UnmappedDidError",
    "validate_dtmf",
    "validate_transfer_target",
    "validate_sid",
    "card_id_for",
]

# DTMF as accepted on a telephone keypad (A-D exist on trunk/special sets).
_DTMF_RE = re.compile(r"^[0-9A-Da-d*#]+$")
# Transfer targets are SIP/TEL URIs, never raw numbers with credentials in them.
_TRANSFER_TARGET_RE = re.compile(r"^(?:sips?|tel):[^\s@]+(?:@[^\s]+)?$")
_SID_RE = re.compile(r"^[^\s]{1,128}$")
_CARD_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


# -- error taxonomy ---------------------------------------------------------


class SipAdapterError(Exception):
    """Base class for every telephony-adapter failure. All are fail closed."""


class SipConfigError(SipAdapterError):
    """Local adapter/trunk configuration is missing or malformed."""


class TrunkNotConfiguredError(SipConfigError):
    """No carrier trunk configured: outbound/PSTN/transfer must fail closed."""


class OutboundBlockedError(SipAdapterError):
    """Outbound calling is blocked on the user (no number, no authorization)."""


class SipRoutingError(SipAdapterError):
    """An inbound routing decision failed; the call must be refused."""


class UnboundIdentityError(SipRoutingError):
    """The routed identity has no SID/CARD binding; refuse before audio."""


class SipSessionError(SipAdapterError):
    """Session lifecycle violation."""


class UnknownSessionError(SipSessionError):
    """The adapter has no record of this session (never registered/restarted)."""


class InvalidSipStateError(SipSessionError):
    """The operation is not allowed in the session's current state."""


class SipDtmfError(SipAdapterError):
    """Invalid DTMF digits, or DTMF on a session that cannot carry it."""


class SipTransferError(SipAdapterError):
    """Invalid transfer target, or a transfer from an invalid state."""


class SipPipelineError(SipAdapterError):
    """The shared STT/agent/TTS pipeline failed to accept an accepted call."""


# -- session model ----------------------------------------------------------


class SipCallState(str, Enum):
    """Lifecycle of one inbound call leg.

    ``RINGING -> ANSWERED -> (HELD <-> ANSWERED) -> TRANSFERRED``
    ``*  -> ENDED`` (hangup, PBX restart, or failure)
    """

    RINGING = "ringing"
    ANSWERED = "answered"
    HELD = "held"
    TRANSFERRED = "transferred"
    ENDED = "ended"
    FAILED = "failed"


ACTIVE_STATES = frozenset(
    {SipCallState.RINGING, SipCallState.ANSWERED, SipCallState.HELD}
)


def _validate_sid(sid: object) -> str:
    if not isinstance(sid, str):
        raise SipConfigError("sid must be a string")
    normalized = sid.strip()
    if not _SID_RE.match(normalized):
        raise SipConfigError("sid must be 1-128 non-whitespace characters")
    return normalized


def validate_sid(sid: object) -> str:
    """Public SID check used by both the session model and the card registry."""
    return _validate_sid(sid)


def card_id_for(card_md: str) -> str:
    """Content hash of a Card.md document: ``sha256:`` + 64 lowercase hex."""
    if not isinstance(card_md, str) or not card_md.strip():
        raise SipConfigError("card_md must be a non-empty Card.md document")
    return "sha256:" + hashlib.sha256(card_md.encode("utf-8")).hexdigest()


def _validate_card_id(card_id: object) -> str:
    if not isinstance(card_id, str) or not _CARD_ID_RE.match(card_id.strip()):
        raise SipConfigError("card_id must be 'sha256:' + 64 lowercase hex chars")
    return card_id.strip()


@dataclass
class SipSession:
    """One inbound call, bound to exactly one agent identity, SID and CARD.

    ``sid`` is the identity-binding service's stable identifier and
    ``card_id`` is the content hash of that agent's Card.md. Both are public
    references: this object carries no keys and no credentials.
    """

    did: str
    agent_pubkey_hex: str
    sid: str
    card_id: str
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    direction: str = "inbound"
    state: SipCallState = SipCallState.RINGING
    trunk_ref: str | None = None
    created_at: float = field(default_factory=time.time)
    answered_at: float | None = None
    ended_at: float | None = None
    outcome: str | None = None
    transfer_target: str | None = None

    def __post_init__(self) -> None:
        self.did = normalize_did(self.did)
        self.agent_pubkey_hex = normalize_pubkey_hex(self.agent_pubkey_hex)
        self.sid = _validate_sid(self.sid)
        self.card_id = _validate_card_id(self.card_id)
        if self.direction != "inbound":
            raise SipConfigError("only inbound sessions are created in this repo")

    @property
    def agent_pubkey(self) -> bytes:
        return bytes.fromhex(self.agent_pubkey_hex)

    @property
    def agent_npub(self) -> str:
        return minipae.npub_encode(self.agent_pubkey)

    @property
    def active(self) -> bool:
        return self.state in ACTIVE_STATES

    def mark_answered(self, at: float | None = None) -> "SipSession":
        if self.state is not SipCallState.RINGING:
            raise InvalidSipStateError(f"cannot answer from state {self.state.value}")
        self.answered_at = time.time() if at is None else at
        self.state = SipCallState.ANSWERED
        return self

    def mark_held(self) -> "SipSession":
        if self.state is not SipCallState.ANSWERED:
            raise InvalidSipStateError(f"cannot hold from state {self.state.value}")
        self.state = SipCallState.HELD
        return self

    def mark_resumed(self) -> "SipSession":
        if self.state is not SipCallState.HELD:
            raise InvalidSipStateError(f"cannot resume from state {self.state.value}")
        self.state = SipCallState.ANSWERED
        return self

    def mark_transferred(self, target: str) -> "SipSession":
        if self.state not in (SipCallState.ANSWERED, SipCallState.HELD):
            raise InvalidSipStateError(
                f"cannot transfer from state {self.state.value}"
            )
        self.transfer_target = validate_transfer_target(target)
        self.state = SipCallState.TRANSFERRED
        return self

    def close(self, outcome: str, at: float | None = None) -> "SipSession":
        """Terminate the session exactly once. Double close fails closed."""
        if not self.active:
            raise InvalidSipStateError(
                f"cannot close a session already {self.state.value}"
            )
        self.ended_at = time.time() if at is None else at
        self.outcome = outcome
        self.state = SipCallState.ENDED if outcome != "failed" else SipCallState.FAILED
        return self

    @property
    def duration_s(self) -> float:
        end = self.ended_at if self.ended_at is not None else time.time()
        return max(0.0, end - self.created_at)


@dataclass(frozen=True)
class DtmfEvent:
    """Digits sent on a session (recorded, not transmitted, by the stub)."""

    session_id: str
    digits: str
    at: float

    def to_dict(self) -> dict:
        return {"session_id": self.session_id, "digits": self.digits, "at": self.at}


def validate_dtmf(digits: str) -> str:
    """Return normalised DTMF digits (upper-case) or raise SipDtmfError."""
    if not isinstance(digits, str):
        raise SipDtmfError("DTMF digits must be a string")
    normalized = digits.strip().upper()
    if not normalized or not _DTMF_RE.match(normalized):
        raise SipDtmfError(f"invalid DTMF digits: {digits!r}")
    if len(normalized) > 64:
        raise SipDtmfError("DTMF burst longer than 64 digits")
    return normalized


def validate_transfer_target(target: str) -> str:
    """Return a SIP/TEL URI target or raise SipTransferError."""
    if not isinstance(target, str):
        raise SipTransferError("transfer target must be a string")
    normalized = target.strip()
    if not _TRANSFER_TARGET_RE.match(normalized):
        raise SipTransferError(
            "transfer target must be a sip:, sips: or tel: URI without credentials"
        )
    if "password" in normalized.lower() or "token=" in normalized.lower():
        raise SipTransferError("transfer target must not carry credentials")
    return normalized


# -- trunk config -----------------------------------------------------------


@dataclass(frozen=True)
class TrunkConfig:
    """A carrier trunk described by *reference* only.

    ``reference`` points at a vault entry (for example
    ``vault://telnyx/trunk-main``); the username/password/token live there,
    never inline in this repo, a log line, or a call log record.
    """

    provider: str
    reference: str

    def __post_init__(self) -> None:
        provider = self.provider.strip().lower() if isinstance(self.provider, str) else ""
        if not provider or not re.match(r"^[a-z][a-z0-9_-]{1,31}$", provider):
            raise SipConfigError("trunk provider must be a short lowercase slug")
        reference = self.reference.strip() if isinstance(self.reference, str) else ""
        if not reference or len(reference) > 256 or re.search(r"\s", reference):
            raise SipConfigError(
                "trunk reference must be a non-empty vault reference (no whitespace)"
            )
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "reference", reference)

    def to_dict(self) -> dict:
        return {"provider": self.provider, "reference": self.reference}


# -- adapter interface ------------------------------------------------------


class TelephonyAdapter(abc.ABC):
    """The telephony port an OMO/Helixmain PBX bridge implements or consumes.

    Every method either succeeds locally or raises a :class:`SipAdapterError`
    subclass; none of them may fall back to a default agent, a default DID,
    or an unauthenticated path.
    """

    @property
    @abc.abstractmethod
    def trunk_configured(self) -> bool:
        """True when a carrier trunk reference is configured (not its secrets)."""

    @abc.abstractmethod
    def route_inbound(self, did: str) -> DidRoute:
        """Map an inbound DID to exactly one agent, or raise UnmappedDidError."""

    @abc.abstractmethod
    def register_session(self, session: SipSession) -> SipSession:
        """Track a locally created session so later operations can address it."""

    @abc.abstractmethod
    def answer(self, session: SipSession) -> SipSession:
        """Answer a ringing session (local PBX operation, no trunk needed)."""

    @abc.abstractmethod
    def hold(self, session: SipSession) -> SipSession:
        """Put an answered session on hold."""

    @abc.abstractmethod
    def resume(self, session: SipSession) -> SipSession:
        """Take a held session off hold."""

    @abc.abstractmethod
    def send_dtmf(self, session: SipSession, digits: str) -> DtmfEvent:
        """Send DTMF digits on an answered/held session."""

    @abc.abstractmethod
    def transfer(
        self, session: SipSession, target: str, *, attended: bool = False
    ) -> SipSession:
        """Transfer a session to a SIP/TEL URI; needs a trunk for PSTN targets."""

    @abc.abstractmethod
    def hangup(self, session: SipSession, reason: str = "bye") -> SipSession:
        """Terminate the session exactly once and record the outcome."""

    @abc.abstractmethod
    def on_transport_reset(self) -> None:
        """The PBX restarted: drop cached session state, do not hang or resume."""

    @abc.abstractmethod
    def dial(self, did: str, sdp: str | None = None) -> dict:
        """Outbound call. Blocked on the user in this repo: always refuses."""


class FreeSwitchAdapter(TelephonyAdapter):
    """FreeSWITCH-shaped stub: local signalling semantics, no media, no carrier.

    Inbound loopback (route -> answer -> DTMF/hold -> hangup) works without a
    trunk. Anything that would leave the box (outbound dial, PSTN transfer,
    carrier registration) fails closed with :class:`TrunkNotConfiguredError`
    while ``trunk=None``, and outbound dial refuses even with a trunk until
    the user authorizes a number.
    """

    def __init__(
        self,
        mapping: DidMapping,
        trunk: TrunkConfig | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ):
        if not isinstance(mapping, DidMapping):
            raise SipConfigError("FreeSwitchAdapter requires a DidMapping")
        if trunk is not None and not isinstance(trunk, TrunkConfig):
            raise SipConfigError("trunk must be a TrunkConfig or None")
        self._mapping = mapping
        self._trunk = trunk
        self._clock = clock
        self._sessions: dict[str, SipSession] = {}
        # Audit trail: what the stub would have asked the PBX to do.
        self.dtmf_events: list[DtmfEvent] = []
        self.actions: list[dict] = []

    @property
    def trunk_configured(self) -> bool:
        return self._trunk is not None

    @property
    def trunk(self) -> TrunkConfig | None:
        return self._trunk

    def _record(self, action: str, session: SipSession, **detail) -> None:
        entry = {"action": action, "session_id": session.session_id, "at": self._clock()}
        entry.update(detail)
        self.actions.append(entry)

    def _require_known(self, session: SipSession) -> SipSession:
        if not isinstance(session, SipSession):
            raise SipSessionError("expected a SipSession")
        known = self._sessions.get(session.session_id)
        if known is None:
            raise UnknownSessionError(
                f"session {session.session_id} is not registered with this adapter"
            )
        return known

    def route_inbound(self, did: str) -> DidRoute:
        return self._mapping.resolve(did)

    def register_session(self, session: SipSession) -> SipSession:
        if not isinstance(session, SipSession):
            raise SipSessionError("expected a SipSession")
        self._sessions[session.session_id] = session
        self._record("register_session", session, did=session.did, sid=session.sid)
        return session

    def answer(self, session: SipSession) -> SipSession:
        known = self._require_known(session)
        known.mark_answered(at=self._clock())
        self._record("answer", known)
        return known

    def hold(self, session: SipSession) -> SipSession:
        known = self._require_known(session)
        known.mark_held()
        self._record("hold", known)
        return known

    def resume(self, session: SipSession) -> SipSession:
        known = self._require_known(session)
        known.mark_resumed()
        self._record("resume", known)
        return known

    def send_dtmf(self, session: SipSession, digits: str) -> DtmfEvent:
        known = self._require_known(session)
        normalized = validate_dtmf(digits)
        if known.state not in (SipCallState.ANSWERED, SipCallState.HELD):
            raise InvalidSipStateError(
                f"cannot send DTMF in state {known.state.value}"
            )
        event = DtmfEvent(known.session_id, normalized, self._clock())
        self.dtmf_events.append(event)
        self._record("send_dtmf", known, digits=normalized)
        return event

    def transfer(
        self, session: SipSession, target: str, *, attended: bool = False
    ) -> SipSession:
        known = self._require_known(session)
        if known.state not in (SipCallState.ANSWERED, SipCallState.HELD):
            raise InvalidSipStateError(
                f"cannot transfer in state {known.state.value}"
            )
        validated = validate_transfer_target(target)
        if self._trunk is None:
            # Fail closed: never half-transfer a caller when no trunk exists.
            raise TrunkNotConfiguredError(
                "no trunk configured: transfer requires a carrier reference"
            )
        known.mark_transferred(validated)
        self._record(
            "transfer", known, target=validated, attended=bool(attended),
            trunk=self._trunk.reference,
        )
        return known

    def hangup(self, session: SipSession, reason: str = "bye") -> SipSession:
        known = self._require_known(session)
        known.close(outcome="hangup", at=self._clock())
        self._record("hangup", known, reason=reason)
        return known

    def on_transport_reset(self) -> None:
        """FreeSWITCH restarted: our session handles are dead; keep no stale state."""
        self.actions.append({
            "action": "transport_reset",
            "sessions_forgotten": len(self._sessions),
            "at": self._clock(),
        })
        self._sessions.clear()

    def dial(self, did: str, sdp: str | None = None) -> dict:
        # Fail closed before anything else: with no trunk there is no path out.
        if self._trunk is None:
            raise TrunkNotConfiguredError(
                "no trunk configured: outbound dial is unavailable"
            )
        raise OutboundBlockedError(
            "outbound calling is blocked on the user: no number purchased and "
            "no carrier authorization yet"
        )
