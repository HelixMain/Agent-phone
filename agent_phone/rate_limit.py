"""Bounded, fail-closed rate limiting for accepted-call entry paths (§13).

The inbound router used to create a session (and call the voice pipeline)
for every mapped DID, with no bound at all. This module adds a small,
config-driven limiter keyed by actor (the router uses the normalised DID):

- fixed windows per actor; state is bounded (``max_tracked_actors``) and
  expires with the window, so a flooded actor cannot grow memory forever;
- a trip raises :class:`RateLimitExceededError` *before* any session, PBX
  registration or audio work, carrying the refusal code ``RATE_LIMITED``;
- the first offence in a window emits exactly one named abuse alert
  (:class:`AbuseAlert`, code ``RATE_LIMIT_ABUSE``) to the caller's sink;
  later offences in the same window are counted, not re-alerted;
- bad config raises :class:`RateLimitConfigError` by name at construction
  (fail closed — never silently unlimited, and there is no disable switch).

No paging/webhooks/sentry: alerts go only to the sink the caller injects
(the router's default sink is its own in-process alert list plus the call
record it already writes for every refusal).
"""
from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from .sip_adapter import SipAdapterError, SipConfigError

__all__ = [
    "RATE_LIMITED_CODE",
    "RATE_LIMIT_ABUSE_CODE",
    "AbuseAlert",
    "RateLimitConfig",
    "RateLimitConfigError",
    "RateLimitExceededError",
    "RateLimiter",
]

RATE_LIMITED_CODE = "RATE_LIMITED"
RATE_LIMIT_ABUSE_CODE = "RATE_LIMIT_ABUSE"


class RateLimitConfigError(SipConfigError):
    """Rate-limit configuration is missing/malformed: refuse by name."""


class RateLimitExceededError(SipAdapterError):
    """An actor exceeded its accepted-call budget for the current window."""

    code = RATE_LIMITED_CODE

    def __init__(self, actor: str, *, limit: int, window_s: float, retry_after_s: float):
        self.actor = actor
        self.limit = limit
        self.window_s = window_s
        self.retry_after_s = retry_after_s
        super().__init__(
            f"{RATE_LIMITED_CODE}: actor {actor!r} exceeded {limit} accepted "
            f"calls per {window_s:g}s window (retry after {retry_after_s:g}s)"
        )


@dataclass(frozen=True)
class AbuseAlert:
    """One named abuse signal per actor per window (counted, not paged)."""

    code: str
    actor: str
    at: float
    offences: int
    limit: int
    window_s: float


@dataclass(frozen=True)
class RateLimitConfig:
    """Accepted-call budget per actor per fixed window."""

    max_calls: int = 120
    window_s: float = 60.0
    max_tracked_actors: int = 1024

    def __post_init__(self) -> None:
        for name in ("max_calls", "max_tracked_actors"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise RateLimitConfigError(
                    f"rate-limit config {name} must be a positive int, got {value!r}"
                )
        window = self.window_s
        if (isinstance(window, bool) or not isinstance(window, (int, float))
                or not math.isfinite(window) or window <= 0):
            raise RateLimitConfigError(
                f"rate-limit config window_s must be a positive number, got {window!r}"
            )
        object.__setattr__(self, "window_s", float(window))

    @classmethod
    def from_mapping(cls, data: Mapping) -> "RateLimitConfig":
        """Build from a config dict; unknown keys fail closed by name."""
        if not isinstance(data, Mapping):
            raise RateLimitConfigError(f"rate-limit config must be a mapping, got {data!r}")
        allowed = {"max_calls", "window_s", "max_tracked_actors"}
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise RateLimitConfigError(
                f"unknown rate-limit config keys {unknown}; allowed: {sorted(allowed)}"
            )
        return cls(**dict(data))


@dataclass
class _ActorState:
    window_start: float
    accepted: int = 0
    offences: int = 0
    alerted: bool = False


class RateLimiter:
    """Fixed-window limiter with bounded, expiring per-actor state."""

    def __init__(
        self,
        config: RateLimitConfig | Mapping | None = None,
        *,
        clock: Callable[[], float] | None = None,
        alert_sink: Callable[[AbuseAlert], None] | None = None,
    ):
        if config is None:
            config = RateLimitConfig()
        elif isinstance(config, Mapping):
            config = RateLimitConfig.from_mapping(config)
        elif not isinstance(config, RateLimitConfig):
            raise RateLimitConfigError(
                "rate limit must be a RateLimitConfig, a mapping, or None "
                f"(bounded default); got {config!r}"
            )
        self._config = config
        self._clock = clock or time.time
        self._alert_sink = alert_sink
        self._actors: dict[str, _ActorState] = {}
        self.alerts: list[AbuseAlert] = []

    @property
    def config(self) -> RateLimitConfig:
        return self._config

    @property
    def tracked_actors(self) -> int:
        return len(self._actors)

    def offence_count(self, actor: str) -> int:
        self._prune(self._now())
        state = self._actors.get(actor)
        return state.offences if state else 0

    def _now(self) -> float:
        return float(self._clock())

    def _prune(self, now: float) -> None:
        expired = [a for a, s in self._actors.items()
                   if now - s.window_start >= self._config.window_s]
        for actor in expired:
            del self._actors[actor]

    def _state_for(self, actor: str, now: float) -> _ActorState:
        state = self._actors.get(actor)
        if state is not None and now - state.window_start >= self._config.window_s:
            del self._actors[actor]
            state = None
        if state is None:
            self._prune(now)
            while len(self._actors) >= self._config.max_tracked_actors:
                oldest = min(self._actors, key=lambda a: self._actors[a].window_start)
                del self._actors[oldest]  # bounded: evict oldest window
            state = _ActorState(window_start=now)
            self._actors[actor] = state
        return state

    def check_and_record(self, actor: str, *, now: float | None = None) -> None:
        """Record one accepted-call attempt for ``actor`` or refuse by name.

        Raising here happens before the caller creates any session. The
        first offence in a window emits one AbuseAlert (to the sink and to
        ``self.alerts``); later offences only increment the counter.
        """
        if not isinstance(actor, str) or not actor.strip():
            raise RateLimitConfigError(f"rate-limit actor must be a non-empty string, got {actor!r}")
        at = self._now() if now is None else float(now)
        state = self._state_for(actor, at)
        if state.accepted < self._config.max_calls:
            state.accepted += 1
            return
        state.offences += 1
        if not state.alerted:
            state.alerted = True
            alert = AbuseAlert(
                code=RATE_LIMIT_ABUSE_CODE, actor=actor, at=at,
                offences=state.offences, limit=self._config.max_calls,
                window_s=self._config.window_s,
            )
            self.alerts.append(alert)
            if self._alert_sink is not None:
                self._alert_sink(alert)
        retry_after = max(0.0, state.window_start + self._config.window_s - at)
        raise RateLimitExceededError(
            actor, limit=self._config.max_calls,
            window_s=self._config.window_s, retry_after_s=retry_after,
        )
