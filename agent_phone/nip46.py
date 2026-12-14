"""
NIP-46 remote signing for the phone process.

The phone process is network-exposed by definition, so it must never hold the
agent's long-term nsec. It holds a throwaway transport key and talks to a
NIP-46 bunker (the agent's signer — Vantage already runs a compatible one).
A compromised phone process then costs a session, not the identity.

`PhoneSigner` wraps minipae.Nip46Client so the rest of the package can call a
single `sign_event` and get back a verified, agent-signed event.

Fail-closed rule: with no bunker session there is nothing to sign with, so
every signing call raises :class:`BunkerUnavailableError` by name *before* an
event is built. Nothing is ever signed with a local key as a fallback, and the
bunker URI (which carries no secret here) is never logged.
"""
from __future__ import annotations

import secrets

import minipae

from .identity import Identity

__all__ = ["BunkerUnavailableError", "build_unsigned", "PhoneSigner"]


class BunkerUnavailableError(RuntimeError):
    """The NIP-46 bunker is absent or unreachable: nothing can be signed.

    A ``RuntimeError`` so callers that already treat a missing signer as a
    runtime condition keep failing closed, but the name says what is missing.
    The phone process never falls back to a local key.
    """


def _describe(exc: BaseException) -> str:
    """One short, secret-free description of a transport failure."""
    detail = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
    return detail[:200]


def build_unsigned(kind: int, content: str, tags: list, pubkey_hex: str) -> dict:
    """A NIP-01 event missing only id/sig — ready for a NIP-46 bunker."""
    return {
        "kind": kind,
        "pubkey": pubkey_hex,
        "created_at": int(minipae.time.time()),
        "tags": tags,
        "content": content,
    }


class PhoneSigner:
    """Remote signer: a transport key + a NIP-46 bunker holding the agent key."""

    def __init__(self, bunker_uri: str, transport_seckey: bytes | None = None, timeout: float = 75.0):
        if not isinstance(bunker_uri, str) or not bunker_uri.strip():
            raise BunkerUnavailableError(
                "no NIP-46 bunker configured: a bunker:// URI is required"
            )
        self.bunker_uri = bunker_uri
        self.transport_seckey = transport_seckey or secrets.token_bytes(32)
        self._client = minipae.Nip46Client(bunker_uri, self.transport_seckey, timeout)
        self._agent_pubkey: str | None = None

    async def connect(self) -> str:
        try:
            await self._client.connect()
            self._agent_pubkey = await self._client.get_public_key()
        except Exception as exc:
            # Nothing signed, no half session: the refusal is named and the
            # caller can retry once the bunker is back.
            self._agent_pubkey = None
            raise BunkerUnavailableError(
                f"NIP-46 bunker unavailable at {self.bunker_uri!r}: {_describe(exc)}"
            ) from exc
        return self._agent_pubkey

    @property
    def agent_npub(self) -> str:
        if not self._agent_pubkey:
            raise BunkerUnavailableError(
                "no NIP-46 bunker session: call connect() first (the phone "
                "process holds no agent key to sign with)"
            )
        return minipae.npub_encode(bytes.fromhex(self._agent_pubkey))

    async def sign_event(self, kind: int, content: str, tags: list) -> dict:
        """Sign an event with the agent's key (held by the bunker)."""
        if not self._agent_pubkey:
            raise BunkerUnavailableError(
                "no NIP-46 bunker session: call connect() first (the phone "
                "process holds no agent key to sign with)"
            )
        unsigned = build_unsigned(kind, content, tags, self._agent_pubkey)
        try:
            return await self._client.sign_event(unsigned)
        except Exception as exc:
            raise BunkerUnavailableError(
                f"NIP-46 bunker unavailable at {self.bunker_uri!r}: {_describe(exc)}"
            ) from exc

    async def close(self) -> None:
        # Nip46Client has no explicit close; sessions are short-lived by design.
        return None
