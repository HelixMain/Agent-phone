"""Deterministic Reticulum seed derivation (stdlib only, no RNS import).

Kept apart from :mod:`agent_phone.reticulum` so the HKDF half of the off-grid
identity works (and is testable) even where the optional ``rns`` runtime is
not installed: one agent secp256k1 seed always expands to the same 64-byte
RNS identity key material.
"""
from __future__ import annotations

import hashlib
import hmac

# HKDF domain separation for the Reticulum leg (do not reuse elsewhere).
RETICULUM_SALT = b"AGENT-PHONE/RETICULUM/v1"
RETICULUM_INFO = b"reticulum-identity"
# RNS Identity.KEYSIZE is 512 bits = 64 bytes (32 Ed25519 sig + 32 X25519 enc).
RETICULUM_KEY_BYTES = 64


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256, stdlib only."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def derive_reticulum_seed(agent_seckey: bytes) -> bytes:
    """Deterministically expand the agent seckey into a 64-byte RNS key."""
    if len(agent_seckey) != 32:
        raise ValueError("agent seckey must be 32 bytes")
    return hkdf_sha256(agent_seckey, RETICULUM_SALT, RETICULUM_INFO, RETICULUM_KEY_BYTES)
