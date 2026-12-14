"""Unit tests for the Reticulum/LXMF fallback transport (Phase 7).

RNS is an optional runtime dependency. These tests skip cleanly (never fail)
when the real ``rns`` package is absent or lacks the capabilities this module
needs; the pure HKDF seed derivation runs everywhere.

Tested against ``rns`` 1.6.2 (capabilities: ``LOG_CRITICAL``, ``Reticulum``,
``Identity.from_bytes``, 16-byte destination hashes).
"""
import tempfile

import pytest

from agent_phone import (
    Identity,
    ReticulumIdentity,
    derive_reticulum_hash,
    derive_reticulum_seed,
)


def _require_rns():
    """Importorskip + explicit capability check for a real RNS runtime.

    An import alone is not enough: old or partial installs expose a module
    that cannot start a Reticulum instance or derive a destination hash, and
    a silent stub would turn a skip into a false pass.
    """
    RNS = pytest.importorskip("RNS", reason="the optional 'rns' runtime is not installed")
    required = ("LOG_CRITICAL", "Reticulum", "Identity", "Destination")
    missing = [name for name in required if not hasattr(RNS, name)]
    if missing:
        pytest.skip(
            f"RNS {getattr(RNS, '__version__', 'unknown')} lacks {missing}; "
            "tested against rns 1.6.2"
        )
    try:
        identity = RNS.Identity.from_bytes(b"\x11" * 64)
        hash_hex = identity.hexhash
    except Exception as exc:  # partial install / broken crypto backend
        pytest.skip(f"RNS {getattr(RNS, '__version__', 'unknown')} cannot derive an identity: {exc}")
    if not isinstance(hash_hex, str) or len(hash_hex) != 32:
        pytest.skip(
            f"RNS {getattr(RNS, '__version__', 'unknown')} exposes a {len(hash_hex)}-char "
            "identity hash, expected 32; tested against rns 1.6.2"
        )
    return RNS


@pytest.fixture(scope="module")
def rns_instance():
    """Start an in-process RNS instance so Destination/LXMF can be exercised."""
    RNS = _require_rns()
    d = tempfile.mkdtemp(prefix="rns-test-")
    r = RNS.Reticulum(configdir=d, loglevel=RNS.LOG_CRITICAL)
    yield r


def test_derive_seed_is_deterministic_and_64_bytes():
    # Pure HKDF: no RNS runtime needed.
    ident = Identity.generate()
    s1 = derive_reticulum_seed(ident.seckey)
    s2 = derive_reticulum_seed(ident.seckey)
    assert len(s1) == 64
    assert s1 == s2

    other = Identity.generate()
    assert derive_reticulum_seed(other.seckey) != s1


def test_derive_hash_format_and_stability(rns_instance):
    _require_rns()
    ident = Identity.generate()
    h1 = derive_reticulum_hash(ident.seckey)
    h2 = derive_reticulum_hash(ident.seckey)
    assert h1 == h2
    assert len(h1) == 32  # RNS truncated destination hash, hex
    assert all(c in "0123456789abcdef" for c in h1)


def test_reticulum_identity_matches_derive_hash(rns_instance):
    _require_rns()
    ident = Identity.generate()
    rid = ReticulumIdentity(ident.seckey)
    assert rid.reticulum_hash == derive_reticulum_hash(ident.seckey)
    # Deterministic across instances.
    assert ReticulumIdentity(ident.seckey).reticulum_hash == rid.reticulum_hash


def test_reticulum_destination(rns_instance):
    _require_rns()
    ident = Identity.generate()
    rid = ReticulumIdentity(ident.seckey)
    dest = rid.destination("agent-phone")
    assert dest is not None
    assert len(dest.hash) == 16  # a valid RNS destination hash


def test_fallback_requires_lxmf(rns_instance):
    """ReticulumFallback construction with LXMF installed + RNS running."""
    pytest.importorskip("LXMF", reason="LXMF not installed")
    _require_rns()
    import agent_phone.reticulum as reticulum  # imports RNS itself
    ident = Identity.generate()
    fb = reticulum.ReticulumFallback(ident.seckey)
    assert fb.reticulum_hash == derive_reticulum_hash(ident.seckey)
