"""pytest configuration for agent-phone tests.

- Adds the sibling ``minipae`` checkout to ``sys.path`` (it is not
  pip-installed in this workspace) and exposes the same environment to
  subprocess-based tests, so `python examples/...` works from a clean venv.
- Does **not** fake RNS/LXMF. ``test_reticulum.py`` skips itself with
  ``pytest.importorskip`` plus an explicit capability check when the real
  ``rns`` runtime is absent or too old; everything else must import
  ``agent_phone`` without Reticulum (the package guards that import).
"""
import os
import pathlib
import sys

import pytest

# Make minipae importable from its sibling repo directory.
MINIPAE_PATH = pathlib.Path(__file__).resolve().parents[2] / "minipae"
if str(MINIPAE_PATH) not in sys.path:
    sys.path.insert(0, str(MINIPAE_PATH))


def _subprocess_env() -> dict:
    """Environment for subprocess tests: make the sibling minipae importable.

    Inherits the caller's environment (so the venv interpreter is kept) and
    prepends the minipae checkout to PYTHONPATH. When minipae is properly
    installed instead, this is a harmless no-op.
    """
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    parts = [str(MINIPAE_PATH)] + ([existing] if existing else [])
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env


@pytest.fixture()
def subprocess_env() -> dict:
    """Pass as ``env=subprocess_env`` to ``subprocess.run`` in example tests."""
    return _subprocess_env()
