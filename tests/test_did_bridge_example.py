"""Bridge-consumption example (Helixmain/OpenBot side of the DID contract).

Loads examples/did_bridge_consumption.py the way a consumer would - via
load_did_mapping('fixtures/did_routes.json') + mapping.resolve(did) - and
checks route-or-refuse behaviour, including running the example as a script.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

from agent_phone import UnmappedDidError, load_did_mapping

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
EXAMPLE = REPO_ROOT / "examples" / "did_bridge_consumption.py"


def _load_example():
    spec = importlib.util.spec_from_file_location("did_bridge_consumption", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_example_routes_mapped_did_to_its_agent():
    example = _load_example()
    mapping = load_did_mapping("fixtures/did_routes.json") \
        if pathlib.Path("fixtures/did_routes.json").exists() \
        else load_did_mapping(REPO_ROOT / "fixtures" / "did_routes.json")
    decision = example.route_inbound_call(mapping, "+15550100100")
    assert decision["action"] == "route"
    assert decision["did"] == "+15550100100"
    assert decision["agent_pubkey_hex"] == (
        "aabfe5b8b1b76d1794e4865fea755f652cdbe10b412df6d86a2f12002c432589"
    )
    assert decision["agent_npub"].startswith("npub1")


def test_example_refuses_unknown_did_with_no_default_agent():
    example = _load_example()
    mapping = load_did_mapping(REPO_ROOT / "fixtures" / "did_routes.json")
    decision = example.route_inbound_call(mapping, "+15550100199")
    assert decision == {
        "action": "refuse",
        "reason": "unmapped_did",
        "did": "+15550100199",
    }
    assert "agent_pubkey_hex" not in decision  # never a default agent
    with pytest.raises(UnmappedDidError):
        mapping.resolve("+15550100199")


def test_example_is_runnable_as_script_from_repo_root(subprocess_env):
    completed = subprocess.run(
        [sys.executable, "examples/did_bridge_consumption.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        env=subprocess_env,
    )
    assert completed.returncode == 0, completed.stderr
    decisions = json.loads("[" + completed.stdout.replace("}\n{", "},\n{") + "]")
    assert [d["action"] for d in decisions] == ["route", "refuse"]
    assert decisions[0]["agent_pubkey_hex"] == (
        "aabfe5b8b1b76d1794e4865fea755f652cdbe10b412df6d86a2f12002c432589"
    )
    assert decisions[1]["reason"] == "unmapped_did"
