"""CLI key handling: no secret on argv by default, env/file preferred.

The deprecated ``--nsec`` flag must keep working but warn, because argv is
visible to other local processes and lands in shell history.
"""
import json
import os
import stat

import pytest

from agent_phone import Identity
from agent_phone import cli


@pytest.fixture()
def identity():
    return Identity.generate()


def _write_key(tmp_path, nsec, mode=0o600):
    path = tmp_path / "agent.nsec"
    path.write_text(nsec + "\n", encoding="utf-8")
    os.chmod(path, mode)
    return path


def test_env_var_is_read_without_warning(identity, monkeypatch, capsys):
    monkeypatch.setenv("AGENT_PHONE_NSEC", identity.nsec)
    cli.main(["identity"])

    out = json.loads(capsys.readouterr().out)
    assert out["npub"] == identity.npub
    assert out["nsec"] == identity.nsec


def test_nsec_file_is_read_and_quiet(identity, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PHONE_NSEC", raising=False)
    path = _write_key(tmp_path, identity.nsec)

    cli.main(["--nsec-file", str(path), "identity"])

    captured = capsys.readouterr()
    assert json.loads(captured.out)["npub"] == identity.npub
    assert captured.err == ""


def test_group_readable_key_file_warns_but_works(identity, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PHONE_NSEC", raising=False)
    path = _write_key(tmp_path, identity.nsec, mode=0o644)

    cli.main(["--nsec-file", str(path), "identity"])

    captured = capsys.readouterr()
    assert json.loads(captured.out)["npub"] == identity.npub
    assert "readable by group/other" in captured.err


def test_argv_nsec_still_works_but_warns(identity, monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PHONE_NSEC", raising=False)

    cli.main(["--nsec", identity.nsec, "identity"])

    captured = capsys.readouterr()
    assert json.loads(captured.out)["npub"] == identity.npub
    assert "--nsec exposes the secret key" in captured.err


def test_file_wins_over_deprecated_argv(identity, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PHONE_NSEC", raising=False)
    other = Identity.generate()
    path = _write_key(tmp_path, identity.nsec)

    cli.main(["--nsec", other.nsec, "--nsec-file", str(path), "identity"])

    captured = capsys.readouterr()
    assert json.loads(captured.out)["npub"] == identity.npub
    assert captured.err == ""


def test_missing_identity_exits_2(monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PHONE_NSEC", raising=False)
    with pytest.raises(SystemExit) as err:
        cli.main(["identity"])
    assert err.value.code == 2
    assert "no identity" in capsys.readouterr().err


def test_unreadable_key_file_exits_2_without_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PHONE_NSEC", raising=False)
    with pytest.raises(SystemExit) as err:
        cli.main(["--nsec-file", str(tmp_path / "missing.nsec"), "identity"])
    assert err.value.code == 2
    assert "cannot read nsec file" in capsys.readouterr().err


def test_identity_generate_still_prints_a_fresh_identity(capsys):
    cli.main(["identity", "--generate"])
    out = json.loads(capsys.readouterr().out)
    assert out["nsec"].startswith("nsec1")
    assert out["pubkey"] == Identity.from_nsec(out["nsec"]).pubkey_hex
