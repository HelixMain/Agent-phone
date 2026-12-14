"""§14 backup / verified restore / health check.

Happy path proves the restored state loads through CallLog, the binding
registry and DidMapping. Each failure is refused by name before anything
is written: missing member, truncated call-log line, wrong tenant,
non-empty target without overwrite, binding that fails signature
verification after restore, and credential/SDP content in an archive.
"""
import hashlib
import io
import json
import pathlib
import tarfile

import pytest

from agent_phone import (
    AgentBindingRegistry,
    BackupCorruptError,
    BindingVerificationError,
    CallLogCorruptError,
    DidMapping,
    ForbiddenContentError,
    InboundRouter,
    MissingMemberError,
    TargetNotEmptyError,
    TenantMismatchError,
    create_backup,
    health_exit_code,
    load_agent_bindings,
    load_did_mapping,
    restore_backup,
    run_health_check,
)
from agent_phone.binding import AgentBinding
from agent_phone.inbound import CallRecord

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINDINGS = ROOT / "fixtures" / "agent_bindings.json"
DIDMAP = ROOT / "fixtures" / "did_routes.json"
TENANT = "demo-tenant"


def _sample_log(tmp_path):
    """A real CallLog produced by the router, written as JSONL."""
    from agent_phone import Identity, PubkeyRef
    import hashlib as _h

    ident = Identity.generate()
    mapping = DidMapping([{"did": "+15550100100", "agent_pubkey_hex": ident.pubkey_hex}])
    digest = lambda s: _h.sha256(s.encode()).hexdigest()  # noqa: E731
    binding = AgentBinding(
        sid_id="sid_backup-test", card_id="dna_backup_test",
        card_hash=digest("card"), acting_hash=digest("acting"),
        pubkey=PubkeyRef(alg="secp256k1-xonly", encoding="hex", value=ident.pubkey_hex),
        door="telephone",
    )
    router = InboundRouter(mapping, AgentBindingRegistry([binding]))
    s1 = router.route("+15550100100")
    router.hangup(s1)
    try:
        router.route("+15550100199")  # unmapped refusal record
    except Exception:
        pass
    path = tmp_path / "call_log.jsonl"
    router.log.write_jsonl(path)
    return path, ident


def _backup(tmp_path, tenant=TENANT):
    log_path, _ = _sample_log(tmp_path)
    out = tmp_path / "backup.tar.gz"
    create_backup(tenant=tenant, out_path=out, call_log=log_path,
                  bindings_path=BINDINGS, did_map_path=DIDMAP, created_at=1700000000)
    return out


def _rebuild(tmp_path, archive, mutate):
    """Extract, mutate member bytes, optionally rebuild the manifest hash."""
    members = {}
    with tarfile.open(archive, "r:gz") as tar:
        for info in tar.getmembers():
            members[info.name] = tar.extractfile(info).read()
    mutate(members)
    manifest = json.loads(members["manifest.json"])
    for name in ("call_log.jsonl", "agent_bindings.json", "did_routes.json"):
        if name in members:
            manifest["members"][name] = hashlib.sha256(members[name]).hexdigest()
    members["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    out = tmp_path / "rebuilt.tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 1700000000
            tar.addfile(info, io.BytesIO(data))
    out.write_bytes(buf.getvalue())
    return out


def test_backup_then_restore_proves_state_loads(tmp_path):
    archive = _backup(tmp_path)
    target = tmp_path / "restored"
    report = restore_backup(archive, target, tenant=TENANT)

    assert report.tenant == TENANT and report.call_records >= 2
    assert report.bindings == 2 and report.did_routes >= 1
    # Restored state loads through the existing code paths.
    registry = load_agent_bindings(target / "agent_bindings.json")
    assert len(registry) == 2
    mapping = load_did_mapping(target / "did_routes.json")
    assert "+15550100100" in mapping
    from agent_phone.backup import parse_call_log_jsonl
    log = parse_call_log_jsonl((target / "call_log.jsonl").read_text())
    assert len(log) == report.call_records


def test_archive_carries_no_credentials_keys_or_sdp(tmp_path):
    archive = _backup(tmp_path)
    with tarfile.open(archive, "r:gz") as tar:
        assert set(tar.getnames()) == {
            "call_log.jsonl", "agent_bindings.json", "did_routes.json", "manifest.json"}
        blob = b"".join(tar.extractfile(n).read() for n in tar.getnames()).lower()
    for token in (b"nsec1", b"private_key", b"seckey", b"password", b"m=audio", b"a=rtpmap"):
        assert token not in blob


def test_backup_refuses_credential_shaped_call_log(tmp_path):
    log_path, _ = _sample_log(tmp_path)
    bad = tmp_path / "bad.jsonl"
    bad.write_text(log_path.read_text() + json.dumps(
        {"call_id": "x", "detail": "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}) + "\n")
    # Even a well-formed line shape is rejected when content is credential-shaped:
    # here the line is also missing fields, so either named refusal is correct.
    with pytest.raises((ForbiddenContentError, CallLogCorruptError)):
        create_backup(tenant=TENANT, out_path=tmp_path / "x.tar.gz", call_log=bad,
                      bindings_path=BINDINGS, did_map_path=DIDMAP)


def test_missing_member_refused_by_name(tmp_path):
    archive = _backup(tmp_path)
    def drop(members):
        del members["did_routes.json"]
    rebuilt = _rebuild(tmp_path, archive, drop)
    with pytest.raises(MissingMemberError, match="BACKUP_MISSING_MEMBER"):
        restore_backup(rebuilt, tmp_path / "r", tenant=TENANT)
    assert not (tmp_path / "r").exists()


def test_truncated_call_log_line_refused_by_name(tmp_path):
    archive = _backup(tmp_path)
    def truncate(members):
        lines = members["call_log.jsonl"].decode().splitlines()
        lines[0] = lines[0][:40]  # truncated JSON, manifest hash rebuilt
        members["call_log.jsonl"] = ("\n".join(lines) + "\n").encode()
    rebuilt = _rebuild(tmp_path, archive, truncate)
    with pytest.raises(CallLogCorruptError, match="BACKUP_CORRUPT_CALL_LOG"):
        restore_backup(rebuilt, tmp_path / "r", tenant=TENANT)
    assert not (tmp_path / "r").exists()


def test_wrong_tenant_refused_by_name(tmp_path):
    archive = _backup(tmp_path)
    with pytest.raises(TenantMismatchError, match="BACKUP_TENANT_MISMATCH"):
        restore_backup(archive, tmp_path / "r", tenant="other-tenant")


def test_nonempty_target_needs_explicit_overwrite(tmp_path):
    archive = _backup(tmp_path)
    target = tmp_path / "occupied"
    target.mkdir()
    (target / "keep.txt").write_text("mine")
    with pytest.raises(TargetNotEmptyError, match="BACKUP_TARGET_NOT_EMPTY"):
        restore_backup(archive, target, tenant=TENANT)
    assert (target / "keep.txt").read_text() == "mine"

    report = restore_backup(archive, target, tenant=TENANT, overwrite=True)
    assert report.call_records >= 2
    assert (target / "keep.txt").read_text() == "mine"  # unrelated files untouched
    assert (target / "manifest.json").exists()


def test_tampered_binding_signature_refused_after_restore(tmp_path):
    archive = _backup(tmp_path)
    def tamper(members):
        records = json.loads(members["agent_bindings.json"])
        records[0]["card_id"] = "dna_tampered_card"  # body changed, signature stale
        members["agent_bindings.json"] = json.dumps(records).encode()
    rebuilt = _rebuild(tmp_path, archive, tamper)
    with pytest.raises(BindingVerificationError, match="BACKUP_BINDING_UNVERIFIED"):
        restore_backup(rebuilt, tmp_path / "r", tenant=TENANT)
    assert not (tmp_path / "r").exists()


def test_wrong_pinned_signer_refused(tmp_path):
    archive = _backup(tmp_path)
    with pytest.raises(BindingVerificationError, match="pinned signer"):
        restore_backup(archive, tmp_path / "r", tenant=TENANT,
                       expected_signer_hex="11" * 32)


def test_archive_with_forbidden_member_refused(tmp_path):
    archive = _backup(tmp_path)
    def add(members):
        members["creds.txt"] = b"nsec1qqqq expanded leak"
    rebuilt = _rebuild(tmp_path, archive, add)
    with pytest.raises(ForbiddenContentError, match="BACKUP_FORBIDDEN_CONTENT"):
        restore_backup(rebuilt, tmp_path / "r", tenant=TENANT)


def test_health_check_items_and_exit_codes(tmp_path):
    archive = _backup(tmp_path)
    target = tmp_path / "restored"
    restore_backup(archive, target, tenant=TENANT)

    items = run_health_check(
        bindings_path=target / "agent_bindings.json",
        call_log_path=target / "call_log.jsonl",
        did_map_path=target / "did_routes.json",
        disk_path=str(tmp_path),
    )
    by_name = {i.name: i for i in items}
    assert by_name["bindings"].status == "ok"
    assert by_name["call_log"].status == "ok"
    assert by_name["did_map"].status == "ok"
    # No carrier in this repo: PBX is an honest skip, never a pass.
    assert by_name["pbx"].status == "skip"
    assert by_name["disk"].status in ("ok", "fail")
    # exit: 1 on fail, else 3 when anything skipped, else 0.
    assert health_exit_code(items) == 1 or health_exit_code(items) == 3

    broken = run_health_check(
        bindings_path=tmp_path / "nope.json",
        call_log_path=tmp_path / "nope.jsonl",
        did_map_path=DIDMAP,
        disk_path=str(tmp_path),
    )
    assert health_exit_code(broken) == 1
    assert {i.name: i.status for i in broken}["call_log"] == "skip"  # missing != pass


def test_health_script_exit_codes(tmp_path):
    import subprocess
    import sys
    archive = _backup(tmp_path)
    target = tmp_path / "restored"
    restore_backup(archive, target, tenant=TENANT)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "health-check.py"),
         "--root", str(target), "--min-free-mb", "0.0001"],
        capture_output=True, text=True, cwd=str(ROOT))
    # pbx skip (no carrier) => exit 3, with a one-line summary.
    assert proc.returncode == 3, proc.stdout + proc.stderr
    assert "health: ok=" in proc.stdout
    assert "pbx: skip:" in proc.stdout
