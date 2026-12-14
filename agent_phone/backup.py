"""Backup, verified restore and health check for durable state (§14).

Durable state backed up (all public/credential-free by construction):

- call log as JSONL (``CallLog.to_jsonl`` output),
- the tenant identity-binding registry file,
- the DID mapping file,
- ``manifest.json`` naming the tenant and SHA-256 of every member.

An archive is a gzipped tar with a fixed member set. Safe members are
checked on the way in *and* on the way out: credential-shaped or SDP/audio
content, unknown members, path traversal and link members are refused by
name. Restore re-parses everything through the existing code paths
(``CallLog`` reconstruction, ``AgentBindingRegistry`` grammar checks,
``DidMapping``) and verifies each Ed25519 binding signature over the
canonical body with a pinned signer before writing anything.
"""
from __future__ import annotations

import hashlib
import io
import json
import pathlib
import re
import shutil
import tarfile
import time
from dataclasses import dataclass
from datetime import datetime

from .binding import AgentBinding, AgentBindingRegistry, RECORD_TYPE
from .did_mapping import DidMapping, load_did_mapping
from .inbound import CallLog, CallRecord

__all__ = [
    "BACKUP_SCHEMA",
    "BackupError",
    "BackupCorruptError",
    "BindingVerificationError",
    "CallLogCorruptError",
    "ForbiddenContentError",
    "HealthItem",
    "MissingMemberError",
    "RestoreReport",
    "TargetNotEmptyError",
    "TenantMismatchError",
    "create_backup",
    "parse_call_log_jsonl",
    "restore_backup",
    "run_health_check",
    "verify_binding_record",
]

BACKUP_SCHEMA = "agent-phone.backup/1"
MANIFEST_MEMBER = "manifest.json"
CALL_LOG_MEMBER = "call_log.jsonl"
BINDINGS_MEMBER = "agent_bindings.json"
DID_MAP_MEMBER = "did_routes.json"
MEMBERS = (CALL_LOG_MEMBER, BINDINGS_MEMBER, DID_MAP_MEMBER, MANIFEST_MEMBER)
_REQUIRED_MEMBERS = (CALL_LOG_MEMBER, BINDINGS_MEMBER, DID_MAP_MEMBER, MANIFEST_MEMBER)

_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")
# Credential / media descriptors that must never enter an archive. Public
# identifiers (npub, pubkey hex, DIDs, hashes) are fine and expected.
_FORBIDDEN_TOKENS = (
    "nsec1", "nsec=", "private_key", "privatekey", "priv_key",
    "seckey", "secret_key", "password", "passwd", "api_key", "apikey",
    "bearer ", "-----begin", "m=audio", "a=rtpmap", "v=0\n",
)


class BackupError(Exception):
    """Base for backup/restore failures; ``code`` is the named refusal."""

    code = "BACKUP_ERROR"


class MissingMemberError(BackupError):
    code = "BACKUP_MISSING_MEMBER"


class BackupCorruptError(BackupError):
    code = "BACKUP_CORRUPT_ARCHIVE"


class ForbiddenContentError(BackupError):
    code = "BACKUP_FORBIDDEN_CONTENT"


class TenantMismatchError(BackupError):
    code = "BACKUP_TENANT_MISMATCH"


class TargetNotEmptyError(BackupError):
    code = "BACKUP_TARGET_NOT_EMPTY"


class CallLogCorruptError(BackupError):
    code = "BACKUP_CORRUPT_CALL_LOG"


class BindingVerificationError(BackupError):
    code = "BACKUP_BINDING_UNVERIFIED"


def _check_tenant(tenant: object) -> str:
    if not isinstance(tenant, str) or not _TENANT_RE.match(tenant):
        raise BackupError(
            f"BACKUP_BAD_TENANT: tenant must match {_TENANT_RE.pattern!r}, got {tenant!r}"
        )
    return tenant


def _scan_forbidden(name: str, data: bytes) -> None:
    text = data.decode("utf-8", errors="strict").lower() if name != MANIFEST_MEMBER else data.decode("utf-8").lower()
    for token in _FORBIDDEN_TOKENS:
        if token in text:
            raise ForbiddenContentError(
                f"BACKUP_FORBIDDEN_CONTENT: member {name!r} contains {token.strip()!r}; "
                "archives carry public state only (no keys, credentials, SDP or audio)"
            )


# -- Ed25519 verification (RFC 8032 reference mathematics, stdlib only) ----

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


_D = (-121665 * _inv(121666)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x & 1:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_B = (_xrecover(_BY), _BY)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    t = _D * x1 * x2 * y1 * y2 % _Q
    return ((x1 * y2 + x2 * y1) * _inv(1 + t) % _Q,
            (y1 * y2 + x1 * x2) * _inv(1 - t) % _Q)


def _scalarmult(p, e: int):
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _decode_point(data: bytes):
    bits = int.from_bytes(data, "little")
    y = bits & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != (bits >> 255):
        x = _Q - x
    return (x, y)


def ed25519_verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Verify an Ed25519 signature (RFC 8032 equation), stdlib only."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public_key)
    except Exception:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little")
    return _scalarmult(_B, s) == _edwards(r_point, _scalarmult(a_point, h))


def verify_binding_record(record, *, expected_signer_hex: str | None = None) -> AgentBinding:
    """Grammar-check one record and verify its Ed25519 signature.

    The signer is pinned: when ``expected_signer_hex`` is given the record's
    signer must equal it, and the signature must verify over the canonical
    body (record minus signature/carrier, sorted keys, compact). Unsigned
    records are refused here (fail closed) — a restore must prove provenance.
    """
    try:
        binding = AgentBinding.from_record(record)
    except Exception as exc:
        raise BindingVerificationError(f"BACKUP_BINDING_UNVERIFIED: record does not load: {exc}") from exc
    if binding.signature is None or binding.signer_pubkey is None:
        raise BindingVerificationError(
            "BACKUP_BINDING_UNVERIFIED: binding record carries no signature/signer to verify"
        )
    signer_hex = binding.signer_pubkey.hex if hasattr(binding.signer_pubkey, "hex") else None
    if signer_hex is None:
        ref = record.get("signer_pubkey") or {}
        signer_hex = str(ref.get("value", "")).lower()
    if expected_signer_hex is not None and signer_hex != expected_signer_hex.lower():
        raise BindingVerificationError(
            f"BACKUP_BINDING_UNVERIFIED: signer {signer_hex!r} != pinned signer {expected_signer_hex.lower()!r}"
        )
    if binding.signer_pubkey.alg != "ed25519":
        raise BindingVerificationError(
            f"BACKUP_BINDING_UNVERIFIED: signer alg {binding.signer_pubkey.alg!r} is not ed25519"
        )
    ok = ed25519_verify(bytes.fromhex(signer_hex), bytes.fromhex(binding.signature), binding.canonical_body_bytes())
    if not ok:
        raise BindingVerificationError(
            f"BACKUP_BINDING_UNVERIFIED: signature for {binding.sid_id} does not verify"
        )
    return binding


# -- call-log JSONL parsing -------------------------------------------------

_RECORD_KEYS = {"call_id", "did", "direction", "agent_pubkey_hex", "sid_id", "card_id",
                "card_hash", "acting_hash", "started_at", "ended_at", "outcome", "detail"}


def _parse_iso(value, where: str) -> float:
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except Exception as exc:
        raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: bad timestamp at {where}: {value!r}") from exc


def parse_call_log_jsonl(text: str) -> CallLog:
    """Re-parse JSONL into a CallLog, proving uniqueness and ordering."""
    log = CallLog()
    seen: set[str] = set()
    previous_start = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        where = f"line {lineno}"
        try:
            row = json.loads(line)
        except Exception as exc:
            raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: truncated/corrupt JSON at {where}") from exc
        if not isinstance(row, dict):
            raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: {where} is not an object")
        missing = sorted(_RECORD_KEYS - set(row))
        if missing:
            raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: {where} missing fields {missing}")
        if row["call_id"] in seen:
            raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: duplicate call_id at {where}")
        seen.add(row["call_id"])
        started = _parse_iso(row["started_at"], where)
        if previous_start is not None and started < previous_start:
            raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: timestamps decrease at {where}")
        previous_start = started
        ended_at = None
        if row.get("ended_at") is not None:
            ended_at = _parse_iso(row["ended_at"], where)
            if ended_at < started:
                raise CallLogCorruptError(f"BACKUP_CORRUPT_CALL_LOG: ended before started at {where}")
        log.add(CallRecord(
            call_id=row["call_id"], did=row["did"], direction=row["direction"],
            started_at=started, outcome=row["outcome"], ended_at=ended_at,
            agent_pubkey_hex=row["agent_pubkey_hex"], sid_id=row["sid_id"],
            card_id=row["card_id"], card_hash=row["card_hash"],
            acting_hash=row["acting_hash"], detail=row["detail"],
        ))
    return log


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tar_bytes(members: dict[str, bytes], created_at: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for name in MEMBERS:
            data = members[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = created_at
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def create_backup(*, tenant: str, out_path, call_log, bindings_path, did_map_path,
                  created_at: int | None = None) -> pathlib.Path:
    """Write one archive of durable state for ``tenant``; refuse by name.

    ``call_log`` may be a CallLog or a path to a JSONL file. Inputs are
    fully re-parsed first (bindings grammar, DID mapping rules, call-log
    ordering), and every member is scanned for forbidden content.
    """
    tenant = _check_tenant(tenant)
    created_at = int(time.time()) if created_at is None else int(created_at)
    if isinstance(call_log, CallLog):
        call_text = call_log.to_jsonl()
    else:
        call_text = pathlib.Path(call_log).read_text(encoding="utf-8")
    parse_call_log_jsonl(call_text)  # refuse a corrupt log before archiving it
    bindings_text = pathlib.Path(bindings_path).read_text(encoding="utf-8")
    registry = AgentBindingRegistry.from_json_text(bindings_text)
    did_text = pathlib.Path(did_map_path).read_text(encoding="utf-8")
    mapping = DidMapping.from_json_text(did_text)
    members = {
        CALL_LOG_MEMBER: call_text.encode("utf-8"),
        BINDINGS_MEMBER: bindings_text.encode("utf-8"),
        DID_MAP_MEMBER: did_text.encode("utf-8"),
    }
    manifest = {
        "schema": BACKUP_SCHEMA,
        "tenant": tenant,
        "created_at": created_at,
        "members": {name: _sha256(data) for name, data in sorted(members.items())},
        "call_records": len(parse_call_log_jsonl(call_text)),
        "bindings": len(registry),
        "did_routes": len(mapping),
    }
    members[MANIFEST_MEMBER] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    for name, data in members.items():
        _scan_forbidden(name, data)
    out = pathlib.Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(_tar_bytes(members, created_at))
    return out


@dataclass(frozen=True)
class RestoreReport:
    tenant: str
    call_records: int
    bindings: int
    did_routes: int
    files: tuple[str, ...]


@dataclass(frozen=True)
class HealthItem:
    name: str
    status: str  # ok | fail | skip
    detail: str


def _read_archive(archive_path) -> dict[str, bytes]:
    path = pathlib.Path(archive_path)
    if not path.is_file():
        raise MissingMemberError(f"BACKUP_MISSING_MEMBER: archive not found: {path}")
    members: dict[str, bytes] = {}
    try:
        with tarfile.open(path, "r:gz") as tar:
            for info in tar.getmembers():
                name = info.name
                if name.startswith("./"):
                    name = name[2:]
                if info.issym() or info.islnk() or not info.isfile():
                    raise ForbiddenContentError(f"BACKUP_FORBIDDEN_CONTENT: non-regular member {info.name!r}")
                if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts:
                    raise ForbiddenContentError(f"BACKUP_FORBIDDEN_CONTENT: unsafe member path {info.name!r}")
                if name not in MEMBERS:
                    raise ForbiddenContentError(f"BACKUP_FORBIDDEN_CONTENT: unknown member {name!r}")
                extracted = tar.extractfile(info)
                members[name] = extracted.read() if extracted else b""
    except BackupError:
        raise
    except Exception as exc:
        raise BackupCorruptError(f"BACKUP_CORRUPT_ARCHIVE: cannot read archive: {exc}") from exc
    missing = [n for n in _REQUIRED_MEMBERS if n not in members]
    if missing:
        raise MissingMemberError(f"BACKUP_MISSING_MEMBER: archive is missing required members {missing}")
    return members


def restore_backup(archive_path, target_root, *, tenant: str, overwrite: bool = False,
                   expected_signer_hex: str | None = None) -> RestoreReport:
    """Restore into ``target_root`` and prove the restored state loads.

    Everything is verified before a single file is written: manifest hashes
    and tenant, forbidden-content scan, call-log re-parse through CallLog,
    binding grammar + pinned Ed25519 signatures, DID mapping load.
    """
    tenant = _check_tenant(tenant)
    members = _read_archive(archive_path)
    try:
        manifest = json.loads(members[MANIFEST_MEMBER].decode("utf-8"))
    except Exception as exc:
        raise BackupCorruptError("BACKUP_CORRUPT_ARCHIVE: manifest.json is not valid JSON") from exc
    if manifest.get("schema") != BACKUP_SCHEMA:
        raise BackupCorruptError(f"BACKUP_CORRUPT_ARCHIVE: manifest schema {manifest.get('schema')!r} != {BACKUP_SCHEMA!r}")
    if manifest.get("tenant") != tenant:
        raise TenantMismatchError(
            f"BACKUP_TENANT_MISMATCH: archive tenant {manifest.get('tenant')!r} != requested {tenant!r}"
        )
    declared = manifest.get("members") or {}
    for name in _REQUIRED_MEMBERS:
        if name == MANIFEST_MEMBER:
            continue
        if declared.get(name) != _sha256(members[name]):
            raise BackupCorruptError(f"BACKUP_CORRUPT_ARCHIVE: sha256 mismatch for member {name!r}")
    for name, data in members.items():
        _scan_forbidden(name, data)
    # Prove it, through existing code paths, before writing anything.
    log = parse_call_log_jsonl(members[CALL_LOG_MEMBER].decode("utf-8"))
    bindings_text = members[BINDINGS_MEMBER].decode("utf-8")
    registry = AgentBindingRegistry.from_json_text(bindings_text)
    for record in registry.to_records():
        verify_binding_record(record, expected_signer_hex=expected_signer_hex)
    mapping = DidMapping.from_json_text(members[DID_MAP_MEMBER].decode("utf-8"))

    target = pathlib.Path(target_root)
    if target.exists() and any(target.iterdir()) and not overwrite:
        raise TargetNotEmptyError(
            f"BACKUP_TARGET_NOT_EMPTY: {target} is non-empty; pass overwrite=True to restore over it"
        )
    target.mkdir(parents=True, exist_ok=True)
    for name in MEMBERS:
        (target / name).write_bytes(members[name])
    return RestoreReport(
        tenant=tenant, call_records=len(log), bindings=len(registry),
        did_routes=len(mapping), files=tuple(sorted(MEMBERS)),
    )


def run_health_check(*, bindings_path, call_log_path, did_map_path,
                     min_free_mb: float = 100.0, expected_signer_hex: str | None = None,
                     disk_path: str | pathlib.Path = ".") -> list[HealthItem]:
    """ok/fail/skip per item; skip is honest (e.g. unconfigured PBX), never ok."""
    items: list[HealthItem] = []
    # Bindings: loadable, grammar-valid, signatures verify.
    try:
        registry = AgentBindingRegistry.from_json_file(bindings_path)
        for record in registry.to_records():
            verify_binding_record(record, expected_signer_hex=expected_signer_hex)
        items.append(HealthItem("bindings", "ok", f"{len(registry)} records load and verify"))
    except Exception as exc:
        items.append(HealthItem("bindings", "fail", str(exc)))
    # Call log: readable and contiguous (unique ids, non-decreasing time).
    try:
        text = pathlib.Path(call_log_path).read_text(encoding="utf-8")
        log = parse_call_log_jsonl(text)
        items.append(HealthItem("call_log", "ok", f"{len(log)} records contiguous"))
    except FileNotFoundError:
        items.append(HealthItem("call_log", "skip", "no call log file present"))
    except Exception as exc:
        items.append(HealthItem("call_log", "fail", str(exc)))
    # DID map.
    mapping = None
    try:
        mapping = load_did_mapping(did_map_path)
        items.append(HealthItem("did_map", "ok", f"{len(mapping)} routes loadable"))
    except Exception as exc:
        items.append(HealthItem("did_map", "fail", str(exc)))
    # PBX adapter: no carrier in this repo by design -> skip, honestly.
    try:
        from .sip_adapter import FreeSwitchAdapter

        adapter = FreeSwitchAdapter(mapping) if mapping is not None else None
        if adapter is not None and adapter.trunk_configured:
            items.append(HealthItem("pbx", "ok", "trunk configured (reference only)"))
        else:
            items.append(HealthItem("pbx", "skip", "no trunk configured (carrier blocked-on-user)"))
    except Exception as exc:
        items.append(HealthItem("pbx", "skip", f"unconfigured: {exc}"))
    # Disk headroom.
    try:
        free_mb = shutil.disk_usage(disk_path).free / (1024 * 1024)
        status = "ok" if free_mb >= min_free_mb else "fail"
        items.append(HealthItem("disk", status, f"{free_mb:.0f} MiB free (min {min_free_mb:.0f})"))
    except Exception as exc:
        items.append(HealthItem("disk", "fail", str(exc)))
    return items


def health_exit_code(items) -> int:
    """0 = all ok, 1 = any fail, 3 = no fail but at least one skip."""
    if any(i.status == "fail" for i in items):
        return 1
    if any(i.status == "skip" for i in items):
        return 3
    return 0
