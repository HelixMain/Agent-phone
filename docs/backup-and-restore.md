# Backup, restore and health check (§14)

Durable state in this repo is small and public by construction: the call
log (JSONL), the tenant identity-binding registry, and the DID mapping.
No keys, credentials, SDP or audio ever enter an archive — backup and
restore both scan for credential-shaped content and refuse by name.

## Backup

```bash
python scripts/backup.py --tenant demo-tenant --out backup.tar.gz \
    --call-log call_log.jsonl \
    --bindings fixtures/agent_bindings.json \
    --did-map fixtures/did_routes.json
```

Writes one gzipped tar: `call_log.jsonl`, `agent_bindings.json`,
`did_routes.json`, `manifest.json` (tenant + SHA-256 per member).
Inputs are re-parsed first; a corrupt call log is refused, not archived.
Exit 0 on success, 1 with the named refusal on stderr.

## Restore (verified)

```bash
python scripts/restore.py --tenant demo-tenant --archive backup.tar.gz \
    --root restored/ [--overwrite] [--signer <pinned-ed25519-hex>]
```

Restore proves everything *before writing a file*, then writes:

- manifest schema, per-member SHA-256 and tenant match;
- call log re-parsed through `CallLog` (unique call ids, non-decreasing
  timestamps, no truncated lines);
- every binding record grammar-valid and its Ed25519 signature verified
  over the canonical body, against the pinned signer when `--signer` is
  given (stdlib verifier in `agent_phone/backup.py`, no new dependency);
- DID mapping loads through `DidMapping`.

Named refusals: `BACKUP_MISSING_MEMBER`, `BACKUP_CORRUPT_ARCHIVE`,
`BACKUP_FORBIDDEN_CONTENT`, `BACKUP_TENANT_MISMATCH`,
`BACKUP_TARGET_NOT_EMPTY` (non-empty root needs `--overwrite`; unrelated
files are left untouched), `BACKUP_CORRUPT_CALL_LOG`,
`BACKUP_BINDING_UNVERIFIED`. Exit 0/1.

## Health check

```bash
python scripts/health-check.py --root restored/
# or against the repo fixtures:
python scripts/health-check.py --min-free-mb 100
```

One line per item (`bindings`, `call_log`, `did_map`, `pbx`, `disk`) as
`name: ok|fail|skip: detail`, then a one-line summary. Exit codes:
`0` all ok, `1` any fail, `3` no fail but a skip — **skip is never a
pass**. The PBX item reports `skip` honestly: no carrier trunk exists in
this repo (blocked-on-user), so it can never report ok here.

## Honest limits

- **No off-host storage**: the archive is wherever `--out` says; copying
  it off-host is the operator's job, not coded here.
- **No rotation policy**: nothing prunes old archives; keep what you need.
- **No encryption**: archives contain only public state (public keys,
  hashes, DIDs, call timings/outcomes) — that is why credentials are
  refused at the door. If a future call log ever fields private data,
  this guarantee must change with it.
- Signature verification pins the signer named in each record (and, with
  `--signer`, an expected signer hex). Issuing/rotating issuer keys stays
  with the identity-binding service (OMO/SID), not this repo.
- Carrier trunk, real DIDs and production call data remain
  blocked-on-user; the shipped fixtures are fictional (`+1555010010x`).

## Tests

```bash
python -m pytest -q tests/test_backup_restore.py
```

Covers the happy path (restored state loads through `CallLog`, registry
and `DidMapping`), the no-credentials scan, and each named refusal.
