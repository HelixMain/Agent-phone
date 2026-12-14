# Operations: clean install, upgrade, failure recovery

Section 14 of `business/MASTER-CHECKLIST.md` asks for a clean-install test, an
upgrade test and a failure-recovery test. This repo answers it in-repo; no
carrier trunk, real number, live PBX or live relay is required.

| Proof | Script | Test |
| --- | --- | --- |
| Clean install on a fresh machine | `scripts/clean_install_test.sh` | runs the documented install steps in a fresh venv |
| Upgrade from the previous commit to HEAD | `scripts/upgrade_test.sh` | installs the old revision, then pull-then-install the new one |
| Failure recovery | — | `tests/test_operations_recovery.py` |

Both scripts copy the committed tree into a temporary directory (never the
shared venv, never this checkout), create a fresh venv, run the commands
below verbatim, and print one `exit=<code>` line per step. The final line is
`CLEAN_INSTALL_OK` / `UPGRADE_OK` on success.

## 1. Clean install (fresh machine)

Prerequisite: the sibling `minipae` checkout must exist next to this repo.
`minipae` is not on any package index, so it is installed editable.

```
business/repos/
  agent-phone/   <- this repo
  minipae/       <- sibling dependency, installed editable
```

From the repo root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install -e .
.venv/bin/python -m pytest -q
```

Expected in a fresh venv without the optional Reticulum extras:
`188 passed, 6 skipped`. With `rns`/`lxmf` installed (see `requirements.txt`)
the six Reticulum tests run too: `194 passed`.

Notes:

- `requirements-dev.txt` installs `pytest` and `-e ../minipae`; installing
  `agent-phone` itself with `-e .` is a required step, it is not optional.
- `requirements.txt` is only the optional off-grid runtime (Reticulum/LXMF).
  The core identity, signalling and telephony code does not need it.
- `tests/conftest.py` also puts `../minipae` on `PYTHONPATH`, so the suite
  works before the editable install; the documented order still installs it
  because the package imports `minipae` at runtime.

Proof:

```bash
scripts/clean_install_test.sh            # HEAD
scripts/clean_install_test.sh c05de82    # any revision
```

## 2. Upgrade test (pull, then install, then test)

The deployed checkout is upgraded the same way it was installed: pull the new
revision, reinstall the declared dependencies and the package, then run the
suite. A source-only pull is not a complete upgrade.

Before the upgrade (on the old commit):

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install -e .
.venv/bin/python -m pytest -q
```

After pulling the new commit:

```bash
git pull
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install -e .
.venv/bin/python -m pytest -q
```

Proof without touching a remote or this checkout:

```bash
scripts/upgrade_test.sh c05de82 HEAD
```

The script installs the old revision in a fresh venv, runs the suite, replaces
the tree with HEAD, repeats the install steps in the same venv, and runs the
suite again. Old+new counts and per-step exit codes are printed.

It also proves identity state survives the upgrade unchanged:
`scripts/identity_fingerprint.py` prints a deterministic JSON fingerprint of
every shipped binding (npub, `sid_id`, `card_id`, `card_hash`, `acting_hash`,
declared pubkey, SHA-256 of the canonical signed body; no secrets, no
timestamps). The script is copied into each extracted tree and run there, so
the old revision is measured with old code. Before/after output must be
byte-identical (`cmp` in the script; a diff fails the upgrade test).

## 3. Failure recovery

What this repo can actually fail at, how the refusal is named, and what
recovery means:

| Failure | Named refusal before audio | Call record | Recovery proved |
| --- | --- | --- | --- |
| FreeSWITCH/PBX restart with live calls | `UnknownSessionError` on late operations against the dead handle | `outcome="pbx_restart"`, closed with duration | after `router.pbx_restarted()`, the next inbound call routes, answers and hangs up |
| Unmapped DID | `UnmappedDidError` ("no agent route") | `refused_unmapped_did` | reloading a corrected `DidMapping` routes the same DID |
| Expired binding record | `UnboundIdentityError` ("expired") | `refused_unbound_identity` | a renewed record routes |
| Binding record for another door | `UnboundIdentityError` ("door 'browser'") | `refused_unbound_identity` | the telephone-door record routes |
| Relay unavailable (presence) | none by design: presence is best-effort | no call record | the heartbeat loop survives a failed publish and publishes on the next interval |
| Absent NIP-46 bunker / missing key | `BunkerUnavailableError` ("no NIP-46 bunker" / "no NIP-46 bunker session") before any event is built; never a local-key fallback | no event signed, nothing logged with the URI secret-free | same signer connects and signs once a working bunker client is supplied |
| Inline SIP credentials in trunk reference | `SipConfigError` ("inline credentials") at config time | refused before any session or call record | a bare `vault://` reference is accepted and round-trips |

Restart recovery is synchronous bookkeeping, not reconnection: the adapter
forgets dead handles and never silently resumes a caller. The PBX supervisor
calls `router.pbx_restarted()` from its restart hook. A refused call never
reaches the voice pipeline and is recorded before audio.

Run just this proof:

```bash
.venv/bin/python -m pytest -q tests/test_operations_recovery.py
```

Expected: `8 passed`.

## 4. Ports (measured, not assumed)

Measured 2026-12-14 with
`grep -rIn -E 'bind\\(|listen\\(|socket|5060|5061|0\\.0\\.0\\.0' agent_phone examples`
(no hits). This repo binds no listening port:

| Component | Binds/listens in this repo | Port |
| --- | --- | --- |
| Core package (identity, signalling, inbound router, call logs) | no | none |
| FreeSWITCH adapter | no socket opened by this code (stub, fail-closed without a trunk) | none (a real PBX would use SIP 5060/5061, bound by FreeSWITCH, not here) |
| Nostr relays / NIP-46 bunker | outbound client connections only | remote side listens on wss 443 (relay/bunker host, not this machine) |
| Presence heartbeat | outbound publish only | none |

If a future change binds a socket, this table and the grep above must change
in the same commit, and the clean-install script must show it still passes.

## Limits (honest scope)

- No carrier trunk, real DID, number purchase or outbound call is exercised;
  those stay blocked on the user and `dial()` refuses by design.
- The "PBX restart" is the supervisor hook (`pbx_restarted()`), not a real
  FreeSWITCH process being killed. Live PBX restart belongs to Helixmain's
  deployment once a trunk exists.
- The "relay unavailable" case is a failing injected `publish`, not a live
  relay outage. Presence is best-effort by contract, so it has no refusal.
- Clean-install and upgrade prove the Python package and test suite only;
  Nautilus (Phase 1) and payments (Phase 9) remain blocked/gated.
