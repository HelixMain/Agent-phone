# Security sweep — agent-phone (§13)

Scope: `business/repos/agent-phone` at `5322c60` plus the changes in this
commit. Environment: `/tmp/helix-test-venv` (19 packages, pytest 9.2.0).
Read-only sweep plus one fix: the CLI no longer takes the nsec on argv by
default (`5322c60`).

## 1. Hardcoded secrets — zero hits in package code

Installed logins, carrier credentials and API keys are out of scope by design:
this repo holds none (trunk config carries a vault *reference* only).

```bash
# key material anywhere in the package
rg -n -e 'nsec1[0-9a-z]{20,}' -e 'BEGIN [A-Z ]*PRIVATE KEY' \
      -e 'AKIA[0-9A-Z]{16}' -e 'ghp_[0-9A-Za-z]{20,}' -e 'xox[baprs]-' agent_phone/
# -> no matches (exit 1)

# secret-shaped assignments anywhere in the package
rg -n "(api[_-]?key|secret|password|passwd|token|bearer|private[_-]?key)[\"']?\s*[=:]\s*[\"'][^\"']{8,}" agent_phone/
# -> 1 match: agent_phone/sip_adapter.py:315
#    if "password" in normalized.lower() or "token=" in normalized.lower():
#    (a rejection check for credentials inside a SIP URI, not an assignment)
```

Repository-wide, the only key-shaped string is a deliberate invalid fixture:

- `tests/test_binding.py` — `"nsec": "nsec1nope"` and similar, used to prove
  the binding registry rejects credential-shaped fields.
  It is not a key: `minipae.nsec_decode(...)` raises
  `ValueError: bech32: invalid data character`.
- `tests/test_did_bridge_example.py` contains the public fixture pubkey
  (64 hex) that `fixtures/did_routes.json` already publishes.

Network surface: no listener in the package
(`rg -n "socket|\.bind\(|start_server" agent_phone/*.py` → no matches), so
there is no inbound endpoint to misconfigure. Entry points are function calls.

## 2. Dependency audit

| Kind | Count | Detail |
| --- | --- | --- |
| Runtime deps declared on an index | 0 | `pyproject.toml` `dependencies = []` |
| Direct third-party imports in `agent_phone/` | 1 | `minipae` (sibling checkout; stdlib-only itself) |
| Optional extras | 2 | `rns`, `lxmf` (off-grid transport only) |
| Dev extra | 1 | `pytest>=8.0` |
| Shared venv inventory | 19 | pytest + its transitive deps (`pip list --format=json`) |
| Broken requirements | 0 | `python -m pip check` → "No broken requirements found." |

`pip-audit` is not installed in the shared venv (`No module named pip_audit`),
so this is an inventory audit, not a CVE feed lookup. With no index-resolved
runtime deps, the core attack surface is `minipae` (own repo) and the Python
stdlib. `rns`/`lxmf` are optional and only imported by
`agent_phone/reticulum.py`; the package guards that import, and
`reticulum_seed.py` keeps stdlib-only derivation working without them.

## 3. Entry points and their authorization check

| Entry point | Where | Check (file:line) |
| --- | --- | --- |
| Signal receive (gift wrap) | `signaling.py` `unwrap_gift_wrap_verified` | `verify_event` on the outer wrap — shape + NIP-01 id + BIP-340 sig (`signaling.py:176`, `verify.py:59`); recipient tag must be `["p", recipient]` (`signaling.py:180`); seal verified the same way (`signaling.py:198`); rumor pubkey must equal the verified seal signer (`signaling.py:206`) |
| Signal parse | `signaling.py` `parse_signal_verified` | returns only the verified sender from the two paths above (`signaling.py:277`) |
| Signal applied to a call | `signaling.py` `CallSession.on_signal_verified` | non-offer signal's verified sender must equal the established peer (`signaling.py:330`); a caller-supplied peer key is never trusted |
| DID route | `did_mapping.py` `DidMapping.resolve` | unmapped DID raises `UnmappedDidError`; no default, no wildcard (`did_mapping.py:160`); duplicate DIDs rejected at load (`did_mapping.py:135`) |
| Session start | `inbound.py` `InboundRouter.route` | invalid DID refused (`inbound.py:281` area), unmapped DID refused (`inbound.py:281`), binding lookup must resolve or `UnboundIdentityError` (`inbound.py:295`), only then is a `SipSession` created (`inbound.py:309`) |
| Binding record | `binding.py` `AgentBindingRegistry.lookup` | unknown pubkey, wrong door and expired record all refuse (`binding.py:253`, `257`, `262`); grammar violations fail at load (`binding.py` `AgentBinding.from_record`) |
| Session object | `sip_adapter.py` `SipSession.__post_init__` | DID must be E.164; pubkey must be a declared `PubkeyRef`; `sid_id` matches `^sid_[a-z0-9][a-z0-9-]*$`; `card_id` is an id (never a digest); `card_hash`/`acting_hash` normalise to bare 64 hex (`sip_adapter.py:369`) |
| DTMF / transfer / hangup | `sip_adapter.py` `FreeSwitchAdapter` | session must be registered (`sip_adapter.py:452`); DTMF digits validated (`294`) and state-checked; transfer needs a trunk or raises `TrunkNotConfiguredError` (`513`); close happens once (`265`) |
| Outbound dial | `sip_adapter.py` `dial` | always refuses: no trunk → `TrunkNotConfiguredError`, otherwise `OutboundBlockedError` (blocked on the user) |
| CLI identity load | `cli.py` `_load_identity` | env var, then mode-checked key file, then deprecated argv flag with a warning; no key → exit 2 (`cli.py:54`) |

## 4. Findings

1. **Fixed — nsec on argv** (`5322c60`). `--nsec` was the documented path and
   exposed the long-term key to `ps` and shell history. Now: `AGENT_PHONE_NSEC`
   or `--nsec-file` (warns on group/other-readable files); `--nsec` still
   works but warns on stderr. Order: env, file, argv.
2. **Accepted by design — `identity` prints the nsec.** That is the birth
   output for a brand-new identity; the module docstring says so.
3. **Residual — the DID mapping is the caller's authorization.** A mapped DID
   is trusted because the PBX/trunk is trusted; there is no per-call caller
   secret. An attacker who can spoof a DID at the carrier can reach a mapped
   agent. Mitigation is carrier-side (STIR/SHAKEN, trunk allow-list), which is
   blocked on the user together with the trunk.
4. **Closed — accepted-call rate limiting (§13).** `InboundRouter` now runs
   every mapped+bound DID through a bounded `RateLimiter`
   (`agent_phone/rate_limit.py`) before session creation, PBX registration
   or the pipeline: per-DID fixed window, bounded/expiring tracked-actor
   state, `RATE_LIMITED` refusal recorded in the call log, and one
   `RATE_LIMIT_ABUSE` alert per actor per window to the injected sink
   (later offences counted, not re-alerted). Bad config (incl. unknown
   mapping keys, non-positive/non-finite window, bools) raises
   `RateLimitConfigError` by name; there is no disable switch and the
   default is bounded (120/60s per DID) — never silently unlimited.
   Approval gates for sensitive actions remain out of scope here.
5. **Residual — relay trust.** Relays can drop or delay a gift wrap (or a
   heartbeat), but cannot forge one: every accepted signal passes
   `verify_event` and the sender is the verified seal/wrap signer. Lost
   delivery is a liveness issue, not an authenticity one.

## 5. Verification run

```
/tmp/helix-test-venv/bin/python -m pytest -q
130 passed, 4 skipped      # 4 = Reticulum tests, real rns absent in this venv
```

Signature-specific suite: `tests/test_signature_verification.py` — 15 passed
(forged, unsigned and tampered events rejected; correct sender accepted on
both the 3-layer and legacy paths).
