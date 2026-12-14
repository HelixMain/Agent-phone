# SIP adapter contract (telephone door)

**Status:** interface + fail-closed FreeSWITCH stub. No SIP stack, no carrier
account, no number purchase, and no media engine are in this repo.

**Who owns what**

| Piece | Owner | This repo |
| --- | --- | --- |
| FreeSWITCH install, dialplan, loopback DID, media | Helixmain / OMO infra | consumes the contract only |
| Carrier trunk, number, outbound authorization | the user (blocked) | refuses without it |
| DID → agent identity, SID/CARD binding, verified signalling, call records | agent-phone | this document + code |

The voice pipeline (STT → agent → TTS) sits behind the `VoicePipelinePort`
in [`agent_phone/inbound.py`](../agent_phone/inbound.py). agent-phone hands
it an accepted, identity-bound session; it never receives a refused call.

## 1. Ports

| Port | Method | Notes |
| --- | --- | --- |
| inbound route | `route_inbound(did) -> DidRoute` | DID → exactly one agent pubkey, else `UnmappedDidError` |
| register | `register_session(session)` | local bookkeeping, no carrier call |
| answer | `answer(session)` | ringing → answered |
| hold / resume | `hold(session)` / `resume(session)` | answered ↔ held |
| DTMF | `send_dtmf(session, digits)` | answered/held only, `0-9 * # A-D`, ≤64 digits per burst |
| transfer | `transfer(session, target, attended=False)` | `sip:` / `sips:` / `tel:` URI; PSTN needs a trunk |
| termination | `hangup(session, reason)` | closes exactly once; double close fails closed |
| outbound dial | `dial(did)` | **always refuses** in this repo (blocked on the user) |
| recording | — | PBX-side feature; not part of this port |
| carrier registration | — | Helixmain/PBX-side; agent-phone only holds a trunk *reference* |

## 2. Inbound route (DID → identity → SID/CARD)

```mermaid
flowchart LR
    A[Inbound call to DID] --> B{DID mapped?}
    B -- no --> R1[refuse: unmapped_did<br/>log record, no audio]
    B -- yes --> C[agent pubkey from fixture]
    C --> D{agent-identity-binding/1 record?}
    D -- absent/expired/wrong door --> R2[refuse: unbound_identity<br/>log record, no audio]
    D -- yes --> E[create SipSession<br/>DID + pubkey + sid_id + card_id + card_hash + acting_hash]
    E --> F[VoicePipelinePort.start_call]
    F --> G[ring / answer / DTMF / transfer / hangup]
```

ASCII, same flow:

```
DID ──► DidMapping.resolve ──► pubkey ──► AgentBindingRegistry.lookup ──► SipSession
          │ unmapped                    │ no record / expired / wrong door
          ▼                             ▼
       refuse + log                 refuse + log        (never reaches audio)
```

Rules:

- A DID maps to at most one agent pubkey; duplicates fail at load
  ([`fixtures/did_routes.json`](../fixtures/did_routes.json)).
- The mapping carries **no credentials** and no default/wildcard route.
- The binding block is the canonical record `helix.agent-identity-binding/1`
  (OMO `9cf5108`), explicit per tenant:
  `schema`, `sid_id`, `card_id`, `acting_hash`, `pubkey {alg, encoding, value}`,
  `door`, optional `card_hash`/`issued_at`/`expires_at`/`signer_pubkey`/`signature`.
  Nothing is parsed out of Card.md at call time
  ([`fixtures/agent_bindings.json`](../fixtures/agent_bindings.json)).
- `sid_id` is the SID certificate id verbatim: `^sid_[a-z0-9][a-z0-9-]*$`.
  The older colon form (`sid:...`) is refused and the error names the grammar.
- The record-type field is `schema` = `helix.agent-identity-binding/1`. There
  is no `type` alias: only fields the schema names may sit inside a signed
  body, and one alias would let two different bodies describe one binding.
- `card_id` is the card **id**, matching `^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$`
  (`dna_eco_voice`), never a digest. The Card.md digest goes in the optional
  `card_hash`.
- `card_hash` and `acting_hash` are **bare** 64-char lowercase hex. The legacy
  `sha256:` prefix is accepted as input only and stripped before storing or
  comparing, so a prefixed value is never compared against a bare one.
- `pubkey` declares its algorithm and encoding, so a reader always knows what
  it holds: `secp256k1-xonly` (Nostr) with `hex` or `bech32` (`npub1...`), or
  `ed25519` with `hex`. A bare hex string is refused.
- The record's signature is verified by the issuer (OMO/SID); the telephone
  door consumes an already-admitted record from its trusted control plane and
  refuses anything structurally invalid. `AgentBinding.canonical_body()` /
  `canonical_json()` give consumers the signed body (record minus
  `signature` and `carrier`, keys sorted, compact) for their own check.

## 3. Session lifecycle

```mermaid
stateDiagram-v2
    [*] --> RINGING: accepted route
    RINGING --> ANSWERED: answer()
    ANSWERED --> HELD: hold()
    HELD --> ANSWERED: resume()
    ANSWERED --> TRANSFERRED: transfer()
    HELD --> TRANSFERRED: transfer()
    RINGING --> ENDED: hangup() / PBX restart
    ANSWERED --> ENDED: hangup() / PBX restart
    HELD --> ENDED: hangup() / PBX restart
    TRANSFERRED --> ENDED: PBX closes the leg
    RINGING --> FAILED: media/config failure
```

- `RINGING`, `ANSWERED`, `HELD` are *active*. `TRANSFERRED`, `ENDED`,
  `FAILED` are terminal for this leg.
- Every transition is checked; a wrong-state call raises
  `InvalidSipStateError` and changes nothing.
- `close()` sets `ended_at` once. A second close raises instead of silently
  overwriting the record.
- Duration is `ended_at - created_at` (live duration while active).

## 4. DTMF

| Rule | Behaviour |
| --- | --- |
| Allowed digits | `0-9`, `*`, `#`, `A-D` (case-insensitive) |
| Empty / other characters | `SipDtmfError`, nothing sent |
| Burst length | ≤ 64 digits |
| Session state | `ANSWERED` or `HELD` only, else `InvalidSipStateError` |
| Recording | each burst becomes a `DtmfEvent(session_id, digits, at)` |

DTMF never carries credentials or card data. IVR digits are just digits.

## 5. Transfer

- Accepts `sip:`, `sips:`, `tel:` URIs only, with no userinfo password and
  no `token=` parameter (`SipTransferError`).
- Requires an `ANSWERED` or `HELD` session.
- **Requires a configured trunk.** With `trunk=None`, transfer raises
  `TrunkNotConfiguredError` *before* mutating the session, so a caller is
  never left half-transferred.
- `attended=True` is recorded but the media-level hand-off is PBX-side.

## 6. Termination and restart recovery

| Event | Behaviour |
| --- | --- |
| `hangup(session, reason)` | session → `ENDED`, `outcome="hangup"`, one log record closed |
| PBX/FreeSWITCH restart while active | router closes every active session (`outcome="pbx_restart"`), writes a closed record for each, notifies the pipeline |
| Restart with no active sessions | no-op, returns `[]`, never hangs |
| Signal for a session the adapter never saw | `UnknownSessionError` (fail closed, no implicit re-attach) |
| Double close | `InvalidSipStateError` |

Restart recovery is synchronous bookkeeping, not reconnection: the adapter
does not silently re-register or resume a caller after a restart. Call
`router.pbx_restarted()` from the PBX supervisor's restart hook;
`FreeSwitchAdapter.on_transport_reset()` drops the dead session handles.

## 7. Error taxonomy

All errors derive from `SipAdapterError` and are fail closed.

| Class | Parent | Raised when | Caller action |
| --- | --- | --- | --- |
| `SipConfigError` | `SipAdapterError` | bad mapping/trunk/session config | fix config, refuse to start |
| `TrunkNotConfiguredError` | `SipConfigError` | carrier action without a trunk | refuse; stay inbound-only |
| `OutboundBlockedError` | `SipAdapterError` | `dial()` (blocked on user) | do not retry until authorized |
| `SipRoutingError` | `SipAdapterError` | routing decision failed | refuse the call |
| `IdentityBindingError` | `SipRoutingError`, `ValueError` | binding record malformed / wrong grammar | refuse at load, never route |
| `UnboundIdentityError` | `SipRoutingError` | no binding, expired, or wrong door | refuse before audio |
| `UnmappedDidError` | `LookupError` | DID has no route | refuse before audio |
| `SipSessionError` | `SipAdapterError` | session lifecycle problem | drop the leg, log it |
| `UnknownSessionError` | `SipSessionError` | session id not known here | treat as gone, log it |
| `InvalidSipStateError` | `SipSessionError` | operation invalid in this state | ignore or close cleanly |
| `SipDtmfError` | `SipAdapterError` | bad digits | reject the burst, keep the call |
| `SipTransferError` | `SipAdapterError` | bad target / credentials in URI | refuse the transfer |

`UnmappedDidError` keeps its original `LookupError` base so existing bridge
code that catches it is unchanged.

## 8. Call records (usage accounting)

Every accepted call and every refusal produces one record; they are
exportable as dicts or JSONL.

| Field | Meaning |
| --- | --- |
| `call_id` | record id (equals the session id for accepted calls) |
| `direction` | `inbound` |
| `did` | normalised E.164 DID that was dialled |
| `agent_pubkey_hex`, `agent_npub` | routed identity, `null` when unmapped |
| `sid_id`, `card_id`, `card_hash`, `acting_hash` | identity binding, `null` when unbound |
| `started_at`, `ended_at` | ISO-8601 UTC; `ended_at` is `null` while active |
| `duration_s` | seconds, `0.0` for refusals |
| `outcome` | `in_progress` (active), `hangup`, `pbx_restart`, `failed`, `refused_unmapped_did`, `refused_invalid_did`, `refused_unbound_identity` |
| `detail` | short human-readable reason, no credentials |

Refused calls are recorded *before* audio and are never handed to the voice
pipeline. Code: `CallRecord` / `CallLog` in
[`agent_phone/inbound.py`](../agent_phone/inbound.py); export with
`log.to_dicts()`, `log.to_jsonl()` or `log.write_jsonl(path)`.

## 9. Out of scope here

- SIP/TLS transport, RTP/SRTP media, WebRTC negotiation (owned by
  Helixmain/FreeSWITCH and the caller PWA).
- Carrier credentials, trunk registration, number purchase (blocked on the
  user; agent-phone only stores a `TrunkConfig.reference`).
- STT/agent/TTS internals; this repo defines the port and hands over a
  bound session.
- Multi-tenant billing; records are usage facts, not invoices.

## 10. Lock-ins

- DID routing is Nostr-pubkey-addressed (`DidRoute.agent_pubkey_hex`), so a
  PSTN leg always terminates at an npub-rooted identity.
- Session binding requires an explicit `helix.agent-identity-binding/1`
  record (`schema` field, `telephone` door); a deployment without one refuses
  every call. `card_id` is an id and never a hash, `card_hash`/`acting_hash`
  are bare hex, and `sid_id` is underscore form — a fixture that uses the
  colon form, the `type` alias or the `sha256:` spelling as stored values is
  rejected (prefixed hash input is normalised, never kept).
- The adapter is stateful per process: a restart loses in-memory sessions
  by design (closed and logged), not resumed.
