# DID → agent identity mapping (interface fixture)

Layer-3 support for a telephony bridge in another repo: an inbound DID
(E.164 number) routes to exactly one agent identity, addressed by its
Nostr pubkey. This repo owns only this mapping fixture and its resolver —
**no SIP stack, no carrier, and no number purchase live here** (those stay
with the telephony adapter and remain blocked on the user).

## Rules (fail closed)

- One DID → at most one `agent_pubkey_hex`. Duplicate DIDs are rejected at
  load time; there is no first-wins/last-wins fallback.
- Resolving an unmapped DID raises `UnmappedDidError`. There is no default
  route and no wildcard — the consumer must refuse the call.
- The mapping carries **no credentials**: entries may contain only `did`,
  `agent_pubkey_hex` (alias `pubkey_hex`) and optionally `agent_npub`
  (which must decode to the same pubkey). Any other field, credential-shaped
  or not, is rejected. Signing keys/credentials belong in a vault reference
  held by the consumer, never in this fixture.
- DIDs are normalised to E.164 (`+`, country code, separators stripped);
  pubkeys must be 32 bytes as 64 lowercase hex chars.
- Switching DID/provider never changes the agent identity: the npub/pubkey
  is the identity, the DID is only a routing hint to it.

Example fixture: [`fixtures/did_routes.json`](fixtures/did_routes.json) —
fictional `+1555010010x` numbers and placeholder pubkeys. No real DID is
assigned, bought, or claimed by these entries.

## API (`agent_phone.did_mapping`, also exported from `agent_phone`)

```python
from agent_phone import load_did_mapping, UnmappedDidError

mapping = load_did_mapping("fixtures/did_routes.json")
route = mapping.resolve("+1 555-010-0100")   # separators are normalised away
peer_pubkey_hex = route.agent_pubkey_hex     # exactly one agent per DID
peer_npub = route.agent_npub                 # derived from the same pubkey

try:
    mapping.resolve("+15550100199")
except UnmappedDidError:
    ...  # fail closed: refuse / do not bridge
```

- `DidRoute(did, agent_pubkey_hex)` — one validated route.
- `DidMapping(routes)` / `DidMapping.from_dicts(...)` /
  `DidMapping.from_json_text(...)` / `DidMapping.from_json_file(path)` /
  `load_did_mapping(path)` — construct; duplicates and bad entries raise
  `ValueError` before any routing happens.
- `mapping.resolve(did) -> DidRoute`, `mapping.resolve_pubkey_hex(did) -> str`,
  `did in mapping`, `len(mapping)`, `mapping.to_dicts()` (credential-free).
- `normalize_did(raw) -> str` — E.164 normalisation/validation.

## Bridge-consumption contract (Helixmain/OpenBot side)

Runnable example: [`examples/did_bridge_consumption.py`](examples/did_bridge_consumption.py)
(`python examples/did_bridge_consumption.py` from the repo root;
importable as `route_inbound_call(mapping, did)`). It is tested in-repo by
`tests/test_did_bridge_example.py` without touching any other repo.

Exact import snippet for Helixmain/OpenBot to copy:

```python
from agent_phone import load_did_mapping, UnmappedDidError

mapping = load_did_mapping('fixtures/did_routes.json')
route = mapping.resolve(did)              # DidRoute for a mapped DID
peer_pubkey_hex = route.agent_pubkey_hex  # exactly one agent per DID
# Unknown DID -> UnmappedDidError -> bridge MUST refuse the call.
# There is no default agent and no wildcard route.
```

Fixture file format — a JSON list of route objects, nothing else:

```json
[
  {"did": "+15550100100", "agent_pubkey_hex": "<64 hex chars>"},
  {"did": "+15550100101", "agent_pubkey_hex": "<64 hex chars>",
   "agent_npub": "npub1..."}
]
```

- Allowed fields per entry: `did`, `agent_pubkey_hex` (alias `pubkey_hex`),
  and optional `agent_npub` (must decode to the same pubkey). Any other
  field — credential-shaped (`nsec`, `seckey`, `password`, `token`, SIP /
  carrier credentials, …) or merely unexpected — is rejected at load.
- Duplicate DIDs (after E.164 normalisation) are rejected at load with
  `ValueError`; a mapping that fails to load must refuse all DIDs.
- The mapping carries **no credentials**: public identifiers only (`did`,
  pubkey hex, npub). Keys/passwords live in the consumer's vault, never here.
- Shipped fixture numbers are fictional (`+1555010010x`); no real DID is
  assigned or bought by this repo.

## Consumer contract (telephony bridge side)

1. Load the mapping at startup; a load error means refuse all DIDs
   (fail closed), not "route nowhere silently".
2. On an inbound DID, call `resolve`; on `UnmappedDidError`, refuse the
   call exactly as an unmapped DID is refused today.
3. Route to the agent by `agent_pubkey_hex`/`agent_npub` only — never put
   an `nsec`, SIP password, or carrier token into the mapping fixture.

## From DID to a bound session (agent-identity-binding/1)

A DID only selects the agent identity. To hand the call to the voice pipeline,
the routed pubkey needs its canonical binding record
`helix.agent-identity-binding/1` (OMO `9cf5108`). The telephone door carries it
explicitly per tenant in [`fixtures/agent_bindings.json`](fixtures/agent_bindings.json)
and `agent_phone/binding.py` (`AgentBinding`, `AgentBindingRegistry`,
`InboundRouter`), so nothing is parsed out of Card.md at call time:

| Field | Rule |
| --- | --- |
| `schema` | `helix.agent-identity-binding/1`; no `type` alias |
| `sid_id` | SID certificate id verbatim, `^sid_[a-z0-9][a-z0-9-]*$`; colon form refused |
| `card_id` | the card **id**, `^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$` (`dna_eco_voice`), never a digest |
| `card_hash` | optional Card.md digest, bare 64-char lowercase hex |
| `acting_hash` | bare 64-char lowercase hex (`sha256:` accepted as input only) |
| `pubkey` | object `{alg, encoding, value}`: `secp256k1-xonly` + `hex`/`bech32`, or `ed25519` + `hex` |
| `door` | `browser`, `mesh` or `telephone`; only `telephone` routes a call |
| optional | `issued_at`, `expires_at` (unix ints), `signer_pubkey`, `signature`, `carrier` |

A missing record, an expired record, a record for another door, or a record
that violates the grammar refuses the call before any audio; there is no
default binding. The record's signature is verified by the issuer (OMO/SID);
this repo validates structure and exposes `canonical_body()`/`canonical_json()`
(record minus `signature` and `carrier`, keys sorted, compact) for a consumer
that wants to check it itself.

```python
from agent_phone import InboundRouter, load_agent_bindings, load_did_mapping

router = InboundRouter(load_did_mapping("fixtures/did_routes.json"),
                       load_agent_bindings("fixtures/agent_bindings.json"))
session = router.route("+15550100100")   # ringing, bound to the record
session.sid_id, session.card_id, session.card_hash, session.acting_hash
```

Runnable example: [`examples/loopback_inbound.py`](examples/loopback_inbound.py).
Full telephony contract: [`docs/sip-adapter-contract.md`](docs/sip-adapter-contract.md).

## Tests

`tests/test_did_mapping.py` covers: exact-one-agent resolution, separator
normalisation, unmapped-DID failure, duplicate-DID load failure, invalid
DID/pubkey rejection, credential/extra-field rejection, `agent_npub`
mismatch rejection, and loading the shipped fixture file.
`tests/test_did_bridge_example.py` covers the bridge example above:
importing it, routing a mapped DID, refusing an unknown DID with no
default agent, and running it as a script from the repo root.
