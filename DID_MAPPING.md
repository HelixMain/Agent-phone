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

## Consumer contract (telephony bridge side)

1. Load the mapping at startup; a load error means refuse all DIDs
   (fail closed), not "route nowhere silently".
2. On an inbound DID, call `resolve`; on `UnmappedDidError`, refuse the
   call exactly as an unmapped DID is refused today.
3. Route to the agent by `agent_pubkey_hex`/`agent_npub` only — never put
   an `nsec`, SIP password, or carrier token into the mapping fixture.

## Tests

`tests/test_did_mapping.py` covers: exact-one-agent resolution, separator
normalisation, unmapped-DID failure, duplicate-DID load failure, invalid
DID/pubkey rejection, credential/extra-field rejection, `agent_npub`
mismatch rejection, and loading the shipped fixture file.
