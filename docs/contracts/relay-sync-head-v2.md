# Connect vault sync head v2

This contract changes authentication of Connect account vault-store heads. It does
not change vault encryption, passphrases, snapshot bytes, vault IDs, account device
P-256 identities, or historical heads. Ordinary standalone self-hosted sync uses the separate
[standalone authority v2](standalone-sync-authority-v2.md) owner-root registry;
Connect account authority must never be substituted for that enrollment.

## Wire and signer

The three-line canonical grammar of relay-sync-v1 is unchanged except its first
line is exactly `apassy-relay-sync-head-v2-mldsa65`. Signatures are ML-DSA-65 over
those exact ASCII bytes, without a trailing newline: raw 3309 bytes, canonical
base64url without padding (4412 characters). Public keys are raw 1952-byte
ML-DSA-65 keys. No key is supplied in the head or its signature header.

The account device's separately stored ML-DSA co-key signs only the validated v2
head domain through its role-specific signer method. An unactivated or absent
co-key refuses writes. The old P-256 identity remains available for interpreting
historical authority and existing identifiers; it cannot authorize a new account
vault-store write. There is no algorithm negotiation or classical fallback.

## Authority and revocation

Readers resolve the signer's immutable P-256 identity from the relay's numeric
store-device selector, then resolve its ML-DSA verification key **only** from the
local account authority's authenticated mapping. The relay's device list cannot
add that mapping. A missing, ambiguous or incorrect mapping refuses the head.
The account authority's pinned checkpoint and authenticated successor records
provide key enrollment and rollback/fork protection; an account bearer or a TLS
service identity alone does not establish writer authority.

The existing locally verified accepted/left device sets still determine whether
a writer is live. A removed writer cannot advance the current head of a reader
past its durable anchor. A precisely bound explicit owner acceptance retains its
existing semantics; arbitrary relay assertions cannot resurrect a removed key.
Shared stores use their own authenticated maps; an absent peer mapping fails
closed instead of trusting the service's key claim.

Before uploading, an account session verifies its freshly signed head against its
current local accepted writer set and co-key mapping. The server independently
looks up the co-key through the live `account_store_device` / `account_device` /
`account_login_pq` mapping. Every account store, including an empty one, requires
v2. After streaming the body it rechecks account/store membership and co-key
verification, in addition to the existing reauthentication and commit checks.

## Historical bytes and checkpoints

An unchanged historical v1 current head can be read only at the exact local
version/hash anchor, or at an exact checkpoint explicitly accepted by the owner.
Version alone is insufficient. New or restored readers without that checkpoint
refuse an unanchored v1 head. A live enrolled device that retains the historical
anchor reads its old snapshot and publishes a v2 successor; new devices can then
join from that authenticated checkpoint. This does not rewrite old data or
attribute post-quantum signatures to old P-256 heads.

Older v1 entries in a hash-linked chain under an accepted v2 head remain historical
P-256 evidence. The v2 writer authenticates the checkpoint's predecessor hash, and
the entire chain must link to the current head. Original signature and membership
checks remain, including historical removed writers. Existing vault/team/version,
previous hash, local rollback, fork, snapshot hash/size, CAS and download checks
remain mandatory. A v1 head above the local anchor is never a live-write fallback.

A device whose last local checkpoint predates an uncheckpointed v1 current head
must use an independently approved exact checkpoint or obtain a v2 checkpoint
from an already anchored enrolled writer. Refusal preserves its local vault and
remote historical bytes.

## Bounds and retries

Snapshot maximum remains 64 MiB. HTTP header maximum remains 16 KiB, JSON response
maximum 2 MiB, and existing deadlines, transfer slots, CAS and retry behavior remain.
The head header remains at most 512 base64url characters. The signature parser uses
profile-specific exact lengths (v2 3309 bytes, historical DER at most 72 bytes).
A v1 proof cannot be relabeled v2 or conversely.

A history whose current head is v2 is served in pages of at most 256 entries,
keeping signature-heavy answers within the existing JSON cap; historical v1 pages
retain their 1000-entry maximum. Readers allow at most 80 pages and 20,000 total
entries, preserving the previous maximum traversed history and supporting the
10,000 retained-head first download. Pagination does not bypass a missing link.

## Evidence

Synthetic tests cover client/server wire interoperability, full-size signatures,
algorithm mismatch, altered messages, substituted keys, local-map absence,
revocation, exact historical anchors, first-download classical refusal, chain
forks and bounded pagination. The real app/relay bidirectional vault integration
asserts a served v2 head and refusal of a correctly P-256-signed stale writer by
the production push verifier without changing the store head.

These tests require execution in the integration validation pass. Source changes
and synthetic tests do not establish device, deployment or live-data acceptance.
