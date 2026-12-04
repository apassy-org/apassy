# Standalone sync authority v2

This contract covers ordinary owner-operated relay/Your Node vault sync. It is
separate from Connect account-list authority and from phone/watch approval keys.
It authenticates the existing per-team sync devices without changing their P-256
identity, numerical device ID, vault ID, passphrase or encrypted snapshot format.

## Independent bootstrap

A `RootPin` contains the exact canonical relay origin, team ID, nonzero epoch and
the full lowercase hexadecimal SHA-256 of a raw 1952-byte ML-DSA-65 owner public
key. The pin must be approved independently: an owner-authenticated local node
operation, a protected operator enrollment, or the full digest carried through an
owner-controlled QR/bootstrap ceremony. A relay response, a successful classical
login, proof of possession of an offered key, and a TLS pin alone do not approve a
writer-authority root. `RootPin::new` validates syntax, not owner approval.

A supplied root key is decoded and hashed before any record can establish trust.
A changed key, origin, team or epoch requires a new explicit owner ceremony; a
remote response cannot reset an established pin. Reader state retains the pin,
verified log and its latest sequence/hash durably. Reopening reconstructs verified
state from that locally approved pin and signed log; `Authority` deliberately has
no deserializer that could turn an asserted roster into verified authority.

## Signed records

Each record has these ordered JSON fields:

```
version, scope, epoch, sequence, previous, action
```

`version` is exactly 2. Scope contains ordered `origin` and `team_id`. Sequences
start at 1 and increase by one. `previous` is the predecessor record hash, or 64
zeroes for sequence 1. Actions are explicitly tagged with `kind`:

- `bootstrap`: initial writer and optional exact historical checkpoint; sequence 1 only.
- `add`: a new immutable writer.
- `revoke`: the numerical ID of a currently live writer; terminal for that identity.
- `checkpoint`: an explicitly approved historical vault head.

A writer contains ordered `device_id`, `identity`, `public_key`. Identity is the
unchanged valid uncompressed P-256 point, canonical unpadded base64url. Public key
is the separate device-only ML-DSA-65 key, likewise canonical base64url. No
numerical ID, P-256 identity or PQ key may be reassigned or reused, including after
revocation. The registry does not infer a device mapping from a relay's head list.

The signature message is the exact ASCII domain
`apassy.standalone-sync.authority.v2.mldsa65`, one NUL byte, and compact UTF-8 JSON
from the typed record serializer. No trailing newline. Unknown fields and variant
names are refused. The raw ML-DSA-65 signature is exactly 3309 bytes, encoded as
4412 canonical base64url characters. The record hash is SHA-256 of the signature
message, excluding the randomized signature; retries of the same approved record
therefore have the same predecessor identity.

A standalone record artifact is compact canonical JSON containing ordered
`record` and `signature`. Its strict decoder rejects whitespace/reordered or
alternate JSON encodings, unknown/duplicate fields, padding and size excess. An
HTTP envelope may carry typed record objects; signature verification always
reconstructs the exact canonical signing bytes and applies the same field and
size validation, independent of envelope formatting.

Applying a batch verifies every supplied signature and scope before installing a
candidate state. Consecutive successors or a complete accepted prefix followed by
successors are supported. Exact accepted retries are idempotent. A batch ending
before the local sequence, conflicting accepted record, missing predecessor,
sequence gap or failed signature leaves the entire state unchanged.

## Checkpoints and preserved history

A checkpoint names exact `vault_id`, `version` and `head_sha256`. The first owner
may bind the last already validated local historical head during migration. Later
checkpoints cannot switch vault IDs, decrease versions, or change the hash at an
already approved version.

`Authority::is_checkpoint` recognizes only the exact canonical head bytes named
by that owner-signed checkpoint, including team binding. A historical P-256 head
accepted this way remains historical evidence; it is not relabeled a PQ signature.
Other historical entries require a complete checked hash chain to an accepted
checkpoint/head. The registry never supplies authority to an arbitrary relay key.

Live heads use `apassy-relay-sync-head-v2-mldsa65` and the existing canonical sync
fields. `verify_head` resolves the exact numerical device ID to its live enrolled
writer and verifies ML-DSA. `verify_historical_head` also permits recorded revoked
writers, solely for entries beneath an independently accepted hash-linked head.
Both reject classical signatures. Vault/team/version/previous/snapshot checks and
local rollback anchors remain the transport's responsibility. The session must
compare its actual canonical origin with the authority pin before any traffic.

## Login and activation

The login message starts with ASCII
`apassy.standalone-sync.login.v2.mldsa65` and one NUL. It then contains origin,
team ID, canonical 32-byte nonce text and current authority-head hash, each prefixed
by a big-endian u32 byte length, followed by the device ID as big-endian u64.
The current authority hash commits to its epoch and immutable identity mapping.

The verifier requires the exact current authority head and a live enrolled device.
Another nonce, origin, team, device, head or key fails. Nonce consumption, expiry,
token issuance and server role checks remain with the existing authentication
endpoint. Activation must invalidate old tokens; protected endpoints must not turn
an old classical token into new registry or writer authority. Revocation must be
rechecked before sensitive commit, not only before a streamed request body.

A writer needs its own protected co-key and pinned registry, not the owner's root
private key. The owner root signs only typed registry records. Background sync
uses its software co-key, not an interactive biometric approval key. An enrolled
writer can sign v2 heads, but cannot enroll another writer or restore a revoked one.

## Bounds and validation

The reusable protocol caps each signed record at 8192 JSON bytes, each verified
log at 128 records and 1 MiB, and all historical/live writers at 64. PKCS#8 input is
bounded to 4096 bytes; it is stored only through protected device-local persistence.
Every accepted log prefix reserves one record and the worst-case encoded signed
revocation bytes (including its JSON separator) for each remaining live writer.
Checkpoint and enrollment records cannot consume that reserve; terminal
revocations can use it even at the capacity boundary. Exceeding a limit fails
atomically without replacing keys or truncating history, and exact retries remain
idempotent. Exhausting unreserved capacity requires a separately approved
authority lifecycle operation; this module supplies no implicit rollover or
relay-controlled reset.

These limits leave room inside the existing 2 MiB HTTP response bound and do not
increase the vault snapshot or HTTP header bounds. They are resource limits, not
permission to weaken existing network deadlines or retries.

Synthetic tests in `standalone_authority.rs` cover root/key/scope/epoch substitution,
atomic failure, terminal revocation, exact retries, rollback/forks, exact writer
selection, nonce/head/login binding, old-head checkpoint preservation, vault mixup,
canonical decoding and size limits. Execution is part of the parent integration
validation pass; source tests alone are not runtime, device or live deployment
acceptance. Like any pinned append-only log, a reader detects rollback relative to
what it has already learned; it cannot discover an update withheld from all of its
trusted channels solely from an old but authentic record.

The ordinary client integration fixtures in `tests/relay_sync.rs` use the actual
owner gate, a disposable device-only store, root precommit at team creation, and
an authenticated QR handoff for each new writer. The fake relay checks scoped
login proofs and live ML-DSA heads; its legacy Questions profile grants no access
to strict sync. Signed fork and pagination fixtures use their own enrolled
synthetic co-keys. Explicit P-256 contract vectors and a post-activation classical
head remain historical wire bytes and must never become live-write exceptions.
