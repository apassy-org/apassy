# Connect recovery credential v2

This profile replaces newly generated 128-bit recovery credentials with 256 random
bits and ML-DSA-65 (FIPS 204). It uses AWS-LC through the maintained `aws-lc-rs`
1.19.0 safe API, shared by the client and relay. This describes the algorithm, not a
claim that Apassy or its custom seed derivation is FIPS validated.

## Credential and proof

- Generate 32 bytes with the system CSPRNG. Display one word per byte using the
  existing 256-word dictionary: **32 words**. The alternate text representation is
  `apassy_rec2_` followed by exactly 64 lowercase hexadecimal characters.
- Derive the ML-DSA-65 seed as SHA-256 of
  `apassy-connect recovery key ml-dsa-65 v2`, a zero byte, and the 32 random bytes.
  Expand it with `PqdsaKeyPair::from_seed(ML_DSA_65_SIGNING, seed)`.
- Encode the public credential as canonical unpadded base64url of
  `APASSY-R2`, a zero byte, and the 1952-byte raw ML-DSA-65 public key. The stored
  binary envelope is 1962 bytes. The existing account BLOB supports this length;
  the wire and database retain the version and algorithm marker.
- Sign `apassy-connect recovery proof ml-dsa-65 v2`, a zero byte, and the new
  account recovery-authority transcript described below. The proof is exactly
  3309 bytes, carried as unpadded base64url. There is no raw-ML-DSA or classical
  alternative for a v2 credential.

The recovery secret stays in zeroizing process memory. Pending creation, recovery
and rotation files contain public keys and signed requests, never the displayed
code or signing seed. After a restart a successful pending operation is settled
from its durable request and account view; the code is not recoverable from disk,
so the established unseen-code warning and explicit new-code action remain.

## Activation and compatibility

New accounts, successful new rotations, and successful new no-device recoveries
must install v2 credentials. A live authenticated device can replace the existing
v1 key with v2 using the existing recovery-rotation compare-and-swap. This updates
only recovery metadata: account ID, device membership, vault stores and the
original local vault stay intact. The owner saves the newly displayed code; this
implementation does not rotate a real account automatically.

Historical 16-word or `apassy_rec_` plus 32-hex codes still derive their original
Ed25519 keys. A stored historical 32-byte public key selects only the historical
64-byte proof verifier. This allows an owner with no remaining live devices to
recover and install v2 in the same operation. A stored v2 envelope selects only
ML-DSA-65. Malformed v2 envelopes and cross-profile signatures do not fall back.

A downgrade to a classical recovery key is rejected even when signed by a live
device. Exact successful historical creation/recovery retries and rotations
whose requested key already equals the stored key can return their earlier
answer without installing any key. Pending requests that were never accepted
must satisfy the new-write requirement. The client must settle accepted pending
requests before replacing its device signer.

No-device recovery preserves the existing product semantics: it requires zero
live devices, starts a new device list, and deletes the old relay vault stores.
It is not a way to decrypt an original vault. Live-account recovery-code rotation
is the path that preserves the original vault and existing store access.

## Replacement account authority and interrupted recovery

Every new recovery carries `authority`: the new device's ML-DSA-65 public key,
its possession signature, and its signed list-authority checkpoint. The checkpoint
contains exactly the new P-256 identity/PQ key pair, no peers, version 1 and the
new classical root entry hash. Epoch 1 is scoped to the new, never-reused root;
it cannot overwrite an existing peer pin because that pin also binds the root
identity, PQ key and checkpoint hash.

The recovery-authority transcript starts with
`apassy-connect recover-authority v2` and a zero byte. It then encodes each field
as an unsigned 64-bit big-endian byte length followed by its bytes: exact origin,
account ID, canonical device name, platform, new P-256 public key, new PQ public
key, replacement recovery credential, P-256 root statement, canonical checkpoint
message and checkpoint signature. The old recovery credential and the new device
PQ key both sign this transcript. P-256 possession and its root statement are
verified separately. Missing or substituted authority is rejected for new writes.

A live account cannot activate PQ list authority while its recovery credential
remains classical. Historical accounts without activated list authority may use
their original code to authorize this complete replacement. An account with
activated PQ authority requires a PQ recovery credential.

Inside one directory transaction, recovery rechecks the exact stored recovery
key and zero-live-device condition, retires old invitations, archives the old
list authority, installs the replacement device/login minimum, new root and PQ
checkpoint, rotates recovery, and captures the exact existing store IDs into a
durable cleanup queue. Nothing is deleted before that transaction succeeds.
After commit, serialized cleanup deletes only those captured IDs and resumes
interrupted physical file removal. The IDs remain reserved while queued. A
request racing the winning recovery returns its existing result; it never
captures or deletes a store created after the winning transaction. Maintenance
and identical-request retries drain interrupted cleanup. A 503 after commitment
keeps the client's exact pending request for retry, including its chosen PQ pin.

Client finalization persists the protected PQ minimum and the locally chosen
checkpoint. Recovery settlement through sign-in verifies both the exact new
login key and the served authority against that pending pin. It cannot learn a
replacement root from the relay. The old list and authority remain available to
peers as the pre-reset evidence; establishing new shared trust requires a new
owner ceremony.

The relay's 64 KiB JSON request budget accommodates the credential and recovery
proof. Other proof/profile upgrades must still account for their own bytes. Wrong
recovery attempts retain the existing failure limits; dummy verification selects
the submitted proof profile without granting authorization.

## Verification

The dedicated `recovery_authority` relay test binary also covers stripped or
substituted authority, racing identical requests, interruption after directory
removal, restart, and preservation of a newly created store during cleanup retries.

Core tests cover deterministic regeneration, 32-word/text round trips, version
confusion, wrong message/profile, truncated signatures, missing application
binding, historical parsing, and rejection of classical proofs for v2 keys.
Relay tests exercise live-account legacy-to-v2 rotation while preserving a vault
store, idempotent retries, downgrade refusal, fresh-account legacy refusal, and
no-device recovery with both old and new credentials. Test execution and live
account/device validation must be reported separately from this source contract.
