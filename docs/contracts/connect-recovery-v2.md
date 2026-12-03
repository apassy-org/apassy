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
- Sign `apassy-connect recovery proof ml-dsa-65 v2`, a zero byte, and the existing
  account recovery message. That message binds the Connect origin, account,
  replacement device public key, and next recovery public credential. The proof
  is exactly 3309 bytes, carried as unpadded base64url. There is no raw-ML-DSA or
  classical alternative for a v2 credential.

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

The relay's 64 KiB JSON request budget accommodates the credential and recovery
proof. Other proof/profile upgrades must still account for their own bytes. Wrong
recovery attempts retain the existing failure limits; dummy verification selects
the submitted proof profile without granting authorization.

## Verification

Core tests cover deterministic regeneration, 32-word/text round trips, version
confusion, wrong message/profile, truncated signatures, missing application
binding, historical parsing, and rejection of classical proofs for v2 keys.
Relay tests exercise live-account legacy-to-v2 rotation while preserving a vault
store, idempotent retries, downgrade refusal, fresh-account legacy refusal, and
no-device recovery with both old and new credentials. Test execution and live
account/device validation must be reported separately from this source contract.
