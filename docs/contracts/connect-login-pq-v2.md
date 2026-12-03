# Connect device login co-signature v2

Fresh accounts use dual login proofs by default. Existing devices can opt in to
**sign-in co-signatures for that device only**. This does not replace
account roots, device-list history, peer pins, vault-store signing keys, relay sync
heads, Questions hardware keys, recovery authority, or other devices' sign-ins.
Enrollment assumes that the existing device/owner authentication is trustworthy
at the time the owner enables it; it does not retroactively strengthen that history.

## Strict fresh creation

Normal `ConnectAccount::create` stages both keys before constructing a new creation
body, on every platform using that shared API (including iOS). The existing request
adds `login_pq_public_key` and `login_pq_signature`. Both its P-256 `signature` and
ML-DSA-65 co-proof sign these NUL-separated fields, no trailing NUL:

```
apassy-connect login-pq-create v2 ML-DSA-65
origin
account_id
canonical_account_name
canonical_device_name
platform
legacy_public_key_b64u
recovery_public_key_b64u
root_statement_b64u
login_pq_public_key_b64u
```

The root statement retains its existing P-256 device-list format. The relay verifies
both creation proofs and inserts the PQ login minimum in the **same transaction** as
the account, device and initial list. No ordinary v1 bearer is issued first. Missing
or invalid co-proofs cannot create a fresh account. The already-accepted exact-body
replay path runs before this stricter validation, preserving historical v1 retries.
New pending bodies persist both public proofs; a lost response/restart reuses the
same keys and body, account and device IDs. The local active marker is finalized
before completing account-file creation; failure leaves the pending body available.

Joining an existing account and account recovery retain their existing legacy login
profile in this increment. Their device-list/owner ceremonies are not silently
changed. Such a device can use the explicit owner flow below after joining. The UI
and contract make no claim of an account-wide or PQ-only authority migration.

## Owner flow and local persistence

Settings → Connect → This device's sign-in → Strengthen asks for a fresh local owner
check. `EnableConnectPqLogin` binds the account ID and existing device ID; remote
owner approvals are insufficient. The app verifies the current signed device list
against its existing pinned root/head before staging anything.

`AccountSigner` stages a detached software ML-DSA-65 key through the existing
`DeviceKeyStore`, alongside the unchanged P-256 document. The protected item is:

- `apassy-connect-login-key-v2\0`;
- one active-marker byte, exactly 0 or 1;
- two unsigned big-endian u16 document lengths;
- the original P-256 PKCS#8 and AWS-LC ML-DSA-65 PKCS#8 v1 documents.

The complete item is capped at **1024 bytes**, preserving the iPhone host's existing
account-key capacity. Neither platform store nor hardware key is replaced. Legacy
raw P-256 PKCS#8 remains readable. Malformed marked envelopes never fall back.
The store's write and readback complete before any enrollment request. Retries reuse
the stored co-key; they never create a second candidate because the first request
lost its response. The active marker is written only after the new login succeeds.
No account file, vault encryption key, account/device/store ID or list is rewritten.

## Enrollment

`POST /v1/account/login-pq` requires a live account bearer for the same device and
strict JSON containing `nonce`, `public_key`, `signature`, `pq_signature`.
`public_key` is canonical unpadded base64url of exactly 1952 ML-DSA-65 public bytes.
The P-256 signature is bounded by the existing 72-byte DER limit. The PQ signature
is exactly 3309 bytes; decoding uses those bounds before signature verification.

Both enrollment signatures cover the same NUL-separated fields, no trailing NUL:

```
apassy-connect login-pq-enroll v2 ML-DSA-65
origin
account_id
device_id
legacy_public_key_b64u
pq_public_key_b64u
nonce_b64u
```

The live row and existing binding are checked inside the directory transaction.
The first successful request inserts `account_login_pq(device_id, public_key)`.
The binding is immutable: an exact-key retry succeeds, a different key conflicts,
even if the caller has both an old signature and an otherwise valid bearer.
This endpoint is not a rotation or recovery mechanism. It verifies a fresh nonce
using the current login profile. No unauthenticated key learns enrollment authority.

Directory schema 1007 upgrades 1006 transactionally, preserving all existing rows.
An older server refuses the newer directory version. Downgrade commands refuse a
directory that has enrolled devices, including when store deletion was requested.

## Normal sign-in and retirement

The existing challenge reply gains optional `login_pq` with `version: 2`,
`device_id`, and `public_key`. For an enrolled device the challenge MAC context is
SHA-256 of `apassy-connect login-nonce v2 ML-DSA-65\0`, the legacy public bytes and
the enrolled PQ public bytes. Before enrollment it remains SHA-256 of the legacy
public bytes. Committing enrollment therefore invalidates all pre-enrollment
challenges, even a challenge issued concurrently before the transaction committed.

The existing token request retains its legacy fields and gains `pq_signature`.
An enrolled device must supply both the existing P-256 sign-in proof and ML-DSA-65
proof. The PQ message has the same fields as enrollment, with the distinct tag
`apassy-connect login-pq-sign-in v2 ML-DSA-65`. Roles, origin, account, device,
legacy identity, PQ identity and nonce are bound. A legacy-only token request is
refused for an enrolled device. An unregistered co-proof is not enrollment.

Every bearer records the PQ-key hash used at issuance (none for legacy). Every
bearer authentication compares it to the durable device binding. Old cached
bearers are invalid after activation; even a legacy token grant racing activation
cannot authenticate. The activation path also removes existing legacy tokens.
No client may omit the server-required co-proof; a locally active key refuses a
challenge that omits its PQ requirement.

## Interrupted activation and restore

- Before the protected write succeeds: no request changes server authority.
- Staged locally but not activated: the saved candidate survives; old login remains
  available until this device explicitly completes enrollment.
- Activated remotely, response lost or local active-marker write failed: normal
  sign-in discovers the required profile and uses the saved co-key. Repeating the
  owner action signs a new challenge with the same key and finishes readback.
- A restored pre-migration key lacks the co-key and is refused for the enrolled
  device. The protocol does not silently reset the requirement. Restoration needs
  the complete protected device identity, or an existing account device/recovery
  flow; this change adds no PQ-key reset endpoint.

Synthetic regressions cover strict fresh creation, same-body creation replay,
classical-only login refusal before any fresh-account bearer, strict dual proof, distinct roles, old bearers and
challenges, immutable retries, relay restart, owner-action mismatch, interrupted
local finalization, protected-key reopen, old-key restore refusal, and preserved
account/store/vault sync. These are source tests; real Keychain/iPhone storage,
rendered Settings interaction and live deployment require separate validation.
