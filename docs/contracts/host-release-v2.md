# Standalone host release v2

This replaces the standalone item-key release wire format. It does not change item
ciphertexts (`apassy-relay item v1`, AES-256-GCM), host approval policy, or embedded
in-process value release. A legacy offer fails deserialization on the host. A legacy
release fails deserialization on the relay; a syntactically valid release with a
wrong version or suite consumes the pending key and denies the run. There is no
fallback to v1.

## Cryptographic profile and binding

The pinned implementation is `hpke = 0.15.2` with `alloc`, `getrandom`, `mlkem`,
`x25519`, `hkdfsha2`, and `chacha`, using RFC 9180 Base mode:

| Field | Value |
| --- | --- |
| version | `2` |
| suite | `HPKE-XWing-HKDF-SHA256-ChaCha20Poly1305` |
| KEM | X-Wing, `0x647a`, recipient 1216 bytes, encapsulation 1120 bytes |
| KDF | HKDF-SHA256, `0x0001` |
| AEAD | ChaCha20Poly1305, `0x0003`, 16-byte tag |
| sequence | `0`, one message per context |

X-Wing is a draft profile. This exact pinned library implements X-Wing with the
HPKE PQ draft key derivation and accepts non-contributory X25519 components, as its
`XWing` type specifies. Do not silently change the library, KEM variant, draft
profile, or suite under the same wire contract. Reassess interoperability and
security before changing them.

Both HPKE `info` and AEAD AAD are the same byte string, in this order:

1. ASCII `apassy-relay release v2` followed by a zero byte.
2. Version as an unsigned big-endian 16-bit integer.
3. Suite string, origin string, team ID string, each prefixed by its unsigned
   big-endian 32-bit byte length (UTF-8, no terminator).
4. Run ID and pending-run expiry as unsigned big-endian 64-bit integers.
5. Recipient public key prefixed by its unsigned big-endian 32-bit byte length.
6. Number of item UIDs as an unsigned big-endian 32-bit integer, then each UID
   prefixed by its unsigned big-endian 32-bit byte length. Sort UIDs ascending by
   their ASCII bytes. Require 1–16 distinct 32-byte lowercase hexadecimal UIDs.

Origin is the configured relay public URL with trailing `/` removed. The host
compares it with its own configured client URL, and compares team with its own
local team before reading item keys. Aliases do not silently substitute for the
configured origin. The host checks expiry and exact local item set. The relay
reconstructs the binding from its configuration and authoritative pending run,
never from sender-supplied scope. Recipient bytes come from its in-memory run key.
The plaintext's exact UID set is checked again after decryption.

## Authorization and lifecycle

HPKE Base encrypts to the offered recipient; **it does not authenticate the host or
the recipient identity**. The CLI control channel authenticates the exact relay origin through the core
`connect::client::service_tls` policy: an owner-verified or installer-provisioned
full leaf pin, TLS 1.3, X25519MLKEM768, and ML-DSA-65 CertificateVerify. A custom ureq
connector completes that handshake before any HTTP header or body is written.
Missing identity, mismatched origin/pin, classical TLS, and remote HTTP fail closed;
there is no platform-root fallback. Explicit HTTP loopback fixtures/local routes
retain the core policy exception. The host requires both current member/device authorization and the independently
enrolled ML-DSA-65 release proof described below. `devices::authorize_host` runs before and within the release
transaction. `take_pending` consumes the key once; `recheck` revalidates the live
agent, membership, item and grant permissions before decryption. Expiry,
revocation, duplicate/concurrent release, and restart retain their existing
fail-closed handling.

The trusted service pin must be provisioned out of band for each deployed origin;
it must not be learned from the offer or first connection. Self-hosts can supply
`APASSY_CONNECT_SERVICE_IDENTITY` JSON with `origin` and full base64url `leaf_sha256`.
The default hosted origin only accepts trusted installer configuration or the
core's explicit installation API. A pre-existing endpoint without the required
identity cannot release keys through this client. The independent host signature prevents a classical credential alone from releasing
item keys. Other device actions still depend on their separate post-quantum identity
contract; the host signature does not upgrade unrelated device actions.

Per-run private keys are never persisted and are dropped on first release attempt,
deny, expiry, revocation, stop, and restart. The X-Wing dependency zeroizes its
private seed. The host uses zeroizing buffers for key strings, serialized plaintext,
and HPKE sealing buffers; the receiver opens into a zeroizing buffer, including
on authentication failure. HPKE contexts are one-shot and its cryptographic
dependencies enable secret-zeroization features. The relay still sees authorized
item keys/values for the approved session. This is not hardware-backed erasure
or a guarantee against process-memory capture.

## Test evidence and remaining acceptance

`tests/fixtures/host-release-v2-hpke-reference.json` is the complete matching
X-Wing/HKDF-SHA256/ChaCha20Poly1305 vector from the independently implemented
[HPKE PQ reference at commit 6433c8f](https://github.com/hpkewg/hpke-pq/tree/6433c8f),
[vendored upstream by rust-hpke](https://github.com/rozbb/rust-hpke/blob/main/test-vectors/pq-6433c8f.json).
`hostkeys::tests::xwing_hpke_matches_independent_published_reference` compares
recipient derivation and all ten published ciphertext/plaintext records and
checks tamper rejection. This establishes primitive interoperability when run.

`tests/fixtures/generate_host_release_v2.py` separately implements only the test
binding and RFC 9180 key schedule with Python `cryptography==46.0.5` (OpenSSL).
It first reproduces all ten published HPKE records, then generates
`host-release-v2-wire-reference.json` with the full application offer, binding,
synthetic key plaintext and release. It reuses the published independent X-Wing
encapsulation/shared-secret fixture; it does not implement a second KEM or invoke
the Rust production sealer. The Rust
`production_release_opens_independent_application_wire_fixture` test deserializes
the actual offer/release types, derives the recipient from the synthetic seed,
compares the binding byte for byte, and opens it with the production receiver.
This covers independent application encoding/key-schedule interoperability. It is
not a second complete deployed host/relay implementation.

Regenerate with `python3 tests/fixtures/generate_host_release_v2.py` from
`crates/apassy-relay`, in an isolated environment containing the pinned Python
cryptography dependency. No owner data or keys are read. The fixture contains only
published/synthetic material. Never use its deterministic keys in production.

Unit tests exercise all binding fields, wrong recipients, truncated/legacy keys,
canonical item sets and ciphertext/encapsulation tampering. HTTP tests in
`server_host.rs` exercise v2 releases, legacy rejection, changed scopes and suites,
replay, concurrency, grant revocation, expiry and restart. CLI tests exercise real local TLS with an enrolled ML-DSA-65 identity, negotiated
X25519MLKEM768, and no HTTP bytes on a wrong pin, plus rejection before connection
when an identity is missing or remote HTTP is used. Embedded tests continue
to exercise the separate in-process release path. Test existence is not a claim
that a test has run. The integration report must name actual checks/results.

Outstanding acceptance: run the Rust interoperability and HTTP checks on the final
revision; provision and verify the actual service and host identities through their
enrollment paths; rehearse cutover and drain/expire v1 runs. Existing item
v1 decryption is deliberately preserved. A captured pre-cutover v1 release can
still expose its persistent item key; where that exposure matters, rotate the
underlying credential at its issuer and store it under a fresh item key.

## Independent host identity and private-candidate migration

A standalone release additionally requires `host_proof`, a base64url ML-DSA-65
signature from the separately enrolled host. A member/device bearer credential,
even a valid owner/key-holder credential, is insufficient by itself. There is no
HTTP route for installing or replacing this authority.

Fresh and retained legacy hosts use the same explicit procedure:

1. Verify the configured relay origin, team ID and live owner's member ID. Provision
   the service's independently verified PQ TLS pin as described above.
2. On the machine holding the existing item keys, run
   `apassy-team --team TEAM_ID host-identity --member-id MEMBER_ID > host-enrollment.json`.
   This offline command generates a separate ML-DSA-65 identity in a private file;
   it does not read or alter `keys.json` and does not send a network request. It
   prints the public enrollment JSON to stdout and the fingerprint to stderr.
   Retry reuses exactly the persisted private key. Existing corrupt/misbound files
   fail closed instead of silently generating a replacement.
3. Transfer that **public** JSON to the relay operator over an authenticated offline
   route. The operator must independently compare the complete fingerprint with
   the owner (in person or through a separately trusted channel), and verify the
   owner/member/team mapping. A presenter's proof of possession is not identity.
   Do not copy the fingerprint from an unverified delivered JSON or automate a
   pipe from an unknown remote presenter.
4. On the relay machine, run
   `apassy-relay admin host-enroll host-enrollment.json --fingerprint CONFIRMED_SHA256`.
   The existing 0600 local admin socket in its private directory is the authority.
   The command requires valid possession proof, exact configured origin/team,
   independently supplied fingerprint, and a live owner. The team schema records
   `host_release_identity(member_id, public_key, enrolled_at)`. Repeating the same
   enrollment is idempotent. A different key is refused; this command never rotates
   or overwrites enrolled authority. Keep the private identity file with the host's
   protected backups. Lost identity/rotation requires a separately reviewed operator
   recovery procedure; neither a bearer token nor this bootstrap command replaces it.
5. Start `apassy-team host`. It signs releases using the independent local identity.
   Existing v1 item ciphertext and item keys remain usable through the v2 envelope.

The private file uses the core's ownership-checked no-follow `FileKeyStore`: file
0600, directory created private, atomic write and durable readback. The existing
per-team host lock serializes generation with the running host. It is an independent
file key, not a Secure Enclave key; another process with the host user's filesystem
access is inside this trust boundary.

The signature message is the literal domain
`apassy-relay host release proof v2 ML-DSA-65` plus NUL; member ID as u64 BE;
the UTF-8 JSON serialization of the complete typed `HostRequestView`, prefixed by
its u64 BE byte length; release version as u16 BE; suite, `encapped_key` and
`sealed_keys` strings each prefixed by their u64 BE byte length; then one byte
`0` for an absent reason or `1` followed by the u64-length-prefixed reason. Typed
JSON uses the declaration order in `api.rs`, including explicit nullable fields;
a wire-profile change must version this contract. The proof thus binds the actual
command, metadata and policy presented for approval as well as recipient, exact
items, expiry and ciphertext. The relay reconstructs the offer from its own run and
pending key, selects the enrolled key by the authenticated member ID, and verifies
only after the current owner/key-holder and grant/expiry/revocation checks. The
pending run key is still single-use. The embedded in-process release bypasses this
standalone wire identity requirement and retains its separate owner approval path.

The Python wire fixture above tests encryption only: its deliberately empty
`host_proof` is not accepted by the live release handler. `server_host` and
`host_cli` fixtures separately provision synthetic host authority through the real
protected operator command, sign full offers, and exercise the live verifier.
