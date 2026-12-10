# Experimental owner approval proof v2

Status: source implementation of strict remote owner approvals. Ordinary receivers
require an active ML-DSA enrollment for phone/Watch access Allow once, phone
owner-required run answers, Connect Allow, credential Save and authority-increasing
feed removal. Missing enrollment, a stripped proof or a valid classical approval
cannot grant authority, including on an old vault. Existing P-256 keychain items
remain untouched, but do not keep permission to grant remotely: those devices need
explicit owner-confirmed re-enrollment. Denials and other non-grant actions retain
their existing permitted relay-key paths. Local owner checks are unchanged.

A separate remote Mac run route requires an independently owner-pinned protected
standalone writer identity; a Questions membership or mutable device row alone is
insufficient. Source changes alone do not meet the post-quantum launch gate.

## Implemented codec and hardware adapter

`OwnerApprovalV2` in ApassyCompanionKit and `questions::owner_approval_v2` in Rust
agree on one suite: `mldsa65-owner-v2`, pure ML-DSA-65 with empty FIPS 204 context.
Public keys are exactly 1952 bytes and signatures exactly 3309 bytes. A proof is
ASCII `APQ2` followed by the raw signature (3313 bytes total); there is no embedded
public key, algorithm negotiation or classical fallback. The full public key and
current epoch must come from the enrolled trusted-device record.

The signed bytes are, in order:

1. ASCII `apassy.owner-approval.v2` followed by one NUL byte.
2. Seven fields, each preceded by a four-byte unsigned big-endian byte length:
   suite, role (`phone` or `watch`), purpose (`question`, `access-allow`, `connect-allow`, `credential-save` or
   `feed-remove`), authority scope,
   team, vault, device. Strings are exact UTF-8 bytes with no normalization.
3. Epoch and expiry, each an eight-byte unsigned big-endian integer.
4. The full enrolled ML-DSA public key (1952 bytes).
5. A four-byte unsigned big-endian byte length followed by the exact existing
   prepared answer message.

The full key and prepared bytes are signed directly; the codec does not introduce
an additional digest or its collision-resistance assumptions.

The field named `account` is explicitly the Questions-vault authority scope
`questions-vault:<vault_id>`, not a Connect account identity or an invented owner
root. Identifiers are nonempty and at most 256 bytes. Epoch/expiry are positive. Prepared
messages are 1–65536 bytes. Watch may sign only `access-allow`, never `question`.
For access, the existing `Answer::message` binds vault, team, qid, request ID, asker,
answering device, choice, request digest, expiry and timestamp. Use those exact
bytes, not a JSON reserialization. No new request nonce is introduced. Production
integration must retain the existing request checks and atomic consumption; this
standalone cryptographic verifier does not provide replay prevention or enrollment.

`SecureEnclaveOwnerApprovalV2` creates SecureEnclave.MLDSA65 keys with the actual
CryptoKit OS 26 API. Phone keys retain `.privateKeyUsage` + `.biometryCurrentSet`,
device-only storage, biometric authentication and no passcode fallback. Watch keys
use `WhenPasscodeSetThisDeviceOnly` + `.privateKeyUsage` + `.userPresence`, and each
attempt evaluates `.deviceOwnerAuthenticationWithWristDetection`. Each attempt owns
a fresh context, is one-shot and cancellable, disables further interaction after
authentication, and invalidates its context on completion. Simulator calls fail;
there is no software branch in the hardware provider. Unsupported hardware fails.

New blobs use `com.wydrox.apassy.owner-approval.v2.mldsa65` and an enrollment UUID.
Creation uses insert-only `SecItemAdd`; it cannot replace an existing identity.
Existing P-256 keychain items are untouched. Creating a local key does not enroll it.
Biometric/wrist enforcement still requires physical-device checks; source and
software fixtures cannot prove those properties.

## Owner-confirmed enrollment and access integration

The legacy relay link accepted only code, device_name and P-256 public_key. The
answer key is encoded as a compressed point in a 64-byte display name. A full PQ
public key cannot fit. Do not overload this field with raw ML-DSA bytes or treat a
relay-supplied key as trusted.

The current owner authority is the Mac confirmation of the pairing and its safety
words. `relay::PairingChannel` uses the 32-byte out-of-band QR secret and ECDH to
derive its wrapping key; its AAD and safety words bind the original link, team,
pairing qid, recipient and full display name. `relay::membership` then registers
the trusted device, and a sealed `Handoff` delivers the question key and devices.
The v2 path extends this ceremony without another owner root:

- Native `approval_link_prepare` allocates the pending recipient and returns the
  exact enrollment transcript plus a local prepared handle. The phone/Watch
  generates a separate Secure Enclave key and signs this transcript under the
  prefix `apassy.owner-approval.enrollment.v2` plus NUL. The transcript binds the
  original QR/route/qid, team, recipient relay key, legacy answer-key name/kind,
  suite, enrollment key UUID, full PQ key and initial epoch.
- `join_attach` / `watch_connect_start` take the prepared handle and raw ML-DSA
  proof. The full capsule travels in the bounded structured pairing payload; its
  digest is bound to `OwnerAction.approval_enrollment_digest` and the safety/AAD
  transcript. The legacy device name is preserved within 64 bytes. The Mac remains the
  confirming authority. Registry persistence and handoff must be committed only
  after this confirmation and verified proof of possession.
- `CoreVaultService.joinAttach` and `WatchCoreService.connectStart` use these APIs.
  They discard the new key on failure before final submission and retain it after
  uncertain submission, since confirmation may have succeeded. Neither changes
  a legacy keychain identity or silently falls back when hardware is unavailable.
- The iOS core caches the registered enrollment with its Questions keys, returns
  it in access-list and prepare projections, creates `Answer.v = 2` for enrolled
  Allow once, and calls the same registry `verify_access` as the Mac broker. A
  prepared answer snapshots the enrollment and rejects a changed registry before
  sending. The existing signature string carries the base64url APQ2 proof.
- Swift compares the listed and prepared enrollment before signing, loads the
  exact UUID/public key, and dispatches to the hardware-only v2 provider. Phone
  and Watch cancellation, deadlines and same-signature retry guards remain in
  their normal models. A missing key, failed hardware check or stripped enrollment
  cannot select the P-256 signer. Deny continues to use the core relay signer.

Schema/registry, owner-confirmation, handoff and stale-state rejection are separate
parts of this coordinated change; their acceptance requires the disposable end-to-end
pairing test. Phone run answers requiring `Choice::needs_owner_check` use purpose `question`:
Approve, ApproveAsDevelopment, ApproveAsProduction, ApproveOnce,
ApproveInProject, AllowProduction and development environment corrections.
Connect Allow uses `connect-allow`. Both bind the exact existing canonical answer
string and `time + 61` expiry, preserving the existing inclusive 60-second receiver
window. The native app still ends the signing/retry attempt at its existing earlier
deadline. The owner gate reads the live registry; Connect rechecks the enrollment
before applying the decision. Watch is refused for every run/Connect answer,
including denials, before selecting any signing algorithm.

Run/Connect denial and other non-authority actions continue to use the relay key;
they do not invoke the biometric signer. Feed removal of `never` or `always_ask`
rows requires an enrolled phone proof with purpose `feed-remove`; removing an
`only` row remains a relay-key operation. An iPhone Credential Save requires an enrolled
phone proof with purpose `credential-save`. Feed grants never admit remote Mac or Watch.
Credential Save also has the separately scoped Mac route below; Watch never grants it.
External website passkeys are unchanged.

The remote Mac run path uses a separate typed `AMR2` proof containing P-256 and
ML-DSA signatures. Both live owner-gate entry points invoke
`questions::mac_run_proof::verify_mac_run_live` outside the vault mutex. It snapshots
the current session, forces a fresh authenticated standalone login/readback, then
reacquires the mutex and rechecks the exact session and device mappings. It reloads
the updated protected authority, checks its restore barrier, and requires authorized
current sender and recipient writer identities. A protected but stale local roster
alone cannot grant; the private in-vault helper refuses Mac grants. Its distinct transcript binds the authority root/epoch, origin,
vault, team, sender and recipient identities, canonical run choice, question ID,
digest and timestamp. Unsupported or unenrolled Mac memberships fail closed.
The phone proof verifier never accepts a Mac proof. This route does not widen
Watch permissions or authorize Mac Connect, credential Save or feed actions.

The distinct Mac credential route uses `AMC2` and inner answer v3, never the `AMR2`
run proof. It reuses the same protected standalone authority and fresh-readback/session
checks, but its private typed transcript has domain
`apassy.owner.mac-credential-save.v2.mldsa65\0` and binds the exact credential answer,
including values, expiry and current sender/recipient mapping. Fresh local consent also
names the value digests and destination key. Its receiver revalidates the private fresh
result under the vault lock immediately before saving. Generic memberships fail closed;
see [credential request](relay-credential-request-v1.md#4-answer) for its wire contract.

Run/Connect keep the existing versioned answer plaintext and place the typed APQ2
proof in its signature field. A remote phone grant always requires the enrolled
registry and its required algorithm; removing the enrollment or APQ2 prefix, or
substituting a legacy proof, cannot downgrade it. Local
plaintext bounds are 16 KiB, accommodating a 3313-byte proof plus existing large
action fields while fitting the relay's existing 16,400-byte ciphertext ceiling.

## Executable interoperability check

On macOS 26+, the existing `companion-interop` executable accepts
`--owner-approval-v2-fixture`. This explicit test mode generates an in-memory
software CryptoKit key, signs synthetic bytes, verifies them in CryptoKit and
writes a bounded JSON fixture. It never uses the keychain, a vault or a live owner.

Feed that file to `cargo run --features vault --example owner-approval-v2-interop`.
The Rust executable compares the independently encoded transcript and verifies
the CryptoKit signature using AWS-LC, then checks altered account, epoch, role,
request bytes, expiry, truncation and classical-only refusal. Run builds through
`heavy-check` and use session-specific build directories; do not pipe two builds
into one queue lease. The Swift `OwnerApprovalV2Tests` are also software-only.

The phone/Watch model tests additionally exercise normal-path dispatch with explicit
mock v2 signers, missing/failing hardware and stripped prepared enrollment. Phone
Questions tests distinguish run and Connect domains and verify denial does not
use a biometric signer. Receiver fixtures reject valid classical proofs both with
and without enrollment, stripped trust/proofs, wrong epoch/question/domain, and
every Watch run approval; permitted denials remain positive. Historical wire
signature validation in a fixture establishes only historical cryptographic
validity, never a live authorization path. The bounded-envelope test includes a large existing action field. These
checks were added, not run by the implementation agent. Mock dispatch and software
crypto are not hardware evidence. The coordinated disposable pairing plus Allow
once test, exact-revision CI, and physical biometric/wrist checks remain required.
