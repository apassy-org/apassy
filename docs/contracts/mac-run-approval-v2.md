# Remote Mac run approval v2

This application proof authorizes a run answer. It is separate from TLS,
phone/Watch approval proofs, credential Save, sync heads and account/device-list
proofs. It does not create an approval identity or trust root.

## Eligible configuration

The Questions membership must use the exact origin, team, relay device number and
P-256 identity of an already enrolled standalone sync writer. Both answering and
requesting Macs must be live writers of the independently pinned registry. Their
current trusted-device UUID/key/team-number mappings must match those writers.
The local writer co-key is loaded from the protected device-local store; neither
an incoming answer nor a mutable vault row can provide an authority key.

Generic Questions memberships and separate Connect account identities do not
satisfy this condition. Those configurations require a separate owner-approved
identity enrollment design. Until then, grant on the requesting Mac or use an
enrolled iPhone. Non-grant answers retain their existing request-key signatures.
An official restore blocks the reused standalone authority until its existing
explicit reenrollment barrier is cleared.

## Owner confirmation and current authority

The fresh local owner action binds the question ID, Questions team, requesting
Mac UUID and P-256 identity, its displayed name, and the complete local run action.
A remote or companion proof cannot stand in for that local confirmation.
Preflight capability checks grant no authority. The signing path rechecks the
proof, vault epoch, sender identity and exact target after confirmation.

Before the ordinary sender signs and before the receiver accepts a queued grant,
it performs a new standalone challenge and co-signed sign-in over the configured
authenticated first-party transport. Cached bearer tokens do not qualify. The
existing standalone login verifies the challenge's authority head against the
independently pinned signed registry and persists extensions before continuing.
Failure to establish that readback holds the grant. Thus a remotely published
writer revocation is enforced before SQL device cleanup reaches the local vault.

Network I/O occurs outside the vault mutex. After readback the client checks the
vault epoch, membership origin/team/device number/key/pin/alternatives and both
snapshotted trusted-device rows again. It then verifies against the refreshed
registry. This is readback at the authorization operation, not a claim that a
local cached roster proves future revocations cannot occur.

## Transcript

The ML-DSA-65 transcript starts with the ASCII bytes
`apassy.owner.mac-run.v2.mldsa65` followed by NUL. Each following field is prefixed
by its unsigned 32-bit big-endian byte length:

1. Registry origin.
2. Questions team ID.
3. Independently pinned root SHA-256 text.
4. Vault UUID.
5. Answering Mac UUID.
6. Answering Mac P-256 public identity bytes.
7. Answering Mac raw ML-DSA-65 public key bytes.
8. Requesting Mac UUID.
9. Requesting Mac P-256 public identity bytes.
10. Existing canonical run-answer string (including sender, team, question ID,
    exact choice, run digest and answer time).

Append unsigned 64-bit big-endian registry epoch, answering relay device number,
and requesting relay device number, in that order. Each field is nonempty and
at most 65,536 bytes. Only authority-increasing run choices have this transcript.

## Proof and receipt

The answer signature field contains canonical base64url of:

- Four ASCII bytes `AMR2`.
- One unsigned byte giving the P-256 DER signature length (8–72 bytes).
- That P-256 signature over the existing canonical answer string.
- Exactly 3,309 bytes of ML-DSA-65 signature over the transcript above.

Both signatures must verify. No public key, root or algorithm negotiation is
accepted from the proof. Other proof prefixes, roles, targets, scopes or actions
are refused. Existing answer size bounds remain in force.

The receiver reconstructs the canonical answer from the live pending run and
chosen action. Its existing 60-second signature age/future bounds and replay
ordering remain enforced; current time is measured after authenticated readback.
The pending queue still decides whether the exact run can consume the answer.
