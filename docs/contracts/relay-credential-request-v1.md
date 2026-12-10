# Relay credential-request contract v1

Date: 2026-12-01. Status: implemented for review; physical iPhone (Face ID) acceptance pending.
Decision: [ADR 0049](../adr/0049-credential-requests-everywhere.md).
Code: `src/questions/credential_request.rs` (the parts), `src/questions/credential_worker.rs`
(the asking Mac), `src/questions/worker.rs` (a Mac as a reader), `src/vault/request_fields.rs`
(the fields and the save), `ios/ApassyCore/src/core/credential_requests.rs` (the iPhone).
Vectors: `tests/fixtures/credential-request-v1/` (`generate.py` makes them).

An agent asks the owner to paste a credential with `apassy_ask_owner_for_credential`
([broker-v0](broker-v0.md) section 4c). The request waits on the Mac that runs the agent. This
contract carries it to the other devices of the vault and brings the values back. It is a new
**inner protocol** over the unchanged [relay questions v1](relay-questions-v1.md) carrier, built as
[relay-access-request-v1](relay-access-request-v1.md) is. It is not a run card, an access card, or
a feed part. MUST and MUST NOT are implementation requirements.

## 1. Carrier, trust, and versions

- The carrier is unchanged: questions sections 4–6 and 10–16 for sign-in, membership, the question
  key, ChaCha20-Poly1305, nonces, the outer bodies, the AAD, routing, long polls, errors, and
  retention. Enrolled PQ saves require the enlarged answer carrier described below.
- The outer `v` stays `1`. A card post has exactly `v,qid,to,expires_at,key_id,nonce,ciphertext`;
  an answer and a settle have `v,key_id,nonce,ciphertext`. No agent, credential name, field,
  project, choice, or value is in clear outer metadata.
- **Padding.** A sender pads each answer and settle plaintext with ASCII spaces after its JSON
  (whitespace that every JSON parser skips) to the next bucket: 1024, 2048, 4096, 8192, or
  16384 bytes (`padded`). A classical dismissal, settle, and short save share the smallest
  bucket; an enrolled PQ save needs a larger bucket for its proof. The relay sees the bucket
  and can distinguish some large proofs or values; padding does not hide the suite in every case. A reader takes trailing whitespace and nothing else after the JSON. The card is not
  padded: it holds no value.
- The AAD is the questions AAD: card `apassy-question-v1\0card\0<team>\0<qid>\0<key_id>\0member\0<expires_at>`,
  answer with the stamped relay device number of the answering device, settle as in questions.
- `to` is `member` only.
- Every plaintext names `protocol: "apassy-credential-request"`, `v: 1` (or `v: 2` for an
  enrolled iPhone save answer or `v: 3` for an eligible Mac save), and `part`
  (`card`, `answer`, `settle`). A reader checks these three before any other parser. A run or
  access parser never takes such a plaintext, and this parser takes no other: a card without this
  protocol goes to the run parser, and an unknown protocol, version, or part is refused.
- Every object refuses unknown, duplicate, and missing fields; every enum refuses unknown values.
  Canonical b64u without padding, lowercase hex, integers within `0..=2^53-1`, UTF-8 only.
- A change of fields, digest bytes, signature bytes, or meaning needs a new inner version and new
  domain tags, never a new outer `v`.
- An old app cannot parse the card. A Mac of 0.5.22 shows its usual "could not be read. Sync this
  vault or update Apassy." line; an iPhone of 0.5.22 shows its update state. Neither offers an
  action. The asking Mac keeps its own form in every case.
- The vault is the trust root. Keys come only from live `trusted_device` rows of the vault, never
  from a card. A device row counts only with an **exact** `relay_devices[team]` entry equal to the
  relay's `from_device_id` (a card) or stamped `device_id` (an answer).

## 2. The fields of a request

The agent names 1 to 8 fields (broker-v0 section 4c). Each has:

| Field | Rule |
| --- | --- |
| `name` | The label the owner sees, 1 to 31 bytes after control characters become spaces and runs of whitespace one space. Unique without regard to case. Not a one-time-password label. |
| `env_name` | Optional. `[A-Z_][A-Z0-9_]*`, at most 64 bytes, not reserved (`APASSY_*`, `LD_*`, `DYLD_*`, `__CF*` and the reserved names). Unique in the request. |
| `secret` | Boolean. At least one field is secret. A secret value has at least 4 bytes (`MIN_SECRET_BYTES`): a run masks each secret in its output and refuses a shorter one. The agent sets this flag, so it protects nothing by itself: a value that the detection knows as a credential (a provider, or a kind such as a key or a database URL) is stored secret whatever the flag, and a run masks every field value of 4 bytes or more in its output whatever the flag. Only a shorter value of a field that is not secret (a port) has no floor and shows as it is. |
| `kind` | `text`, `secret`, `url`, or `username`. Default: `secret` for a secret field, else `text`. `secret` needs `secret: true`. |

The list is canonical (`vault::request_fields::normalize_fields`); a card carries it in that form.
The asking Mac keeps the list of an open request in memory for the vault session. The first list of
an open request stays. After a restart the list is gone until the agent asks again; the Mac then
shows one paste field, as before fields, and publishes no card.

## 3. The card

The sealed plaintext is exactly:

```json
{"protocol":"apassy-credential-request","v":1,"part":"card","body":"<b64u exact body bytes>","digest":"<hex>","signature":"<b64u DER>"}
```

The decoded body (the vector `card-body.json`):

```json
{"vault_id":"d070dc14-a3ac-42c2-95aa-cc85d6d58900","team_id":"t_7k2m5q4x3c","qid":"sLGys7S1tre4ubq7vL2-vw",
 "key_id":"630dcd2966c43366","to":"member","request_id":"12",
 "asker":{"device":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","relay_device_id":2,"name":"Test Mac"},
 "vault_name":"Synthetic vault","agent":{"id":"4","name":"Test agent"},
 "name":"Synthetic OAuth client","purpose":"Sign in with the synthetic provider.",
 "where_to_get":"https://console.example.test/credentials","where_domain":"example.test","project":"synthetic",
 "fields":[{"name":"Client ID","env_name":"SYNTH_CLIENT_ID","secret":false,"kind":"text"},
           {"name":"Client secret","env_name":"SYNTH_CLIENT_SECRET","secret":true,"kind":"secret"},
           {"name":"Webhook secret","env_name":null,"secret":true,"kind":"secret"}],
 "created_at":1790000000,"expires_at":1790000540}
```

| Field | Rule |
| --- | --- |
| `vault_id` | The exact `sync_meta.vault_id` of the vault. The reader compares it with its own. |
| `team_id`, `qid`, `key_id`, `to`, `expires_at` | Equal to the outer record. `qid` is 16 random bytes in canonical b64u, never reused. |
| `request_id`, `agent.id` | Positive decimal strings, meaningful only on the asking Mac. |
| `asker` | The asking Mac's trusted UUID, its relay number in the team (not 0), and its name (at most 64 bytes). |
| `vault_name`, `agent.name`, `project` | Display text: at most 128, 1–64, and 256 bytes. The project is a label, never a path. |
| `name`, `purpose` | 1–128 and 1–500 bytes, as the vault stores the request. Agent text, shown as "The agent says". |
| `where_to_get`, `where_domain` | At most 500 bytes of plain text, never a link; its registrable domain or `null`. |
| `fields` | Section 2, canonical, 1 to 8. No value. |
| Times | `expires_at = created_at + 540`: within the relay's 600 seconds with room for clock skew. No renewal. |

Limits: body at most 10000 bytes, wrapper at most 14000. Readers MUST NOT parse and reserialize the
body to verify it.

```text
F(x) = u32_be(byte_length(x)) || x;  H = SHA-256;  U64 = u64 big-endian
D = H("apassy-credential-request-card-v1\0" || F(B))       B = decoded body bytes
digest = lowercase_hex(D)
card_signature_message = "apassy-credential-request-card-sign-v1\0" || D
```

The asking Mac signs with its relay key (its `sign_key`), ECDSA P-256 SHA-256, DER. A reader opens
the envelope, checks the protocol, version, and part, recomputes `D`, and tries the `sign_key` of
each live trusted **Mac** row whose `relay_devices[team]` equals the record's `from_device_id` (never
its own row). Then it parses the body strictly, checks every field above against the outer record and
its vault, and checks `created_at - 5 <= now < expires_at`. Any failure shows no form.

## 4. The answer

The sealed plaintext is exactly (the vector `save.json`, values synthetic):

```json
{"protocol":"apassy-credential-request","v":1,"part":"answer","qid":"…","request_id":"12",
 "asker":"<Mac UUID>","by":"<answering device UUID>","kind":"save","digest":"<card digest>",
 "item_name":"Synthetic OAuth client",
 "values":[{"name":"Client ID","value":"…"},{"name":"Client secret","value":"…"},{"name":"Webhook secret","value":"…"}],
 "values_digest":"<hex>","expires_at":1790000540,"time":1790000030,"signature":"<b64u DER>"}
```

- `kind` is `save` or `dismiss`. A save has one value for each field of the card, in its order, with
  the field's name; a dismissal has `values: []`. A value is 1 to 4096 bytes and not only whitespace;
  the value of a secret field has at least 4 bytes after trimming. Each device refuses a shorter
  secret in its form, before Face ID or the owner check, with "A secret needs at least 4
  characters."
- `item_name` equals the card's `name` in v1.
- The original data/metadata budget is unchanged: re-encoding the answer with a 96-character
  signature must fit 8192 bytes. The actual signature is at most 4515 b64u characters for a Mac (3386
  bytes maximum: `AMC2`, one DER-length byte, up to 72 DER bytes and a 3309-byte
  ML-DSA-65 signature); a phone proof is at most 4418 characters (3313 bytes). The padded plaintext ceiling is 16384
  bytes, and the relay ciphertext ceiling is 16400. The extra space cannot hold more values.
  A device checks the data budget before it asks for Face ID or Touch ID; too long: "paste it
  on the Mac".

```text
V = H("apassy-credential-request-values-v1\0" || u32_be(count) || for each value: F(name) || H(value))
values_digest = lowercase_hex(V)
answer_message = "apassy-credential-request-answer-v1\0"
    || F(vault_id) || F(team_id) || F(qid) || F(request_id) || F(asker) || F(by) || F(kind) || F(item_name)
    || D || V || U64(expires_at) || U64(time)
```

So the signature binds the request, the card digest, the item name, every field name, and the
digest of every value. Signing keys:

| Device | `save` | `dismiss` |
| --- | --- | --- |
| iPhone | active enrolled device only: hardware ML-DSA-65 owner proof after Face ID, as below; missing enrollment requires reconnecting | its relay `sign_key` |
| Another Mac | current independently owner-pinned standalone writer: fresh local consent and separate typed `AMC2` co-signature, as below; generic memberships fail closed | its relay `sign_key` |
| Apple Watch | never: the watch shows no credential request, and the Mac refuses a `watch` row | never |

For an explicitly enrolled iPhone, the answer has `v: 2`, and `signature` is canonical b64u
of the typed `APQ2` proof from [owner-approval-v2](owner-approval-v2.md). Its transcript has
role `phone`, purpose `credential-save`, the authenticated account/team/vault/device and epoch,
expiry `answer.expires_at`, and the complete `answer_message` above as its prepared message.
That inner canonical message stays unchanged; the PQ wrapper supplies its distinct domain.
Both iPhone submit and Mac apply select the suite from the live enrollment registry. A v1,
classical, stripped, wrong-epoch, wrong-route, or Watch proof cannot authorize an enrolled save.
The iPhone pins the enrollment and trusted rows at preparation, compares them again before
submission, and the Swift model compares the prepared enrollment with the authenticated list
projection before invoking the hardware provider. Missing hardware never falls back to P-256.
Unenrolled remote saves are refused before signing/sending with `owner_approval_required` and
an instruction to reconnect with owner approval. Classical historical save data remains
readable and independently verifiable but cannot grant live authority. All dismissals use v1;
v2 is invalid for a dismissal or a Mac save; v3 is invalid for a dismissal or an iPhone save.
Available save routes are an enrolled iPhone, an eligible independently enrolled Mac, or a
direct local fill on the asking Mac. Generic remote Mac memberships remain unsupported.

An eligible Mac answer has `v: 3` and canonical b64u `signature` containing `AMC2`, a
one-byte P-256 DER length, that DER signature over `answer_message`, and a 3309-byte
ML-DSA-65 signature by its existing protected standalone writer co-key. It introduces no
new root or arbitrary-byte signing API. Its typed transcript starts with
`apassy.owner.mac-credential-save.v2.mldsa65\0`, then u32be-length-prefixed origin, team,
authority root fingerprint, vault ID, sender UUID, sender P-256 key, sender ML-DSA key,
recipient UUID, recipient P-256 key, and the complete canonical `answer_message`; it ends
with u64be authority epoch, sender relay ID and recipient relay ID. Thus every value digest,
field/card binding, expiry and preparation time is covered. `AMR2` run and `APQ2` phone
proofs are refused, including signatures rewrapped under the credential marker.

The sender requires a fresh local Touch ID, passphrase or polkit `OwnerProof` naming the
card digest, exact value digests, expiry and target key in the current vault session. Both
sender and receiver obtain fresh authenticated standalone authority readback outside the
vault mutex, then recheck the session, exact origin/team/membership and device mappings
under the mutex. The protected authority must authorize both current writer identities;
restore barriers, revocation, key replacement or missing protected enrollment fail closed.
The receiver carries a private verified result into the final under-lock check before saving.
Local direct fill and non-authority dismissals do not need this remote proof.

`time` is set just before the signature. Freshness at the asking Mac:
`now-55 <= time <= now+5`, `created_at <= time < expires_at`, `now < expires_at`. The same signed
answer may be posted again until `min(time+50, expires_at)`. A device posts at most three times per
card (the relay's limit), and never prepares a new answer after a successful POST.

The values exist in clear only in the memory of the answering device and of the asking Mac. The
answer is sealed with the vault's question key; only the asking Mac reads the answers of its
question from the relay (questions section 10.6), and the relay deletes them 24 hours after the
question. Each device drops the values right after use: the prepared answer, the plaintext, and the
form are erased (`Zeroizing`; Swift strings are cleared but cannot be wiped reliably).

## 5. The asking Mac

- It publishes a card for an open request only while a call of the agent waits for it (at least 30
  more seconds), the request's field list is known, no run question waits to be published, and no
  other credential card of this Mac is unsettled. Else the request waits on this Mac only, with a
  reason in Decisions. A card that expires while the agent waits again gets a new incarnation (a new
  `qid` and created time). A card uses one of the relay's ten open questions of this device.
- It reads the answers in arrival order and applies the first that passes every check:
  1. the answer opens with the key that sealed the card and parses strictly;
  2. the sender is a live trusted row whose `relay_devices[team]` equals the stamped device number,
     whose UUID is the answer's `by`, and which is not this Mac;
  3. the row is an iPhone or a Mac (a `watch` row fails closed);
  4. the signature verifies with the key of section 4 for the kind and the device;
  5. `qid`, `request_id`, `asker`, `digest`, `item_name`, `expires_at`, the field names, and
     `values_digest` match the card the Mac published, and the time is fresh;
  6. the request is still open on this Mac.
- A save goes through `Vault::save_fields_for_request` with the card's fields: the same path as a
  paste on this Mac, so the agent's waiting call returns the item. A dismissal settles the request
  as dismissed. An answer to an answered or other card fails step 5 or 6: a replay never counts.
- Each answer that does not count gets an Activity line ("An answer from DEVICE to the request for
  "NAME" did not count: REASON."), also one sealed with another key, one too large, one that does
  not open, and one that does not parse. The relay can post any number of those: the first three
  of a card get a line each, then one line says that more came, and no more. Each answer that
  counts gets a line too. Operation `answer
  credential request`; DEVICE comes from the stamped relay number. No line, log, or question has a
  value.
- When the request ends on this Mac (answered here or remotely, dismissed, or the agent's operation
  cancelled), the Mac posts the signed settle while the card is still open on the relay. The relay
  expires the card on its own.
- A lock, a vault switch, or a restart drops every card of the session; nothing is persisted.

## 6. The settle

The sealed wrapper is the card's shape with `part: "settle"`. Its body (the vector `settle-body.json`):

```json
{"vault_id":"…","team_id":"…","qid":"…","request_id":"12","asker":"<Mac UUID>","digest":"<card digest>",
 "outcome":"saved","answered_by":"<device UUID>","device_name":"Test iPhone","device_kind":"iphone",
 "at":1790000031,"expires_at":1790000540}
```

`outcome` is `saved` or `dismissed`. `device_kind` is `mac` or `iphone`; an answer on the asking Mac
names that Mac. At most 512 body bytes and 1024 wrapper bytes: the device name is shortened to fit.
The sealed settle is padded to exactly 1024 bytes (section 1).

```text
S = H("apassy-credential-request-settle-v1\0" || F(settle_body_bytes))
settle_signature_message = "apassy-credential-request-settle-sign-v1\0" || S
```

The asking Mac signs it with its relay key. A reader verifies it with the asker's `sign_key` and the
card digest before it shows "Saved on DEVICE" or "Dismissed on DEVICE". Without a verified settle a
device shows "Sent. Waiting for MAC to confirm.", then "Not confirmed. Check on MAC." after 60
seconds or at the end of the card.

## 7. Notifications

The relay's push is unchanged: the fixed text, no `qid`, no type. A Mac that lists the card notifies
as for a remote run question, with the agent name only (the N2 rule of `src/desktop/notify.rs`): no
credential name, purpose, field, or value. A click opens Decisions and selects the request when it
still waits.

## 8. Evidence

- `tests/fixtures/credential-request-v1/`: exact card body and wrapper, the card digest, the save
  (iPhone answer key) and dismiss (iPhone relay key) answers with their signed bytes and values
  digests, the signed settle, and the unchanged outer AAD and ciphertexts of the padded answers
  and settle (1024 bytes each), made by `generate.py` (Python stdlib and OpenSSL, synthetic keys
  only, its own padding), independent of the Rust code.
- `src/questions/credential_request.rs` tests: the vectors, every body byte authenticated, strict
  JSON (duplicate, unknown, and missing fields; a wrong protocol, version, or part), no run or access
  parser takes the card, changed values or names, other context, choice, or sender, and the time
  edges.
- `tests/relay_questions.rs` (`credential_requests`): on the fake relay, a wrong key, another card's
  digest, a value changed after the signature, an Apple Watch, a removed iPhone, an answer posted by
  another device, and a time from the future each fail closed with an Activity line; a valid answer
  saves the item and the Mac settles; the old answer never counts for a new card; another Mac
  answers only after its owner check; no value in any log.
- `tests/agent_items.rs`, `tests/agent_run.rs`: the `fields` refusal, one and several fields,
  variable collisions, the catalog, a run that gets every field.
- Physical Face ID on a device remains to be done.
