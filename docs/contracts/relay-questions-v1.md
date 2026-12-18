# Relay questions wire contract v1

Date: 2026-10-12. Gate 3 fixes (device removal, registration by the confirming Mac, answer ordering, a second Mac, an old relay, the relay limits of feat/questions 9851d33) 2026-10-12. Card v2 `kind = connect` (sections 7.4, 8.1, 12.7, 20.6) 2026-11-03. The Apple Watch answers run questions (sections 5.3, 9.4, 10.2 to 10.4, 13, 15, 17, 20.7, and 22; [ADR 0051](../adr/0051-watch-run-questions.md)) 2026-12-18: a contract for review, not implemented.
Status: implemented, for stage 5 of [ADR 0025](../adr/0025-low-friction-access.md) (§3d, §3e) and section A of the [stage 5 plan](../design/stage5-plan.md). The app side (stream N3: `src/questions/`, `src/vault/questions.rs`, `src/relay/membership.rs`, `src/companion/digest.rs`, `src/broker/approvals/owner_auth.rs`), the iPhone side (stream M3: `ios/ApassyCore`, contract [ios-core-v1](ios-core-v1.md)), and the relay side (stream R4: `apassy-relay`, `docs/SPEC.md` section 25) implement it. A change to this document changes every side, one pull request on each; a change to a tag, to the AAD, to the answer string, to the digest, or to a check bumps its version. The app implements the client itself and does not depend on the relay crate (FSL license): everything the app needs is in this document.

## 1. Purpose

A waiting run of the broker (ADR 0024, ADR 0025 §3) is a question for the owner. Today it shows on the Mac that asks and, on the local network, on a paired iPhone ([companion-v1](companion-v1.md)). This contract carries the question to **every device of the vault** through the relay, wakes the iPhones with a push notification without content, and brings the answers back:

- The relay routes opaque envelopes by role. It never reads a question or an answer: both are sealed with a key that only devices holding the vault have.
- The vault, not the relay, is the trust root for keys: an answer counts only when its signature verifies with a key from the `trusted_device` table of the vault.
- The asking Mac stays the only place where a decision takes effect. It reads the answers in order and applies the first valid one (section 12.3). The queue settles once.
- The Worker sends Apple push notifications with fixed text. Apple sees no question.

The local paths stay as they are: the card on the asking Mac and the local-network companion (contract companion-v1 with digest v1). Without the relay, notifications work on the Mac and on the local network only (ADR 0025 §3e).

## 2. Parts

| Part | Location | Stream |
| --- | --- | --- |
| The question key, `Vault::ensure_question_key` | `src/vault/questions.rs` | N3 |
| `trusted_device`, `relay_membership` (schema 19) | `src/vault/trusted_device.rs`, `schema19.rs` | F19 |
| The answer key of an iPhone in its device link | `src/questions/device_link.rs` | N3 |
| Envelope, card, answer, settle, the asker and answerer procedures, the waiter thread | `src/questions/` | N3 |
| Relay client for questions, membership per team with purposes | `src/relay/membership.rs`, `src/sync/relay_http.rs` (reused) | N3 |
| Question digest v2 | `src/companion/digest.rs` | N3 |
| `OwnerCheck::Remote`, `CheckMethod::Remote`, `OwnerAction::AnswerRemoteQuestion` | `src/broker/approvals/owner_auth.rs` | N3 |
| Tests against a fake relay | `tests/relay_questions.rs`, `tests/common/fake_relay.rs` | N3 |
| iPhone core calls `questions_list`, `questions_wait`, `question_open`, `question_answer`, `answer_key_register`, `push_token_set` | `ios/ApassyCore/src/core/questions.rs` | M3 |
| Swift `QuestionsView`, push registration, the Secure Enclave answer key | `ios/` | M3 |
| Relay endpoints, team schema 5, routing, limits, audit, the push trigger | `apassy-relay`: `src/server/questions.rs`, `src/server/push.rs`, `store.rs` | R4, SPEC section 25 |
| APNs sender | `apassy-relay`: `deploy/worker/src/apns.ts` | R4 |

## 3. Actors and words

| Word | Meaning |
| --- | --- |
| Asker | The Mac whose broker has the waiting run. It posts the question, reads the answers, applies one, and settles. |
| Answering device | Any other device in the routing set: another Mac with the vault, or an iPhone with the vault (ADR 0023). |
| Questions team | The ADR 0019 team that carries the questions of a vault: the relay sync team when the vault syncs through the relay, or a notifications-only team that never pushes a snapshot (plan A6). Its id is `team_id` below. |
| Routing set | The live devices that may read and answer a question (section 11). The relay computes it; the asker trusts it for nothing. |
| Question key | 32 random bytes in the vault, shared by every device that holds the vault (section 5.1). |
| `trusted_device` | A synced row of the vault per device: its uuid, kind, relay device id, `sign_key`, and for an iPhone `answer_key` (section 5.2). |
| Relay | `apassy-relay`. Stores sealed envelopes for at most 24 hours, routes them, counts, and triggers pushes. |
| Worker | The Cloudflare Worker in front of the relay. It sends APNs requests for the relay (section 14). |

## 4. Encodings

The encodings of [relay-sync-v1](relay-sync-v1.md) section 2 apply: b64u without padding (non-canonical text refused), lowercase hex, P-256 public keys in X9.63 form (65 bytes), ECDSA P-256 SHA-256 signatures in ASN.1 DER (at most 72 bytes, sent as b64u), Unix seconds, the relay JSON envelope `{"ok":true,"result":...}` / `{"ok":false,"error":{...}}`, `deny_unknown_fields` on every relay request body. In addition:

| Value | Form |
| --- | --- |
| `qid` | 16 random bytes from the asker's CSPRNG, b64u: exactly 22 characters of `A-Za-z0-9-_`. |
| `key_id` | `hex(SHA-256(question key)[0..8])`: exactly 16 lowercase hex characters. |
| `nonce` | 12 random bytes, b64u: exactly 16 characters. A new nonce for each envelope. |
| `ciphertext` | b64u of the ChaCha20-Poly1305 output: the sealed bytes followed by the 16-byte tag. |
| Device uuid | `trusted_device.uuid`: a random UUID, 36 lowercase characters `8-4-4-4-12`. |
| Relay device id | the relay's device number, a decimal JSON number (`"device_id": 2`), and decimal text in the AAD. |
| Run id, question id, item id | decimal strings in JSON (`"123456789012345"`), as in companion-v1. |
| Digest | 64 lowercase hex characters (section 8). |
| Text in a signed or hashed field | the exact UTF-8 bytes. No normalization. |

## 5. Keys

### 5.1 The question key

- `vault_secret` row `question-key-v1`: 32 bytes from the CSPRNG. The first Mac that turns "Send questions through the relay" on makes it (`Vault::ensure_question_key`) when the row is absent. Every device that holds the vault gets it through its sync (iCloud Drive or the relay snapshot); `vault_secret` merges last-writer-wins by `(updated_at, updated_by)`.
- `key_id` names the key on the wire. A device that has no key with the `key_id` of an envelope cannot read it: it shows "Sync this vault to read this question" and does not answer.
- **Rotation.** When the owner removes a device (Settings > Devices > "Remove…", or "Remove" in "Devices…" of relay sync, which also removes the trusted device with that device number in the sync team), the Mac that removes it writes a new key (`Vault::remove_trusted_device_and_rotate`), in the same vault transaction as the tombstone of the row: both commit or neither does. Questions already posted keep their `key_id`: the asker keeps the key of each open question in memory (a `Zeroizing` buffer) until the question settles or expires, so answers to it still open. A new question always uses the current key.
- Two Macs that make a key at the same time: last-writer-wins keeps one. A question sealed with the other key can be read only by devices that still hold it, and expires; the next question uses the kept key. No other action.
- The key never leaves the vault in clear, never goes to the relay, the Worker, or Apple, and is never logged.

### 5.2 Device keys (`trusted_device`, schema 19)

The relay's device list is never the source of an answer key. Who writes a row (plan A1, changed by Gate 3):

- **A Mac writes its own row**, and only after the owner check for `OwnerAction::EnableRelayQuestions` on that Mac (turning the questions on, creating a team, or joining one). The questions waiter never writes or rewrites a row.
- **The row of an iPhone is written by the Mac that confirms its device link**, during the owner check of the confirmation (`OwnerRequest::ConfirmQuestionsDevice`, or `ConfirmSyncDevice` in "Add a Device…" of relay sync), from the keys that the iPhone sent with the link (`register_linked_device`). The iPhone never writes its own row: `answer_key_register` only checks that the row holds its answer key. `POST /v1/devices/link` takes only `code`, `device_name`, and `public_key`, so the iPhone sends its answer key at the end of `device_name`: `<name> ~<b64u of the compressed P-256 point, 44 characters>`, with the name cut so that the whole is at most 64 bytes (`src/questions/device_link.rs`). The confirming Mac decompresses the point and shows the name without it. The proof of the confirmation names the whole `device_name`, so the owner check covers the answer key. A relay that changes the name gains nothing: an answer still needs the question key; the iPhone checks that its row holds its own answer key once the row reaches it (`answer_key_changed` otherwise).
- **The row of an Apple Watch** (kind `watch`, vault schema 24, [ADR 0039](../adr/0039-apple-watch-access-requests.md)) is written the same way, by the Mac that confirms its link. The watch sends its answer key after the marker ` ~W`: `<name> ~W<44 characters>`, so its name before the marker is at most 17 bytes (`watch_link_device_name`, `split_linked_device_name`). The confirming Mac writes kind `watch` only for this marker; the iPhone form ` ~` is unchanged, and the iPhone functions (`link_device_name`, `split_link_device_name`) never take a watch key. A name whose key after ` ~W` is not a point on the curve is the whole name, with no key. The confirmation says "Connect Apple Watch “<name>”" and what the watch can do before the owner check, so the kind is visible before Touch ID; the proof names the whole `device_name`, so it covers the kind. A Mac that does not know the marker keeps the whole name and writes no row, so the watch cannot allow through it. A relay that turns ` ~W` into ` ~` gets an `iphone` row with the watch's key: the watch then refuses a row of the wrong kind (`answer_key_changed`).
- **A removal is final.** A row with `deleted_at` set is not live, and its `sign_key` and `answer_key` never register again, under any UUID (`Vault::trusted_key_removed`; the vault answers `AlreadyExists`). A removed device says "This device was removed from questions" and asks nothing through the relay. The removed row keeps its device number of the questions team (`relay_devices`) until the relay revocation is confirmed; the confirmation (`Vault::confirm_relay_revocation`) writes a new version of the removed row, so it syncs and any owner Mac of the team can finish it (operations `questions.md`, "Remove…"). To answer again it needs a new relay key and a new confirmation: a Mac turns the questions on again (the owner check and a new membership key; a Mac whose key is its relay sync key joins relay sync again first), an iPhone makes a new answer key and a new `join_attach` confirmed on a Mac.
- A holder of the vault passphrase can still write rows directly into the vault: the same class of risk as holding the vault (section 18).

| Column | Mac | iPhone | Apple Watch (schema 24) |
| --- | --- | --- | --- |
| `uuid` | random, made once per device per vault | random, made by the confirming Mac | random, made by the confirming Mac |
| `name` | the name of the Mac | the name of the link without the key | the name of the link without the marker and the key |
| `kind` | `mac` | `iphone` | `watch` |
| `relay_devices` | a JSON object: the device number of the device in each relay team, by team ID (integrator decision 3); for the questions, its number in the questions team | same | same |
| `sign_key` | the public key of its relay device key (`relay_membership.key_pkcs8`, local) | the public key of its relay device key, the `public_key` of its link | the public key of its relay device key, the `public_key` of its link |
| `answer_key` | NULL | the public key of a Secure Enclave key with `.privateKeyUsage` + `.biometryCurrentSet`, no passcode fallback, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (as the companion approval key, companion-v1 section 5.2), from the name of its link | the public key of a Secure Enclave key with `.privateKeyUsage` + `.userPresence`, `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, one per questions team, from the name of its link after ` ~W` (ADR 0039 §3) |

A new Face ID enrollment makes the `answer_key` unusable: the iPhone makes a new one, and the owner removes the iPhone on a Mac and connects it again. The vault names its questions team in the `vault_secret` row `questions-team-v1` (the team ID), so a second Mac joins that team instead of making another one (section 12.6).

### 5.3 Which key signs which answer

| Answer kind (section 9.1) | iPhone signs with | Mac signs with | The asker's owner check |
| --- | --- | --- | --- |
| `approve_once`, `approve_in_project`, `allow_production`, `correct_environment` to `development` | `answer_key`, after Face ID for this answer | `sign_key`, after a local Touch ID for `OwnerAction::AnswerRemoteQuestion` on the answering Mac | `OwnerGate::authorize` with `OwnerCheck::Remote`: the gate verifies the signature with the key of this table (section 12.4). A signature by the other key of the device is invalid. |
| `deny`, `never_for_agent`, `always_ask_for_agent`, `disconnect`, `correct_environment` to `production` | `sign_key`, no Face ID | `sign_key`, no Touch ID | None: these answers take authority away (`ApprovalQueue::deny_stricter`, `mark_production`). The signature still must verify with `sign_key`, so the relay cannot make one. |

**An Apple Watch answers a run question only with answer v2** (section 22, [ADR 0051](../adr/0051-watch-run-questions.md)): `deny` signed with its `sign_key`, and `approve` (one run) signed with its `answer_key` under a signed `allow_once` policy of the asking Mac. A `watch` row is refused for every answer kind of this table (answer v1), signed with either of its keys, and for every feed action ([relay-feed-v1](relay-feed-v1.md)): the asker treats it as an unknown device for answer v1 (`verify_remote_answer`, `remote_key` gives no key). Fail closed: no v1 kind is accepted, also not one that takes authority away. A watch also answers access requests ([relay-access-request-v1](relay-access-request-v1.md) section 4, ADR 0039 §3). Until the code of section 22 lands, a watch answers access requests only.

Each `answer_key` signature uses a new `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0`. The prompt reason is `answer a question of agent "NAME"`, where NAME is the agent name with control characters and `"` removed, at most 40 characters. The Touch ID reason on a Mac is the reason of the matching local answer with ` on <asker name>` added.

### 5.4 Teams with approvers (V3)

A question goes `to: "approvers"` only for an item of a team collection (ADR 0025 §3e, plan A6). Such items reach a member's vault only with shared vaults (plan section B, stream V3). Until V3:

- the app sends every question with `to: "member"`,
- the relay implements the `approvers` routing (section 11) so that V3 needs no relay change,
- the asker counts an answer only from a device in its own `trusted_device` table.

With V3, the devices of other members get the question key as a `device_wrapped_key` row named `question-key-v1:<key_id>` (ECDH P-256 + HKDF-SHA256 + ChaCha20-Poly1305, the wrap of plan B), and their `trusted_device` rows come from the shared vault. Both are open (section 19).

## 6. The envelope

Every card, answer, and settle on the wire is sealed with **ChaCha20-Poly1305** (RFC 8439; `ring::aead::CHACHA20_POLY1305` in the app and in `apassy-core`; CryptoKit `ChaChaPoly` is equivalent) under the question key named by `key_id`, with a fresh 12-byte random nonce. A nonce is never reused under one key: with random nonces, a key may seal at most 2^32 envelopes, far above the limits of section 15.

### 6.1 AAD

The AAD is the ASCII bytes of these fields joined with one zero byte (0x00), with no zero byte at the start or the end:

```
card:   "apassy-question-v1" 0x00 "card"   0x00 <team id> 0x00 <qid> 0x00 <key_id> 0x00 <to> 0x00 <expires_at>
answer: "apassy-question-v1" 0x00 "answer" 0x00 <team id> 0x00 <qid> 0x00 <key_id> 0x00 <relay device id of the answering device>
settle: "apassy-question-v1" 0x00 "settle" 0x00 <team id> 0x00 <qid> 0x00 <key_id>
```

- `<to>` is `member` or `approvers`; `<expires_at>` and the device id are decimal without leading zeros. No field can hold a zero byte (their grammars exclude it).
- The part name (`card`, `answer`, `settle`) separates the three kinds: an envelope of one kind never opens as another.
- The card binds the routing bit and the expiry that the relay stores and returns in clear. A relay that changes either makes the card fail to open.
- The answer binds the relay device id that the relay stamps on it. The asker opens an answer with the stamped id; a relay that moves an answer to another device makes it fail to open.
- The plan (A2) had `"apassy-question-v1\0" || team_id || "\0" || qid`. This contract adds the part name, `key_id`, and the clear metadata above. The tag stays `apassy-question-v1`.

### 6.2 Opening

A device opens an envelope only with the key whose `key_id` equals the envelope's `key_id` and with the AAD built from the values that the relay returned with it. A failure to open is one result for every cause ("This question could not be read"); the device never tells the relay why.

### 6.3 Sizes

| Envelope | Plaintext | Ciphertext (plaintext + 16) |
| --- | --- | --- |
| Card | at most 32768 bytes | at most 32784 bytes |
| Answer | at most 8192 bytes | at most 8208 bytes |
| Settle | at most 1024 bytes | at most 1040 bytes |

The relay refuses a larger ciphertext with `413 payload_too_large`. The asker never cuts a card to fit: the digest covers the exact fields. A run whose card is over the limit, or over a count limit of section 7.2, is not posted; the question stays on this Mac, and the card says "This question is too long for your other devices. Answer it on this Mac."

## 7. The question card

### 7.1 Schema

The plaintext of a card is one JSON object, UTF-8, with exactly these fields. The answering device refuses a card with an unknown or missing field ("Update Apassy to read this question"): the card shows only what the digest covers.

```json
{
  "v": 1,
  "qid": "oKGio6SlpqeoqaqrrK2urw",
  "asker": {"device": "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", "name": "MacBook Pro"},
  "created_at": 1790000000,
  "run": {
    "id": "123456789012345",
    "agent": "claude-code",
    "command": ["npm", "run", "migrate"],
    "cwd": "/tmp/synthetic-shop",
    "env_names": ["DATABASE_URL", "API_TOKEN"],
    "purpose": "Apply the new migration.",
    "risk": "production credential: always asks the owner",
    "user_request": "Deploy the new schema to staging.",
    "request_source": "from the host hook",
    "agent_request": "Run the migration.",
    "remember": null
  },
  "question": {
    "id": "123456789012345",
    "item_ids": ["7", "9"],
    "items": [
      {"item_id": "7", "name": "Shop database", "production": true, "unconfirmed": false, "always_ask": false},
      {"item_id": "9", "name": "API token", "production": false, "unconfirmed": true, "always_ask": false}
    ],
    "project": {"key": "/tmp/synthetic-shop/.git", "label": "synthetic-shop"},
    "action": "deploy",
    "production": true,
    "why": "A production credential goes to a deploy.",
    "valid_answers": ["once", "production:deploy", "correct_environment", "never_for_agent", "always_ask_for_agent", "disconnect"]
  },
  "digest": "f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d"
}
```

| Field | Rule |
| --- | --- |
| `v` | `1`. |
| `qid` | equal to the `qid` of the relay record. |
| `asker.device` | the asker's `trusted_device.uuid`. |
| `asker.name` | the asker's `trusted_device.name`, 1 to 64 bytes. For the card only; not in the digest. |
| `created_at` | the asker's clock when it posts. |
| `run` | every field of `PendingRun` except `question`, with the names of companion-v1 `GET /v1/inbox`. `remember` is `null` or `{"pattern": text, "approvals": u32, "needed": u32}`. |
| `question.id` | `QuestionInfo.id`, equal to `run.id`. |
| `question.item_ids` | `QuestionInfo.item_ids`, in order. |
| `question.items` | `QuestionInfo.items`, in the order of `item_ids`, with the same ids. |
| `question.project` | `null` when the folder is too wide to be a project; else `{"key": Project.key, "label": Project.label}`. `Project.root` is not on the wire: the Mac derives it from `cwd` and `key`. |
| `question.action` | `ActionKind::as_str`: `read`, `change`, `deploy`, or `delete`. |
| `question.production`, `question.why` | as in `QuestionInfo`. |
| `question.valid_answers` | each `AnswerKind` as text: `once`, `in_project:<action>`, `production:<action>`, `never_for_agent`, `always_ask_for_agent`, `disconnect`, `correct_environment`. No duplicates. |
| `digest` | the question digest v2 of the run as it waits (section 8). |

### 7.2 Limits

At most 256 entries in `command`, 64 in `env_names`, 64 in `item_ids` (and as many in `items`), 16 in `valid_answers`. Texts have no other limit than the plaintext size of section 6.3. The asker checks before it posts (section 6.3); the answering device refuses a card over a limit.

### 7.3 What the answering device checks before it shows a card

In this order; the first failure shows "This question could not be read" and offers no answer:

1. The envelope opens (section 6.2).
2. The JSON parses with exactly the fields above, within the limits.
3. `v` is 1 and `qid` equals the relay's `qid`.
4. It computes the digest v2 from the card's fields itself and gets `digest`.
5. `asker.device` is a live `trusted_device` of its vault whose device number in the questions team (`relay_devices[team id]`), when set, equals the relay's `from_device_id`.
6. The relay's `expires_at` is in the future on its clock.

The card shows each text with control and format characters replaced by `?`, and long paths shortened, by the rules of `shown_path` (`src/broker/approvals.rs`). Only the display changes; the digest covers the exact bytes. The card offers only the answers of `valid_answers`, plus `deny` (section 9.1).

These checks are for a run card (card v1). A card with `"v": 2` and `"kind": "connect"` is a connect card: section 7.4 replaces checks 2 to 4 for it.

### 7.4 Card v2: a connect request

A remote agent that connects to a Mac with the MCP authorization flow (ADR 0037; plan `docs/design/implementation-plan-bouncer-section.md`, decision 4) makes a connect request on the node of that Mac. The Mac asks the iPhones of the vault about it with a **connect card**: card v2 with `kind = connect`. Run cards stay card v1, byte for byte (section 20.2): `QUESTION_CARD_VERSION` stays 1. The envelope (section 6), the AAD of a card, the routing (`to` is always `member`), the relay endpoints, and the limits of section 15 do not change: the relay cannot tell a connect card from a run card.

```json
{
  "v": 2,
  "kind": "connect",
  "qid": "oKGio6SlpqeoqaqrrK2urw",
  "asker": {"device": "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", "name": "Synthetic Mac mini"},
  "created_at": 1790000000,
  "connect": {
    "id": "cr_7Hq2xN",
    "client_name": "Grok Bot",
    "mac_name": "Synthetic Mac mini",
    "code": "482 913",
    "expires_at": 1790000300
  },
  "digest": "414fa0828bfabc762b01548be58bda38868fd5c216a63daf70839aea21a61bcc"
}
```

| Field | Rule |
| --- | --- |
| `v` | `2`. |
| `kind` | `connect`, the only kind of card v2. |
| `qid`, `asker`, `created_at` | as in card v1 (section 7.1). |
| `connect.id` | the connect request ID of the node: 1 to 64 bytes of `A-Za-z0-9-_`. |
| `connect.client_name` | the client name that the agent registered (the relay cleans it; "MCP client" without one): 1 to 64 bytes. |
| `connect.mac_name` | the Mac that the agent connects to, as the agent's browser page shows it: 1 to 64 bytes. |
| `connect.code` | the match code of the browser page: 1 to 16 bytes. |
| `connect.expires_at` | when the connect request ends on the node; the relay record's `expires_at` is the same time. |
| `connect.redirect_host` | since 0.5.16 (review 0.5.16), optional: the host of the redirect URI of the request, where the browser goes back with the code (lowercase, no port, an IPv6 address in brackets): 1 to 255 bytes of printable ASCII without a space. A Mac of 0.5.16 or later always sends it; a card of an older Mac has none. The iPhone shows "Returns to <host>", or "Returns to a program on a computer (localhost)" for `localhost`, a name under it, `127.0.0.0/8`, `[::1]`, or the unspecified address (`apassy::questions::envelope::connect_returns_to`). |
| `digest` | the connect digest of section 8.1. |

No text of `connect` holds a control character, a Unicode format character (category Cf), or a code point of the tag block U+E0000–E007F: one rule, `apassy::text::is_hidden_char`, on the Mac, on the iPhone, and for the client name of the connect page. There is no token, item, agent list, or owner name on a connect card. The asking Mac posts at most one connect card at a time (the relay keeps 10 open questions per asking device, section 15); another connect request stays on the Mac.

The answering device checks a connect card in this order; the first failure shows "This question could not be read":

1. The envelope opens (section 6.2).
2. The JSON parses with exactly the fields above (`connect.redirect_host` may be missing), `v` is 2, `kind` is `connect`, and the texts have the forms above. A reader before 0.5.16 refuses a card with `redirect_host` as "update": it could not say where the code goes back.
3. `qid` equals the relay's `qid`, and the connect digest of the card's fields is `digest`.
4. `asker.device` is a live `trusted_device` of kind `mac` whose device number in the questions team, when set, equals the relay's `from_device_id`.
5. The relay's `expires_at` is in the future.

**Who sees it.** An iPhone shows it in Requests: "<client_name> wants to connect", the Mac, the time left, the Code row, one warning line ("Allow only if this code is on the agent's page. The agent gets no credentials until you choose some."), and Deny / Allow. Another Mac of the vault does not list connect cards: the asking Mac has the request in Decisions itself. An Apple Watch never shows one.

**An old reader.** A reader of card v1 refuses `"v": 2` with "Update Apassy to read this question", for connect cards only: every run card is still card v1.

The unpublished run card v2 with `owner_prompt` in `src/questions/envelope.rs` is not part of this contract: a run card is card v1 until a later version of this section says otherwise.

## 8. The question digest v2

`question_digest_v2(run) = SHA-256(input)`, sent as 64 lowercase hex characters. It extends the companion digest v1 (`src/companion/digest.rs`, companion-v1 section 7): the same encoding of every `PendingRun` field with a new tag, then every `QuestionInfo` field. The v1 digest stays for the local-network companion and never changes.

Encoding primitives (as in v1):

- `u64(n)`: 8 bytes, big-endian. `u32(n)`: 4 bytes, big-endian. `flag(b)`: one byte, `0x00` or `0x01`.
- `text(s)`: `u64(byte length of s)` then the UTF-8 bytes of `s`.
- `list(v)`: `u64(count)` then `text` of each entry.

Input, in this exact order:

```
text("apassy-question-v2")
u64(run.id)
text(run.agent)
list(run.command)
text(run.cwd)
list(run.env_names)
text(run.purpose)
text(run.risk)
text(run.user_request)
text(run.request_source)
text(run.agent_request)
run.remember:  None -> 0x00
               Some -> 0x01 text(pattern) u32(approvals) u32(needed)
u64(question.id)
u64(count of question.item_ids) then u64(each item id)
question.project:  None -> 0x00
                   Some -> 0x01 text(project.key) text(project.label)
text(question.action)                -- "read" | "change" | "deploy" | "delete"
flag(question.production)
text(question.why)
u64(count of question.items) then for each item:
    u64(item_id) text(name) flag(production) flag(unconfirmed) flag(always_ask)
list(question.valid_answers)         -- the texts of section 7.1
```

The part up to `run.remember` is byte for byte the v1 input with the tag `apassy-question-v2` instead of `apassy-companion-run-v1`. The digest covers the bouncer text (`risk`, `why`) on purpose: the device signs what it showed. The remote digest is not used to join two calls of an agent; that stays `template_of` in the queue.

### 8.1 The connect digest

`connect_digest(card) = SHA-256(input)`, as 64 lowercase hex characters, with the primitives above:

```
text("apassy-connect-question-v1")
text(asker.device)
text(connect.id)
text(connect.client_name)
text(connect.mac_name)
text(connect.code)
u64(connect.expires_at)
text("redirect_host")          only when the card has connect.redirect_host
text(connect.redirect_host)    only when the card has connect.redirect_host
```

It covers what the iPhone shows, so the device signs what it showed. A card without `redirect_host` has the digest of 0.5.15; taking the host away or changing it changes the digest. `asker.name` and `created_at` are for the display only, as in card v1.

## 9. The answer

### 9.1 Answer kinds

| `kind` | Extra fields | Needs in `valid_answers` | Effect at the asker | Settles the question |
| --- | --- | --- | --- | --- |
| `approve_once` | none | `once` | `OwnerAction::ApproveRun(run)` | yes |
| `approve_in_project` | `action`, `project_key` | `in_project:<action>` | `OwnerAction::ApproveInProject { run, project, action }` | yes |
| `allow_production` | `action`, `project_key` | `production:<action>` | `OwnerAction::AllowProduction { run, project, action }` | yes |
| `correct_environment` | `item_id`, `environment` | `correct_environment`, and the item is in `question.items` with `unconfirmed: true` | `development`: `correct_environment` with a proof for `OwnerAction::ChangeItemRules { item_id }`; `production`: `mark_production(item_id)`, no check | no: the question still waits (section 12.5) |
| `deny` | none | always valid | `ApprovalQueue::deny` | yes |
| `never_for_agent` | none | `never_for_agent` | `deny_stricter(StricterAnswer::NeverForAgent)` | yes |
| `always_ask_for_agent` | none | `always_ask_for_agent` | `deny_stricter(StricterAnswer::AlwaysAskForAgent)` | yes |
| `disconnect` | none | `disconnect` | `deny_stricter(StricterAnswer::Disconnect)` | yes |
| `allow_connect` | none | a connect card (section 7.4) | the node allows the connect request (section 12.7) | yes |

On a connect card only `allow_connect` and `deny` are valid; on a run card `allow_connect` is not known. `deny` on a connect card denies the connect request.

`action` must equal `question.action`, `project_key` must equal `question.project.key` (a question without a project offers neither kind), `item_id` is a decimal string, `environment` is `development` or `production`. "Approve and remember" (a pattern, ADR 0010) is not a remote answer in v1.

### 9.2 Schema

The plaintext of an answer is one JSON object with `v`, `qid`, `by`, `kind`, the extra fields of its kind and no others, `digest`, `time`, and `signature`:

```json
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","by":"6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b","kind":"allow_production","action":"deploy","project_key":"/tmp/synthetic-shop/.git","digest":"f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d","time":1790000030,"signature":"<b64u DER>"}
```

| Field | Rule |
| --- | --- |
| `v` | `1` |
| `qid` | the question's `qid` |
| `by` | the answering device's `trusted_device.uuid` |
| `kind` | section 9.1 |
| `digest` | the card's `digest` (the device checked it, section 7.3) |
| `time` | the answering device's clock when it builds the answer, before the Face ID or Touch ID prompt |
| `signature` | section 9.3, by the key of section 5.3 |

### 9.3 The answer string

The signed text: seven lines joined with `\n` (0x0A), no trailing newline, no `\r`:

```
apassy-question-answer-v1
<by: device uuid>
<team id>
<qid>
<choice>
<digest>
<time>
```

`<choice>` is exactly one of:

```
approve_once
approve_in_project:<action>:<project_key>
allow_production:<action>:<project_key>
correct_environment:<environment>:<item_id>
deny
allow_connect
never_for_agent
always_ask_for_agent
disconnect
```

- `<project_key>` is the exact key and the last part of its line, so a `:` inside it is unambiguous. A key with a control character cannot be in an answer: the asker's question then offers neither `in_project` nor `production` remotely (the builder returns `None`, as `approve_string` does). No other field can hold a control character.
- The plan (A2) had `correct_environment:<env>`. A correction is for one item (`OwnerAction::ChangeItemRules { item_id }`), so the item id is signed too.
- The asker never parses this text: it rebuilds it from the action it is about to take, the team id of its membership, the `qid` it posted, the digest v2 of the run as it waits, and the answer's `by` and `time`, and verifies the signature over the rebuilt bytes (section 12.4).

### 9.4 Settle

The asker seals one settle when its question ends, whatever ended it:

```json
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","outcome":"approved","answered_by":"6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b","device_name":"Test iPhone","device_kind":"iphone","kind":"allow_production","at":1790000031}
```

| Field | Rule |
| --- | --- |
| `outcome` | `approved`, `denied`, `timed_out`, `invalidated` (the vault was locked or replaced, the broker stopped, or the same request came again after a credential of the question changed), or `replaced` (section 12.5) |
| `answered_by`, `device_name`, `device_kind` | the device whose answer settled it (`mac` or `iphone`; the asker itself for an answer on its own card or through the local-network companion, with `device_kind` of the device that answered there), or `null` for `timed_out`, `invalidated`, `replaced` |
| `kind` | the answer kind of section 9.1, or `null` |
| `at` | the asker's clock |
| `replaced_by` | only with `outcome: "replaced"`: the `qid` of the new question |

The other devices show "Answered on Test iPhone", "Expired", or the new question. Settle v1 is not signed: it is sealed with the question key, so only a device of the vault can make it, and it changes nothing but the display. A question posted with a card extension gets the signed settle v2 instead (section 22.7), and its readers confirm a result only from a verified settle v2.

## 10. Relay endpoints

### 10.1 Common rules

- Transport, headers, deadlines, and retries: relay-sync-v1 section 3. A `429` from the Worker holds every call to that relay, as there.
- Auth: `Authorization: Bearer apassy_acc_…`, the access token of a **live device** of the questions team (relay-sync-v1 section 5). The relay checks `Need::Member` and then requires `MemberAuth.device`; a member token gets `401 unauthenticated`.
- The team comes from the token. No endpoint takes a team id.
- Bodies: JSON, at most 64 KiB, `deny_unknown_fields`. `v` must be `1`.
- **Origins** ([node-pairing-v1](node-pairing-v1.md)). The relay's origin is a value of the membership, not a constant: the hosted relay, a self-hosted relay, or a node (`https://<Tailscale IPv4>:8444`, the relay inside the Mac app or `apassy serve`). Every endpoint, body, AAD, and digest of this contract is the same at each origin. A node origin is pinned: the device stores the pin with the membership and accepts only that certificate (node-pairing-v1 §4); it signs in with the node origin. On a node, push uses handles ([push-gateway-v1](push-gateway-v1.md) §10) instead of section 10.8.

### 10.2 Errors

| Status | Code | When |
| --- | --- | --- |
| 400 | `invalid_request` | Malformed JSON, an unknown field, `v` not 1 (`POST /v1/questions` on a relay with `card_ext_v`: `v` 1 or 2, section 22.2; a `card_ext` whose `key_id` differs or whose nonce equals the card's); a `qid`, `key_id`, `nonce`, or `ciphertext` out of its form; an empty ciphertext; `to` not `member` or `approvers`; `expires_at` not in `(now + 10, now + 600]` on the relay clock; an answer or settle whose `key_id` differs from the question's; `since`, `after`, or `wait` not a number, `wait` over 25; a push token, environment, or bundle id out of its form. |
| 401 | `unauthenticated` / `token_expired` | As relay-sync-v1 section 4. |
| 403 | `not_routed` | An answer from a device outside the routing set (section 11), or from the asking device itself. |
| 403 | `not_routed` | `POST /v1/questions` with `to: "approvers"`: refused by default until shared vaults (V3). The app always sends `to: "member"`. |
| 403 | `too_many_questions` | The team has `open_questions` (20) open questions, the asking device 10, or the asking member 15, or the team posted `questions_per_hour` (300) in the last hour. The message names the limit. Not `429`, so the app's other calls to the relay go on. The asker keeps the question on this Mac and says so. |
| 403 | `too_many_answers` | The device already posted 3 answers to this question, the question has 20 answers, or the team used its byte budget for answers. The answering device shows "The relay refused the answer: too many answers." |
| 404 | (any) | `POST /v1/questions` or `GET /v1/questions` on a relay that predates the questions. The app stops the question loops, asks again some minutes later, keeps each question on the asking Mac, and shows "The relay does not support questions yet — update the relay." in Settings > Devices and once in Activity. |
| 404 | `not_found` | An unknown `qid` in this team (also after the deletion, section 15); `GET …/answers` or `POST …/settle` by a device that is not the asker. The asker treats it as the end of the question. |
| 409 | `conflict` | `POST /v1/questions` with a `qid` that exists in the team. |
| 409 | `question_settled` | An answer to a settled question; a settle of a settled question with another envelope, or a repeated settle after the question left the list. The asker treats it as a normal end. |
| 409 | `question_expired` | An answer or a settle after `expires_at`. |
| 409 | `push_unavailable` | `PUT /v1/push/token` on a relay without push (section 14). |
| 413 | `payload_too_large` | A body over 64 KiB, or a ciphertext over section 6.3, or a `card_ext` ciphertext over 1040 bytes (section 22.2). |
| 503 | `busy` | As relay-sync-v1. `Retry-After: 2`. |

Which code wins on `POST /v1/questions/{qid}/answers`, in order: 400 (shape) → 413 → 401 → 404 → 403 `not_routed` → 409 `question_settled` / `question_expired` → 400 (`key_id`) → 403 `too_many_answers`.

### 10.3 `POST /v1/questions`

```json
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","to":"member","expires_at":1790000300,"key_id":"630dcd2966c43366","nonce":"AAECAwQFBgcICQoL","ciphertext":"<b64u>"}
```

Answer: `{"qid":"oKGio6SlpqeoqaqrrK2urw","seq":41,"created_at":1790000001,"expires_at":1790000300}`. The relay stores the question with the caller's device and member, gives it the next `seq` of the team, wakes the question long polls, and triggers a push to the routing set (section 14). A retry after a network error with the same body gets `409 conflict` when the first one landed; the asker then treats the question as posted.

The asker posts body `v: 2` only when the relay announced `card_ext_v` 1, the questions team has a live `watch` row, and the question has a policy (section 22.2): the same fields and `card_ext {key_id, nonce, ciphertext}`, the signed watch policy. Else it posts body v1. The answer is the same.

### 10.4 `GET /v1/questions?since=N&wait=S`

The questions whose routing set holds the caller, except its own, with `seq > since`, oldest `seq` first, at most 100 (with more, the device asks again with `since` = the last `seq`). `wait` 0 to 25: while there is none, hold the answer up to `wait` seconds. One question long poll per device; a second is answered at once, as with `wait=0`.

```json
{
  "seq": 42,
  "questions": [
    {"qid":"oKGio6SlpqeoqaqrrK2urw","seq":42,"to":"member","from_device_id":2,"from_device_name":"MacBook Pro",
     "key_id":"630dcd2966c43366","nonce":"AAECAwQFBgcICQoL","ciphertext":"<b64u>",
     "created_at":1790000001,"expires_at":1790000300,"state":"settled","settled_at":1790000031,
     "settle":{"key_id":"630dcd2966c43366","nonce":"ICEiIyQlJicoKSor","ciphertext":"<b64u>"}}
  ]
}
```

- `seq` (top level) is the team's current question sequence. A question gets a new `seq` when it is posted, settled, and expired, so a device that polls with its last `seq` sees each change once.
- `state` is `open`, `settled`, or `expired`. `settled_at` and `settle` are present only when settled.
- A relay with team schema 9 adds the top-level `card_ext_v: 1`, and the record field `card_ext {key_id, nonce, ciphertext}` for a question posted with one and not purged (section 22.2).
- A top-level `seq` below `since` (a relay restored from a backup) means: the device sets `since` to 0 and reads again.

### 10.5 `POST /v1/questions/{qid}/answers`

```json
{"v":1,"key_id":"630dcd2966c43366","nonce":"EBESExQVFhcYGRob","ciphertext":"<b64u>"}
```

Answer: `{"id":7,"at":1790000032}`. The relay stamps the caller's device id, member id, member role, and time, stores the answer, and wakes the asker's answer long poll. It does not read it, and does not settle the question.

### 10.6 `GET /v1/questions/{qid}/answers?after=N&wait=S`

The asker only. The answers with `id > after`, in `id` order (arrival order), and the state:

```json
{"state":"open","expires_at":1790000300,
 "answers":[{"id":7,"device_id":3,"member_id":1,"role":"owner","key_id":"630dcd2966c43366","nonce":"EBESExQVFhcYGRob","ciphertext":"<b64u>","at":1790000032}]}
```

`wait` 0 to 25: while there is no such answer and the question is open, hold up to `wait` seconds. One answer long poll per device.

### 10.7 `POST /v1/questions/{qid}/settle`

The asker only. Body `{"v":1,"key_id":"…","nonce":"…","ciphertext":"<b64u>"}`. Answer: `{"qid":"…","state":"settled","settled_at":1790000031}`. The same body again answers the same (a retry); another body after a settle is `409 question_settled`. After `expires_at`: `409 question_expired`; the devices show "Expired".

### 10.8 `PUT /v1/push/token`, `DELETE /v1/push/token`

`PUT` with `{"token":"<hex>","environment":"production","bundle_id":"com.wydrox.apassy.companion"}`: one token per device, replaced on each call, which also clears a failed mark. `token` is the APNs device token as lowercase hex, 32 to 200 characters; `environment` is `development` or `production` (the `aps-environment` of the build); `bundle_id` must equal the relay's push topic. Answer `{"device_id":3,"updated_at":1790000000}`. `DELETE` with no body removes the token of the caller's device; answer `{"device_id":3}`. With the notification preference enabled and iOS permission still allowed, the iPhone requests fresh registration at launch and sends `PUT` for its current/new APNs token to each open questions team. It sends `DELETE` when the owner turns notifications off or leaves the vault. Locked teams whose tokens cannot yet be removed remain visibly pending; the app unregisters from remote notifications immediately when the owner turns the preference off.

## 11. Routing

The routing set of a question is computed by the relay when it lists, accepts an answer, and pushes, from the live state at that moment:

- every live device (not revoked, member not revoked) of the **asking member**, except the asking device;
- when `to` is `approvers`, also every live device of every live member with the role `owner` or `manager`.

Other members' devices never see the question, its existence, or a push. The routing bit `to` is one bit in clear: the relay knows whether a question is about production for a team (accepted leak, plan A3). Until shared vaults (V3) the relay refuses `to: "approvers"` with `403 not_routed` by default, and the app always sends `to: "member"` (section 5.4).

## 12. The asker

### 12.1 Posting

When a run starts to wait and "Send questions through the relay" is on for the vault, the waiter thread of the questions membership (not the sync waiter) posts it:

1. Build the card, check section 6.3 and 7.2, and compute the digest v2.
2. `qid` = 16 random bytes; nonce = 12 random bytes; `expires_at` = the time the local question ends (`QUESTION_WAIT`, 300 s, after it started to wait).
3. `POST /v1/questions`. A failure that can pass (no network, `500`, `503`, a non-JSON answer) retries after 2, 4, 8, 16, 30, 30… seconds while the question waits. `403 too_many_questions` and `413` do not retry: the question stays local, and Activity says why. A `404` means a relay without the questions routes (section 10.2): the question stays local, and the loops wait some minutes (5 in the app) before they ask the relay again.
4. A call of the same agent that joins the waiting question (`QuestionRefusal::Superseded`) posts nothing new. The same request after a change of one of its credentials does not join: the old question ends as `invalidated` (its copy on the relay settles), and the new question is posted as a new one.

The local card shows at once; it does not wait for the relay.

### 12.2 Reading the answers

While the question waits, the asker long-polls `GET /v1/questions/{qid}/answers?after=<last id>&wait=25` and processes each answer in `id` order, once.

### 12.3 First valid answer wins

For each answer, in order, the asker checks; the first failure skips the answer with an Activity line ("An answer from <device> did not count: <reason>") and goes on to the next:

1. It opens with the question's key and the AAD with the stamped `device_id` (section 6.1).
2. The JSON has the fields of its kind, `v` is 1, `qid` is this question's.
3. `by` is a live `trusted_device`; its device number in the questions team (`relay_devices[team id]`), when set, equals the stamped `device_id`.
4. `kind` is valid for the question (section 9.1) and its extra fields match the question.
5. `digest` equals the digest v2 of the run **as it waits now**. Else the reason is "the request changed".
6. For `to: "approvers"`: an approving kind (`approve_once`, `approve_in_project`, `allow_production`) counts only with a stamped `role` of `owner` or `manager`.
7. The owner check of section 12.4 passes, for the approving kinds and `correct_environment` to `development`; for the other kinds, the `sign_key` signature verifies over the rebuilt answer string and `time` is in the window of 12.4.
7a. `time` is later than the `time` of every answer of the same device to this question that took effect: the asker keeps, per question, the answers that took effect (by device, `time`, and kind). A replayed or reordered answer of a device never applies twice ("it is not newer than an answer of this device that counted").
8. The queue takes it (`ApprovalQueue::approve` or `deny` / `deny_stricter`). A refusal (`NotWaiting`: an answer on this Mac or through the companion came first; `Changed`) ends the processing: the question is already settled locally.

The first answer that passes every check takes effect. Then the asker posts the settle (section 9.4) with the outcome. When the question ends any other way (a local answer, the timeout, a lock, the broker stopping), the asker posts the settle with that outcome, best effort, while it still has a token: a lock never waits for the network, and a question that gets no settle expires on the relay.

### 12.4 `OwnerCheck::Remote`

`OwnerGate::authorize(action, OwnerCheck::Remote { device_uuid, team_id, qid, time, signature })`, with `action` the `OwnerAction` of section 9.1 for the run as it waits. `CheckMethod::Remote` is recorded with the decision. The gate:

1. loads the live `trusted_device` with `device_uuid` from the vault in this session (else `RemoteRejected`);
2. checks `now - 60 <= time <= now + 60` on the Mac clock (`PROOF_LIFETIME`, and the 60 s future slack of the companion; else `RemoteStale`);
3. rebuilds the answer string from `device_uuid`, `team_id`, `qid`, the choice made from the action (its kind, action, project key; the item id and environment of a correction), the digest v2 of the run in the action (for a correction: of the run that waits for this `qid`), and `time` (a control character: `RemoteRejected`);
4. verifies the signature with `answer_key` for an `iphone` row (a NULL `answer_key` is `RemoteRejected`) or `sign_key` for a `mac` row;
5. checks the vault session before and after, as for Touch ID.

A remote check can make a proof only for `ApproveRun`, `ApproveInProject`, `AllowProduction`, and `ChangeItemRules` for a correction of an item of the waiting question. Any other action is `RemoteUnsupported`: a remote device can never reveal, grant, pair, connect an agent, or change a setting through the owner gate. The answer is counted as one owner interaction by the broker, as a local answer is (ADR 0025 §1).

The one exception is a connect card: an iPhone's Allow of a connect request is checked by the connect lane (section 12.7), not by the owner gate, and the node decides. It allows the remote agent to connect with no credentials; choosing credentials for it still needs the owner on the Mac.

### 12.5 A correction, and a changed question

`correct_environment` does not settle: the question still waits, and the device may answer again (at most 3 answers per device per question). A correction applies only when it is newer than the last change of the environment of the credential: after a correction through the relay, its `time` must be later than the `time` of the answer that made that change; after any other change (the newest declaration event of the credential is not the one of that correction), later than the change on the asker's clock. Else it is refused and logged ("the environment of the credential changed after this answer"). So "Development", "Production", and a replayed or late "Development" leave the credential production. When the waiting run changes after a correction or a new evaluation, so that its digest v2 differs from the posted card, the asker settles the old `qid` with `outcome: "replaced"` and `replaced_by`, and posts a new question with a new `qid` and the rest of the old expiry. The devices show the new one. The watch policy of a question with a card extension never replaces it: the policy is fixed at publication (section 22.3), and a policy that would differ at the answer only refuses an `approve` (section 22.6 step 6).

### 12.6 One questions team per vault

A vault has at most one questions team. A Mac that makes one names it in the vault (`vault_secret` `questions-team-v1`). A second Mac of a vault that syncs another way (iCloud Drive) never makes another: when the vault names a team, or live trusted devices have a device number in a team that this Mac is not in, "Send questions through the relay" joins that team. The owner pastes a device link made on a Mac in the team ("Add an iPhone or a Mac…"); the owner check on the joining Mac names the relay and the team of the link (`EnableRelayQuestions`); both Macs show the safety words; the Mac in the team confirms with its own owner check. The joining Mac then keeps a membership with the purpose `questions` and writes its own row.

### 12.7 A connect card

The asking Mac's connect lane (`src/questions/connect.rs`, its own thread of the questions worker) posts a connect card when the node hands it a connect request (`QuestionsWorker::post_connect`) while the questions are on and the vault is unlocked; without them the request stays on the Mac. `expires_at` is the connect request's end (300 s on the node). Posts retry as in section 12.1. The lane reads the answers with short polls and checks each answer in `id` order; the first failure skips it with an Activity line ("An answer from <device> did not count: <reason>", operation `connect through the relay`):

1. It opens with the question's key and the AAD with the stamped `device_id` (section 6.1).
2. It is an answer v1 to this `qid` with `kind` `allow_connect` or `deny` and no extra field.
3. `by` is a live `trusted_device` of kind `iphone` whose device number in the questions team, when set, equals the stamped `device_id`. A Mac and an Apple Watch never answer a connect card.
4. `digest` equals the connect digest of the posted card.
5. `now - 60 <= time <= now + 60` on the Mac clock.
6. The signature verifies over the answer string (section 9.3, `<choice>` `allow_connect` or `deny`): `allow_connect` with the row's `answer_key` (Face ID; a NULL `answer_key` refuses it), `deny` with its `sign_key`.

The first answer that passes goes to the node, once (`QuestionsWorker::set_on_connect_answer`); the lane reads no later answer of that card. When the node took it, the lane settles the question with `approved` or `denied`, the iPhone, and the kind. When the request no longer waits on the node (the owner answered on the Mac, it expired, it went), the lane settles at the end that the node reports (`QuestionsWorker::end_connect`), or as `invalidated` at the expiry. A connect request that ends on the Mac first settles with that end: `approved` or `denied` by the Mac, `timed_out` at the expiry, `invalidated` when the node dropped it. A replayed answer finds the question settled, or fails check 2, 4, or 5.

## 13. The answering device

1. **Find.** It long-polls `GET /v1/questions?since=<last seq>&wait=25` while it runs in the foreground (an iPhone), or always while the vault is unlocked (a Mac with the feature on). A push wakes the iPhone app only when the owner opens the notification; the app then reads the list.
2. **Show.** It opens and checks each open card (section 7.3), and shows it as on the asking Mac, with "Asked on <asker.name>". A Mac shows a remote question in Decisions next to its own, marked with the asking Mac. A settled or expired question leaves the list; the device shows "Answered on <device_name>" or "Expired" when it was open on the screen.
3. **Answer.** The owner selects an answer. The device sets `time`, builds the answer string, asks for Face ID (iPhone, `answer_key`) or Touch ID (Mac, `OwnerAction::AnswerRemoteQuestion`) for the approving kinds of section 5.3, signs, seals, and posts. An accepted post shows “Sent. Waiting for the Mac to confirm.” Until a readable settle arrives it is not Allowed or Denied. After 60 seconds or the question expiry, an unsettled answer shows “Not confirmed. The Mac may be offline. Check again for the result.” Timeout or absence is not proof of refusal; the asking Mac logs each refused answer in Activity with the device and the reason (section 12.3). An Apple Watch answers with answer v2 only (section 22): Deny, and Allow Once after a fresh wrist check when the signed policy is `allow_once`.
4. **Retries.** After a network error or a `500`/`503`, it posts the same answer again (a new nonce and envelope, the same signature) while `time` is less than 55 s old; after that it asks again. A `409 question_settled` or `question_expired` shows "Already answered" or "Expired", with the settle text when it has it. A `403 not_routed` shows "This device cannot answer this question".
5. The relay accepting an answer does not mean that it counted: only the settle says what happened.
6. **A connect card** (section 7.4): an iPhone offers Deny and Allow. Allow asks for Face ID for this answer and is signed with the answer key, as "Allow once" of a run; Deny is signed with the relay key. A Mac leaves connect cards out of its list; an Apple Watch never shows one.

## 14. Push

### 14.1 What Apple sees

The relay asks the Worker to send, for each new question, one push to each live token in the routing set. The payload is fixed and the same for every question and every vault:

```json
{"aps":{"alert":{"title":"Apassy","body":"A question is waiting"},"sound":"default","interruption-level":"time-sensitive"}}
```

APNs headers: `apns-push-type: alert`, `apns-priority: 10`, `apns-topic: <bundle id>`, `apns-expiration: <expires_at>` (an expired push is not delivered), `apns-collapse-id: apassy-question` (a constant: a new question replaces the visible notification, and the id tells Apple nothing). Apple sees the device token, the time, and the bundle id: who has Apassy and when a question arrives. It sees no qid, no agent, no item, no vault.

The relay side of the push (`POST /internal/push` on the Worker with the edge secret, the APNs token key as a Worker secret, the HTTP/2 spike and its fallback) is in the relay SPEC section 25.

### 14.2 The iPhone

- Entitlements: `aps-environment` (`development` in debug builds, `production` for TestFlight and the App Store), the `remote-notification` background mode, and the time-sensitive notifications capability (`com.apple.developer.usernotifications.time-sensitive`) for `interruption-level`.
- It asks for notification permission only when the owner enables Notifications. The saved preference is separate from effective iOS authorization and APNs/relay registration. Current status distinguishes checking, permission needed, denied, registering with Apple, waiting for an unlocked connected vault, registered, quiet delivery, and failure. Retry Registration and Open Settings are offered where applicable; returning from Settings refreshes the actual OS state. Registration never promises delivery through Focus or scheduled summaries. A refusal leaves foreground requests available.
- The notification shows only the fixed text. Opening it selects **Requests** and refreshes its list. With no question/vault identifier in the payload, the app cannot know which question it announced. It must not substitute the newest question, show a detail automatically, or start an unlock. Locked vault rows keep their explicit unlock actions; existing creation/edit drafts are preserved.
- Foreground alerts are quiet only while an active, unlocked Requests list fully covers all vault contexts. A detail, sheet, locked vault, or incomplete context does not replace the alert.
- Delivered alerts are reconciled after a successful complete refresh: only notification identifiers captured before that refresh may be removed, and only when all contexts were listed, no locked vault is hidden, and no waiting or unconfirmed question remains. Errors, unavailable sources, and missing settles are not empty or confirmed states. A newly delivered alert stays. The fixed APNs payload and collapse identifier above do not change.

## 15. Limits

| Limit | Value | Where |
| --- | --- | --- |
| Question lifetime | `expires_at` in `(now + 10, now + 600]`; the app uses 300 s | relay; app |
| Open questions | 20 per team (`open_questions`), 10 per asking device, 15 per asking member | relay: `403 too_many_questions` |
| Questions per hour | 300 per team (`questions_per_hour`) | relay: `403 too_many_questions` |
| Waiting questions per agent | 1 (ADR 0024, ADR 0025 §3) | app |
| Answers per device per question | 3 | relay: `403 too_many_answers` |
| Answers per question | 20, and a byte budget of the team for answers | relay: `403 too_many_answers` |
| Card / answer / settle ciphertext | 32784 / 8208 / 1040 bytes | relay: `413` |
| Card extension ciphertext | 1040 bytes, counted in `question_bytes` (section 22.9) | relay: `413` |
| Question long polls | 1 per device for the list, 1 per device for answers; `wait` 0 to 25 s | relay |
| Questions in one list answer | 100 | relay |
| Push tokens | 1 per device | relay |
| Retention | a question leaves the list 10 minutes after it ended (settled or expired); questions and answers are deleted 24 hours after `created_at` | relay |
| Proof window | `time` within 60 s of the asker's clock, both ways | app |

## 16. Expiry, replay, offline, and late answers

- **Expiry.** The relay marks a question `expired` at `expires_at` (its maintenance runs every 5 s) and refuses answers after it. The asker's own deadline is the same time; the queue times out the run.
- **Replay.** A `qid` is 128 random bits. Each answer signs the team, the `qid`, the choice, the digest, the device, and the time. The queue settles once; the relay refuses answers after a settle; a proof older than 60 s does not count. An answer replayed into another question, another team, or another run fails the signature; replayed into the same question it finds the queue settled.
- **The relay** can drop, delay, reorder, or duplicate envelopes, and can refuse to route. It cannot read a card or an answer, make an answer that counts, move an answer to another device, or change the routing bit or the expiry without the card failing to open. Drops and delays make questions wait on the asking Mac, where the local card always works.
- **Offline asker.** The local card and the local-network companion are unchanged. Posts retry within the 5 minutes (section 12.1). A question posted while the asker was online keeps its answers on the relay until it expires; the asker reads them when it is back, and an answer older than 60 s by then does not count.
- **Offline answering device.** It sees open questions at its next list. Pushes expire with the question.
- **Late answers.** After the settle or the expiry the relay answers `409`; the device shows "Already answered on <device>" or "Expired".
- **After the list.** 10 minutes after a question ended it leaves the list. Then the asker gets `answers: []` (or `404`) for it, and a repeated settle gets `409 question_settled`; both are normal end states, not failures.
- **Replay into the same question.** The relay can deliver an answer envelope again, or out of order. The asker applies the answers of a device in the order of their signed `time`, each once (section 12.3 step 7a), and an environment correction only when it is newer than the last change of the credential (section 12.5).
- **Lock.** A lock of the asker's vault ends the waiting runs (`invalidate_all`), drops the relay token, and stops the waiter. Its open questions expire on the relay. A lock of an answering Mac drops its questions view; an iPhone needs the vault unlocked to read the key.

## 17. Versioning

- `v` is `1` in every request body, run card, answer, and settle. The relay refuses another `v` in a request body with `400`; it never reads a card. A device that cannot read a card's `v` shows "Update Apassy to read this question".
- Card v2 has `kind`; its only kind is `connect` (section 7.4). Run cards stay card v1, so an old reader shows the update text for connect cards only. A connect answer is an answer v1 with the kind `allow_connect` or `deny`, and its settle is a settle v1: no new field.
- The tags `apassy-question-v1` (AAD), `apassy-question-answer-v1` (answer string), and `apassy-question-v2` (digest; v2 because it extends the companion digest v1) change with any change of their bytes. The vault secret name `question-key-v1` changes with the key's meaning.
- New optional fields in a relay result are ignored by the app. A new field in a card, answer, or settle is a new `v`.
- Section 22 adds `POST /v1/questions` body v2 (with `card_ext`), the relay capability `card_ext_v`, the extension v1 (tag `apassy-question-ext-v1`, signed policy tag `apassy-watch-run-policy-v1`), answer v2 for a watch (tag `apassy-question-answer-v2`), and settle v2 (tag `apassy-question-settle-v2`). Card v1, its AAD, the answer v1 string, and digest v2 do not change.
- The local-network companion keeps contract companion-v1 and digest v1.

## 18. What this does not protect

- **The vault is the trust root.** Any device that holds the vault holds the question key and can write `trusted_device` rows. Apassy itself writes the row of an iPhone only on the Mac that confirms its link, and the row of a Mac only after that Mac's owner check (section 5.2), but a holder of the vault passphrase can write rows directly: the same class of risk as holding the vault. A device removed from the questions but still holding a copy of the vault (for example through iCloud Drive) gets the next key by its sync, until it no longer syncs; its removed keys never register again, and the relay revocation (`DELETE /v1/devices/{id}`) stays pending and is retried until the relay confirms it (a `2xx`, or an owner Mac that no longer sees the device in `GET /v1/devices`; a `404` alone never counts), so after that it gets no question and no push. Until then the relay still lists the device and can still push to it. The relay has no call to clear the push token of another device; a token of a revoked device stays unused. Removing a device for good also needs it out of the vault's sync (remove the vault from it, or from iCloud Drive).
- **A Mac's `sign_key` is not biometric.** It is in the vault (local table) and usable while the vault is unlocked. The local Touch ID before a Mac signs an approving answer is enforced by the answering Mac's app, not by the key: malware on another Mac with the vault unlocked can sign an approval. An iPhone's `answer_key` needs Face ID in the Secure Enclave.
- **Metadata.** The relay and its operator see which devices of which team post and answer, when, how large the envelopes are, and the routing bit. Cloudflare sees the same. Apple sees which devices get a push and when.
- **Roles from the relay.** For `to: "approvers"`, the role that counts is the relay's stamp (section 12.3 step 6). A relay that lies can make a member's valid answer count as an approver's. With V3 the roles should come from the shared vault (section 19).
- **The relay can deny service**: drop questions, answers, or pushes. The asking Mac always keeps its local card.
- **Display text.** The card shows the agent's and the bouncer's text. A prompt injection in those fields reaches every device; it is shown as text, never as a link.

## 19. Open questions

1. **Approvers' keys and trust (V3).** Devices of other members need the question key (proposed: `device_wrapped_key`, section 5.4) and their `trusted_device` rows from the shared vault, and roles that do not come from the relay. Which P-256 key of the device takes the ECDH wrap (the relay device key is a signing key; the Secure Enclave separates signing and key agreement)?
2. **An approving answer for a production team item by the member.** This contract counts `approve_once` on a `to: "approvers"` question only from an owner or a manager (section 12.3 step 6). ADR 0025 §3e names only the production allowance.
3. **More than one questions team.** Resolved by integrator decision 3: `trusted_device.relay_devices` holds one device number per team, and a vault has one questions team (section 12.6). The original question: A vault whose devices are in two teams (sync and notifications) needs one id per team, or the rule "the questions team is the sync team when there is one".
4. **The notification after a settle.** There is no background-removal push in v1, so an inactive iPhone may retain an alert after another device answers. As of 2026-10-17, a successful foreground refresh conservatively reconciles delivered generic alerts under §14.2; it does not identify an alert with a particular question.
5. **Member lane capacity on the relay.** Question long polls, like sync long polls, run in the member lane of 32 requests of the whole relay (SPEC section 9). See SPEC section 25.
6. **The device uuid form.** Section 4 fixes a 36-character UUID for `trusted_device.uuid`; stream F19 must use it.

## 20. Test vectors

These values are synthetic. Every suite (the app, `apassy-core` for the iPhone, the relay for the AAD and sizes) uses them. They were computed with a throwaway Rust program on `ring` 0.17.14 (`ring::aead::CHACHA20_POLY1305`, `ring::digest`, `ring::signature`), the primitives the app uses, and checked independently with Python `cryptography` (`ChaCha20Poly1305`) and `hashlib`: both give the same digests and ciphertext.

| Name | Value |
| --- | --- |
| Question key (hex) | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `key_id` | `630dcd2966c43366` |
| Team id | `t_7k2m5q4x3c` |
| `qid` (bytes `a0` to `af`) | `oKGio6SlpqeoqaqrrK2urw` |
| `to`, `expires_at` | `member`, `1790000300` |
| Asker device uuid | `0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d` |
| Answering device uuid, relay device id | `6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b`, `3` |
| Card nonce (bytes `00` to `0b`) | `AAECAwQFBgcICQoL` |
| Answer nonce (bytes `10` to `1b`) | `EBESExQVFhcYGRob` |
| Settle nonce (bytes `20` to `2b`) | `ICEiIyQlJicoKSor` |
| Answer key, private (hex) | `bb684f0551ffd30d7040500bc8fa0d83efd5dbde18ea1e253f098b6ddfca5f1b` (the approval key of companion-v1 section 9) |
| Answer key, public (b64u) | `BAotqUNjRqTfgIY4YuJGS5yZV2N5Jat0I5dFMlv29IqSFmgkZk2dzWe-n2AcgOt933rMrBOrK054Bc7RwNTeyts` |

### 20.1 Digests

The run is the base run of the tests in `src/companion/digest.rs` (id `123456789012345`, agent `claude-code`, command `npm run migrate`, cwd `/tmp/synthetic-shop`, the same texts).

| Name | Value |
| --- | --- |
| Digest v1 of the base run, with its remember offer `npm run migrate`, 1, 3 | `f9eaafb74648d988f9d086cd06f21f1f5f9a2429fa30e23ffa3a9d167dab4245` |
| Digest v2 of the base run with `remember: None` and the question of section 7.1 (input 708 bytes) | `f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d` |
| Digest v2 of the base run, with its remember offer, and `QuestionInfo::default()` (`id` 0, no items, no project, `change`, not production, empty `why`, `["once"]`) | `0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274` |

The question of the second row: `id` `123456789012345`; `item_ids` `[7, 9]`; `project` `/tmp/synthetic-shop/.git`, `synthetic-shop`; `action` `deploy`; `production` true; `why` `A production credential goes to a deploy.`; items `7` `Shop database` (production), `9` `API token` (unconfirmed); `valid_answers` as in section 7.1.

### 20.2 The card

The card plaintext is exactly these 1138 bytes (one line, no newline at the end; SHA-256 `6b25b67d3570fe460fd30999abdd692269f46fd092f015846baafc2ba57c03dc`):

```
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","asker":{"device":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","name":"MacBook Pro"},"created_at":1790000000,"run":{"id":"123456789012345","agent":"claude-code","command":["npm","run","migrate"],"cwd":"/tmp/synthetic-shop","env_names":["DATABASE_URL","API_TOKEN"],"purpose":"Apply the new migration.","risk":"production credential: always asks the owner","user_request":"Deploy the new schema to staging.","request_source":"from the host hook","agent_request":"Run the migration.","remember":null},"question":{"id":"123456789012345","item_ids":["7","9"],"items":[{"item_id":"7","name":"Shop database","production":true,"unconfirmed":false,"always_ask":false},{"item_id":"9","name":"API token","production":false,"unconfirmed":true,"always_ask":false}],"project":{"key":"/tmp/synthetic-shop/.git","label":"synthetic-shop"},"action":"deploy","production":true,"why":"A production credential goes to a deploy.","valid_answers":["once","production:deploy","correct_environment","never_for_agent","always_ask_for_agent","disconnect"]},"digest":"f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d"}
```

Card AAD (text, `\0` is one zero byte): `apassy-question-v1\0card\0t_7k2m5q4x3c\0oKGio6SlpqeoqaqrrK2urw\0630dcd2966c43366\0member\01790000300`

Card AAD (hex):

```
6170617373792d7175657374696f6e2d7631006361726400745f376b326d357134783363006f4b47696f36536c7071656f71617172724b327572770036333064636432393636633433333636006d656d6265720031373930303030333030
```

Card ciphertext (hex, 1154 bytes; SHA-256 `23bff23dc75b1d95e9e20a69e3b2fd622377422a0f781c749f0abec68c843d4f`; the last 16 bytes are the tag `a64023ed808b856f3e612507ce64a66b`):

```
f2d97e2213268962c6ea5bd1a23f61288e19ddd10218ddc883f85ea404b2d477def55e84c43293f9445913aa47aef4011ae1df1d9e4d9aa13088bb30f57afde5185585a9d47201dda5242f91201fea95f7ea2202095b910c6c64933abc5f2e9d23bf0196d5e305b9d038b1d8cdfa97d09b007445a57f238a2a0c40ba1d60de32835cf28a9003ef5c79234f4a001e194fda53bd092906a87c08c39603972f950f0881b8d88c76a7d2bb5c4a3206d68a6eaa769c6874371b60bc7ac3f20852f132f5653ce00e906e71496a1f55ef281d6040f4e74e13618d7b344445c2897b08984e1e2692edc761c2e0d82732c668bbff8931df900e0fc3fd93f303b495df2d00e6ff74d60725dbf1e8f8a51c48b59fbab440e585539629fb5744514e5432f0097360125db91fad7922072ba7e46729661b4d8997ddb612f737c872a6020d0bde2233e7626b3de5f7808253ac3be6e0d31dc7aa6282180fbb043a20f46eb42b180b1a695f1c13360fb03ddfbb58c46063d173951a4982f4a0913f3339535b78f7854537a69637511d5e2c226e30d37f159a0ec897fc28d4a6ea749989f37b590cf7f6a30caf27de4e2802d14b1db0dc0de3db79e82ccd1e76f2572f82af25e365317e42bffd3e97a056e727352a699d6350e12f9ceb2b7ddb169decdad203236ff12350de3bab743232a4dd3f5685f47cc72981327ed03cc4323d575371249f8418739fe2eee8a3fc7ceda1da72d0a62d8a741b920ad04be913f15fae7d572703194d4cba17f66443a28362038e58c0dff69e4307fbb11072f42b14735d691cf1ff6c91e24f9f65d451fabe07796ea5299e93c7586b6e3280d03d436c14146585f0b9e3218f4a52c29ed0798582b55c22aa91d40bd1ec73bfc38c2bd3407fd7c8ccc8e0e4575223d1eccdb3c4f760df7b7122667449f39c38c89422c0dc468bf2a0665307af7d388d734d4656b83983446820fedce1131846d821fe09ca81baaa8a80aae9c92d925bf07de3974e62c60d4ad08adc9b7d4a1f700915d1ea0b967ea64c84bc4780add5347e5153825db90afa9c02f3cbaaa126dbc3fb97c2ba8ed92c4cc0d241e23d6fc59b78b4d59e36d0882f110acdbdb75e026c9df55fc80577c8726e7e012d391ede22c42ce32ba5878926adf56d7cab49b150a201d9fa07f545dd5152181821c7e17100ff04cb5f46b3d3e7a7b675e9c4c6d63198562b627b8392a4ec03ca59e2f19396cd8817eb18109903c1fb0afd39b6c4462405490fcf931f1053ecf73483e7b28c3ac615f63f4fab000a6259259a98d219dde6c4e8715c1e14eebd130f6e1f22ee269ef7f6c1acac47d244597baeb538b9e97c83438bb4f1eca9a36ebef614c3b6cd86f4b4868b9a6c81d78d3dce172a591b5bba86b4245b79040a3cb37079e995f5e8b83b1113c1bca6576f113d645d1136accc2bff64bada12aad3eb950834f63caa3fff01c55952edd9ac6f374f86eded6cc93825c114418705f39324695c99b3d7e9914484015fd789ccc85359d662fdddf55cc373592d345335c277af91b1f2bb758f652496ca22d87b75118bb17eafb0885e9759633a2cb69ccaa58a3890a212cabd334cb8a64023ed808b856f3e612507ce64a66b
```

### 20.3 The answer

`allow_production` for `deploy` in `/tmp/synthetic-shop/.git` by the answering device at `time` `1790000030`. The answer string (the bytes between the fences, `\n` between the lines, none at the end; SHA-256 `92988898270a1b99cbe4550c67ba69f8a5d3c872bc9f9b41341cb19d2eaab270`):

```
apassy-question-answer-v1
6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b
t_7k2m5q4x3c
oKGio6SlpqeoqaqrrK2urw
allow_production:deploy:/tmp/synthetic-shop/.git
f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d
1790000030
```

Signature by the answer key (b64u DER; it must verify with the public key above): `MEQCIGMC9y1cqvAp-20KSFEKld0OxGzAAChwzuk1koc-mdXRAiAU9SNPzZkCVoP16J25cR9fHwzNI7JcENt9p-SIAsvETA`

The answer plaintext (370 bytes, one line):

```
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","by":"6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b","kind":"allow_production","action":"deploy","project_key":"/tmp/synthetic-shop/.git","digest":"f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d","time":1790000030,"signature":"MEQCIGMC9y1cqvAp-20KSFEKld0OxGzAAChwzuk1koc-mdXRAiAU9SNPzZkCVoP16J25cR9fHwzNI7JcENt9p-SIAsvETA"}
```

Answer AAD (hex; text `apassy-question-v1\0answer\0t_7k2m5q4x3c\0oKGio6SlpqeoqaqrrK2urw\0630dcd2966c43366\03`):

```
6170617373792d7175657374696f6e2d763100616e7377657200745f376b326d357134783363006f4b47696f36536c7071656f71617172724b3275727700363330646364323936366334333336360033
```

Answer ciphertext (hex, 386 bytes):

```
25e833253c28ea4b6aaf5741e389da3e3d0f9a1fd7aea605e7fcc66c9dced1adcefff20efba899be0cb7c1ceb3cb32bf206d626c9953465defbab3b89e8d1ff8327cf7ec21c7ec2787484140c0b291f117db2557de3967a5f61be0d5bcf26128d2d20e2eda7de6910266abba48c80fb399588f148fb234ca61707674c2ca04549304e6b80a7a418b40b0a3e798143e954cf74dafda3441b8e0a99ded218ce4f533dcfdffac93b4114b8dd6b5a4bffeb094da742ad1e5e6a8821c796b3c594c23683028ef1c55d1b464cce313780013a5fecc377db92cc3bfcd5469686e75b04a01e226f674b06b3e519ad72f975b5aee88e3e4a8c5e8d3edca1a4b57c3d1627e17b8a7630579bf1b458e7660749530e2b713d036f4b7b363d0935a5b115481975d54a9351cda0cba86e3d202a94a984f4dd2bedf7d690c38ed4a3c058e95c8456e92c408d061d0062ede9e7299e4a0e157b9fc13d09fd25e76bfa0b456b99d17885a8f5d6583b02cbe06327ca1eb93ab08de920c3f69fd1aa8d635952bfa3b561c30
```

### 20.4 The settle

The settle plaintext (205 bytes, one line):

```
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","outcome":"approved","answered_by":"6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b","device_name":"Test iPhone","device_kind":"iphone","kind":"allow_production","at":1790000031}
```

Settle AAD (hex; text `apassy-question-v1\0settle\0t_7k2m5q4x3c\0oKGio6SlpqeoqaqrrK2urw\0630dcd2966c43366`):

```
6170617373792d7175657374696f6e2d763100736574746c6500745f376b326d357134783363006f4b47696f36536c7071656f71617172724b327572770036333064636432393636633433333636
```

Settle ciphertext (hex, 221 bytes):

```
08c5fe5e2bded018eaacc9ea731de0f33c0711044305ef3ce38e4cc5cdc9a95931c2f021ee37f50891bb8e780d94417ae76d1515fc3c76f7ca24e0c3472df717faea79cbe8b60ad589fe1467835b1e42cf7dad045cca0dc97bf303a57429ee4bc00a4175fd49e86be86a99b517e0fba583d6af00b7fc7d6a983f524c793c91a2f1a27695d2a61fb5a3dfb82ba1b0cc87f5cb65f8b240c5048e9db9946699d9cf33b2e300c919917c85e02c39b7da8a4cbd1d46065030eb6a8df582bea0f277bfec618de93fe7d74fd233a2f8646fb5f066a9390178f5251b3cc003cfec
```

### 20.5 What the suites must show

- The key gives `key_id`; the base run gives the three digests; the card's `digest` equals the second.
- Each plaintext seals to its ciphertext with its key, nonce, and AAD, and each ciphertext opens to its plaintext.
- The card does not open with `approvers` instead of `member`, with another `expires_at`, `qid`, team id, or `key_id`, or with the part `answer`. The answer does not open with the device id `2`. The settle does not open as a card.
- The answer signature verifies over the answer string and fails after one changed character of it, and with the companion request key. ECDSA signatures are randomized: a new signature of the same string differs and still verifies.
- The asker accepts the answer for the question of section 7.1 with the clock at `1790000030` to `1790000090`, and refuses it at `1790000091` (stale), with another digest (`changed`), with the choice `approve_in_project:deploy:/tmp/synthetic-shop/.git` (not in `valid_answers`), and from a `trusted_device` row whose `answer_key` is another key.
- Every field of `QuestionInfo` changes the digest v2 (as `every_field_changes_the_digest` for v1), and moving text between `why` and an item name, or between two items, changes it.

### 20.6 The connect card

The connect digest (section 8.1) of the card of section 7.4 (asker `0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d`, id `cr_7Hq2xN`, `Grok Bot`, `Synthetic Mac mini`, code `482 913`, `expires_at` `1790000300`; input 160 bytes): `414fa0828bfabc762b01548be58bda38868fd5c216a63daf70839aea21a61bcc`.

The card plaintext is exactly these 368 bytes (one line; SHA-256 `1b026c3c4364bde88e782ce33c409d5c541fbc5e5fe00d26e2ba639dc3c564a4`):

```
{"v":2,"kind":"connect","qid":"oKGio6SlpqeoqaqrrK2urw","asker":{"device":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","name":"Synthetic Mac mini"},"created_at":1790000000,"connect":{"id":"cr_7Hq2xN","client_name":"Grok Bot","mac_name":"Synthetic Mac mini","code":"482 913","expires_at":1790000300},"digest":"414fa0828bfabc762b01548be58bda38868fd5c216a63daf70839aea21a61bcc"}
```

The Allow of the answering device of section 20 at `time` `1790000030` signs this answer string (188 bytes; SHA-256 `a6755a68599b6123e763c54368ac45de0930e8b5f48629ad190b9387682879c9`):

```
apassy-question-answer-v1
6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b
t_7k2m5q4x3c
oKGio6SlpqeoqaqrrK2urw
allow_connect
414fa0828bfabc762b01548be58bda38868fd5c216a63daf70839aea21a61bcc
1790000030
```

The same card with `"redirect_host":"grok.example"` after `expires_at` (since 0.5.16; input 201 bytes) has the connect digest `920e1b31aac3c46fc4bb12a5e3f79d391663c7fa878a3dbbba328de9040b3d12`, and its plaintext is exactly 399 bytes (SHA-256 `0d8c17b5362a06c9147ab131b073af120b31940e660e0e1975a8a8a4f3757e73`):

```
{"v":2,"kind":"connect","qid":"oKGio6SlpqeoqaqrrK2urw","asker":{"device":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","name":"Synthetic Mac mini"},"created_at":1790000000,"connect":{"id":"cr_7Hq2xN","client_name":"Grok Bot","mac_name":"Synthetic Mac mini","code":"482 913","expires_at":1790000300,"redirect_host":"grok.example"},"digest":"920e1b31aac3c46fc4bb12a5e3f79d391663c7fa878a3dbbba328de9040b3d12"}
```

The suites show: the Mac's card and the iPhone's parser agree on the digest and the bytes, with and without `redirect_host`; a card v1 reader refuses the connect card as "update"; an Allow signed with the relay key, a stale or moved answer, a run kind, and an answer of a Mac or an Apple Watch do not count; run cards are still the bytes of section 20.2.

### 20.7 The Apple Watch: extension, answer v2, settle v2 (section 22)

Computed on 2026-12-18 with a throwaway Python 3 standard-library program (`struct`, `hashlib`), not committed. These are the exact byte strings of section 22; the signature vectors (and the sealed extension, answer, and settle) come with the code pull request, computed with `ring` and checked as in section 20.

Inputs: the team, `qid`, `key_id`, `to`, `expires_at`, and asker of section 20; the watch `by` `9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d`. Policy A uses the third digest of section 20.1 (`QuestionInfo::default()`: `change`, no item, `["once"]`, so `allow_once`), `action_known` false, flags `["secret_output"]`. Policy B uses the digest of section 7.1 (an unconfirmed item and `correct_environment`, so `deny_only`), `action_known` true, no flag.

| Name | Value |
| --- | --- |
| Digest A | `0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274` |
| Digest B | `f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d` |
| `policy_hash` A | `af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad` |
| `policy_hash` B | `aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf` |

`ext_aad` (103 bytes; SHA-256 `e1635986c4d7471f051cf00ff36f011bf53b13d3d12a42f736c1c5134988e664`):

```
6170617373792d7175657374696f6e2d6578742d7631000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b327572770000001036333064636432393636633433333636000000066d656d626572000000006ab13cac
```

`policy_message` A (215 bytes; SHA-256 = `policy_hash` A):

```
6170617373792d77617463682d72756e2d706f6c6963792d7631000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b327572770000001036333064636432393636633433333636000000066d656d6265720000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274000000006ab13cac0000000a616c6c6f775f6f6e636500000000010000000d7365637265745f6f7574707574
```

`policy_message` B (197 bytes; SHA-256 = `policy_hash` B):

```
6170617373792d77617463682d72756e2d706f6c6963792d7631000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b327572770000001036333064636432393636633433333636000000066d656d6265720000002430623765356333612d396431662d346132622d386336642d346530663161326233633464f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d000000006ab13cac0000000964656e795f6f6e6c790100000000
```

`answer_message`, `approve` under policy A at `time` `1790000030` (273 bytes; SHA-256 `854f412b8d9ef95cef91130b6a760e6953049c7c0c6b9b2c3f4a6a888b84e3c1`):

```
6170617373792d7175657374696f6e2d616e737765722d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640000002439613862376336642d356534662d346133622d396332642d31653066396138623763366400000007617070726f76650807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf2740000000a616c6c6f775f6f6e6365af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad000000006ab13cac000000006ab13b9e
```

`answer_message`, `deny` under policy B at `time` `1790000030` (269 bytes; SHA-256 `240f29fff2217e60158450757a74bffff8c45ca400b90e2c3d2ea79d95568d55`):

```
6170617373792d7175657374696f6e2d616e737765722d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640000002439613862376336642d356534662d346133622d396332642d3165306639613862376336640000000464656e79f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d0000000964656e795f6f6e6c79aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf000000006ab13cac000000006ab13b9e
```

`settle_message`, policy A, `approved` by the watch (`Test Watch`, `watch`, `approve`) at `1790000031`, `replaced_by` null (300 bytes; SHA-256 `fe6d6a54a642ce67fa5d072f6f9b662b58a8ecdba5ad0d080521685e45c70fdb`):

```
6170617373792d7175657374696f6e2d736574746c652d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf27401af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad000000006ab13cac00000008617070726f766564010000002439613862376336642d356534662d346133622d396332642d316530663961386237633664010000000a54657374205761746368010000000577617463680100000007617070726f7665000000006ab13b9f00
```

`settle_message`, policy B, `timed_out` at `1790000300`, every device field and `kind` null (227 bytes; SHA-256 `860640a144afae00f4207877bde3fc49ab93238b68cb380c35f3ac4f8d1e92dd`):

```
6170617373792d7175657374696f6e2d736574746c652d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d346530663161326233633464f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d01aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf000000006ab13cac0000000974696d65645f6f757400000000000000006ab13cac00
```

`settle_message` with the reserved `policy_hash` null (section 22.7: no sender uses it in this version; the vector fixes the encoding of `P`), digest B, `denied` by the answering iPhone of section 20 (`Test iPhone`, `iphone`, `deny`) at `1790000031` (265 bytes; SHA-256 `78a25b06eafbd653908d581bc6c592576422f7ae81f50d349f5d42111e432f8e`):

```
6170617373792d7175657374696f6e2d736574746c652d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d346530663161326233633464f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d00000000006ab13cac0000000664656e696564010000002436663163306532612d336234642d346535662d386139622d306331643265336634613562010000000b54657374206950686f6e6501000000066970686f6e65010000000464656e79000000006ab13b9f00
```

The suites show, with the code: the Mac and the watch core build these bytes from the inputs; the predicate of section 22.4 gives A `allow_once` and B `deny_only`; one changed flag, `action_known`, or `watch_policy` changes `policy_hash`; an `approve` under policy B, an `approve` signed with `sign_key`, an answer v1 from a `watch` row, an answer v2 from an `iphone` row, a stale `time`, another `policy_hash`, and a mapping of `by` to another device do not count; a settle v2 whose signature, digest, or `policy_hash` differs, and a settle v2 with `policy_hash` null on a record with an extension, are not confirmed; a settle v2 with a non-null `policy_hash` on a record listed without an extension is confirmed when its signature, `qid`, digest, and `expires_at` verify; a mail question has `real_recipient` in its policy flags; an extension that fails a check shows the run with Open on iPhone only; the asker posts body v1 when the team has no live `watch` row, when the latest list has no `card_ext_v`, and when the flags do not fit; a joined call does not change the published policy.

## Integrator decisions on the open questions (2026-10-12)

1. **Team approvers.** Until shared vaults (V3) give approvers the question key, their device entries and roles, every question goes to the asking member's own devices only. A production question about a team item cannot be answered remotely until then; it waits on the asking Mac.
2. **"Allow once" on a production team item** needs an owner or a manager of the team (ADR 0026 §6). Kept.
3. **One relay id per device is not enough.** Schema 19 maps a trusted device to a relay device id per team (`trusted_device` → per-team mapping), so one vault can be in a notifications-only team and in shared-vault teams.
4. **Long polls.** The relay gets a separate pool of long-poll slots for questions (stream R4), so question waits do not take the shared member slots.
5. **Push secret.** The relay calls the Worker's push route with its own `PUSH_SECRET`, not the edge secret.
6. **Bundle id.** `com.wydrox.apassy.companion` (checked in `ios/ApassyCompanion/project.yml`). Device ids follow the schema 19 `trusted_device.uuid` format.

## 21. Connect pairing key handoff (ADR 0032)

A questions-only device link can append `&handoff=2.<qid>.<secret>.<mac public key b64u>` inside its URL fragment. `qid` is a new random 16-byte b64u identifier; `secret` is 32 random bytes, b64u. This capability never goes to the relay: the iPhone removes it before calling the existing device-link routes. A plain link remains compatible with the existing vault-sync delivery of keys.

Only after the existing safety-word confirmation and trusted-device registration does the Mac post an opaque envelope to `POST /v1/questions`, `to=member`, expiring with the link. `key_id=c011ec7000000001` is reserved for this transfer; Mac and iPhone request readers skip it. No card/answer version or ordinary question AAD changes. The handoff plaintext has `v=1`, `vault_id`, `team_id`, `recipient` (X9.63 bytes), `question_key` (32 bytes), its original `key_updated_at` / `key_updated_by`, and the live public `trusted_device` rows of that team. It contains no credential value or private answer key. The rows can include kind `watch` (schema 24); a device that reads them takes that kind. For a watch recipient, the row of the watch has kind `watch`, and the device name of the AAD is the name with the ` ~W` marker that the watch sent (ADR 0039 §6); the Mac rebuilds it from the row with `watch_link_device_name`.

The Mac makes a fresh P-256 key; only its uncompressed X9.63 public key enters the QR. P-256 ECDH uses the Mac private key and confirmed phone relay public key; the phone uses its own relay private key and the pinned Mac public key. HKDF-SHA256 uses the QR secret as salt, raw ECDH shared bytes as input and `apassy-connect-ecdh-v2` as info, producing 32 bytes for ChaCha20-Poly1305 with a new random 12-byte nonce. AAD is UTF-8 `apassy-connect-handoff-v2\0<original full link without handoff>\0<team id>\0<qid>\0<Mac public key b64u>\0<recipient public key b64u>\0<encoded device name including answer key>`, with no final NUL. Six words use the first six bytes of HMAC-SHA256 under the derived key over `apassy-connect-safety-v2\0` followed by this AAD, indexing the existing 256-word list. Both apps compute these independently; they cover both keys, the answer key and the transcript. The two legacy relay words remain confined to the existing confirmation API. Unversioned handoff capsules are refused. A screenshot alone cannot derive the handoff key, even when the observer controls the relay. The envelope nonce/ciphertext use the existing b64u encodings. The recipient first completes its confirmed join, then finds the pinned qid, opens it and checks the version, team, vault UUID, its new relay public key, device number and local answer public key. Membership, question key and public trust rows commit together. Original sync versions are retained; local tombstones and removed keys always win. A newer local question key cannot be replaced by an older different key.

A retry uses the same qid and exact sealed bytes. Relay 0.5.8 returns `409 conflict` for an existing qid; the Mac treats that as an already-sent transfer, while the iPhone still requires successful decryption and validation before showing success. Unsupported/malformed handoffs cannot enable approvals. The phone waits through transient network errors, and an expired link requires a new pairing. The Mac must stay open until it has sent the keys. Reinstalling the phone requires a new device key, code, and confirmation; remove the old device separately.

This is an app extension over the existing opaque transport, not a production relay change. Connect creation and F06 recovery are specified in [ADR 0032](../adr/0032-connect-onboarding.md). Physical APNs receipt and cellular approval remain device acceptance checks.

## 22. The Apple Watch: card extension, answer v2, and signed settle v2

Added 2026-12-18 for [ADR 0051](../adr/0051-watch-run-questions.md) (owner amendment of 2026-12-18). Status: contract for review, not implemented. A run card stays card v1, byte for byte; its AAD and digest v2 do not change: an iPhone reads a card with exactly the fields of section 7.1, so no field may be added inside it. What a watch may answer travels in a separate sealed extension, signed by the asking Mac.

### 22.1 Encodings

As section 4, and for the signed bytes of this section:

| Name | Bytes |
| --- | --- |
| `F(x)` | `u32_be(byte length of x)` then the exact UTF-8 bytes of `x` |
| `U64(n)` | 8 bytes, big-endian |
| `B(x)` | one byte, `00` for false, `01` for true |
| `D` | the 32 bytes of the digest v2 (section 8), decoded from its hex |
| `L(flags)` | `u32_be(count)` then `F` of each flag, in the order of the list |
| `N(x)` | `00` for null, or `01 || F(x)` |
| `H` | the 32 bytes of `SHA-256(policy_message)` (section 22.3) |
| `P(H)` | `00` without a policy, or `01 || H` |

Signatures are ECDSA P-256 with SHA-256 over the exact bytes, in ASN.1 DER (at most 72 bytes), sent as canonical unpadded b64u. Only the tag of each message ends with a zero byte (`\0`); no terminator is added after the last field. The receivers never parse the signed bytes: they rebuild them from their own values and the JSON fields, then verify.

### 22.2 The relay capability and `POST /v1/questions` body v2

- **Capability.** A relay that stores the extension (team schema 9, relay SPEC section 25.13) adds the top-level field `"card_ext_v": 1` to every result of `GET /v1/questions`. A relay without it has no such field; the app reads its absence as `0`.
- **What the asker keeps.** The asker keeps, for the membership, the `card_ext_v` of its latest `GET /v1/questions` result: every result replaces it, so a relay that is downgraded or upgraded is seen at the next list. Before its first post in a process, and again after a `404` wait (section 12.1) or a change of the relay origin, it reads `GET /v1/questions?since=<last seq>&wait=0` first. When that read gets no answer for a reason that can pass (no connection, `429`, `5xx`), the capability stays unknown: a question with a policy posts nothing yet and waits for its next try, which reads the capability again; nothing of it went to the relay, so it can still go as body v2. Any other failure of the read counts as `0`.
- **When the asker posts body v2.** For each run question, only when all of these hold at the post: the kept `card_ext_v` is 1; the questions team has a live `watch` row (a `trusted_device` of kind `watch`, not removed, with a device number in this team, `relay_devices[team id]`); and the question has a policy (none for a capture command before the change of section 22.4, a connector operation without a declared action, or a run whose policy flags do not fit section 22.3). Else it posts body v1, as before: the question has no policy and gets settle v1. So a user without a watch keeps body v1 and settle v1 exactly as today, also on an old iPhone.
- **Body v2:**

```json
{"v":2,"qid":"oKGio6SlpqeoqaqrrK2urw","to":"member","expires_at":1790000300,"key_id":"630dcd2966c43366","nonce":"AAECAwQFBgcICQoL","ciphertext":"<b64u>","card_ext":{"key_id":"630dcd2966c43366","nonce":"MDEyMzQ1Njc4OTo7","ciphertext":"<b64u>"}}
```

| Field | Rule |
| --- | --- |
| `v` | `2`. Body v2 always has `card_ext`. |
| `qid`, `to`, `expires_at`, `key_id`, `nonce`, `ciphertext` | as body v1 (section 10.3) |
| `card_ext.key_id` | equal to `key_id` (else `400 invalid_request`): the extension is sealed with the question key of the card |
| `card_ext.nonce` | 12 bytes, b64u, new for this envelope, and not equal to `nonce` (else `400`) |
| `card_ext.ciphertext` | b64u, not empty, at most 1040 bytes decoded (else `413 payload_too_large`) |

- The relay stores the card and the extension in the same transaction, counts the extension's bytes in `question_bytes`, purges it with the card, and deletes it with the question (section 15). It never opens it.
- `POST /v1/questions` with `v: 2` on a relay without the capability is `400 invalid_request` (an unknown `v` and an unknown field). The asker then drops the policy of that question only and posts it again as body v1 with the same `qid`, card, and nonce: a `400` stored nothing. It keeps `card_ext_v`, since the `400` can have another reason (an `expires_at` out of the window, say): the next list result decides the capability for the other questions.
- An answer post and a settle post stay `v: 1` (sections 10.5 and 10.7).
- **The list.** A record of `GET /v1/questions` has the optional field `card_ext: {key_id, nonce, ciphertext}` when the question was posted with one and is not purged. Older apps ignore it (section 17).

### 22.3 The extension plaintext and the policy

The extension is sealed like a card (section 6) with its own AAD:

```text
ext_aad = "apassy-question-ext-v1\0" || F(team_id) || F(qid) || F(key_id) || F(to) || U64(expires_at)
```

`team_id`, `qid`, `key_id`, `to`, and `expires_at` are the values that the relay returned with the record. The part `ext` does not exist in section 6.1: an extension never opens as a card, an answer, or a settle, and none of them opens as an extension.

The plaintext is one JSON object, UTF-8, with exactly these fields, followed by ASCII spaces (0x20) to exactly 1024 bytes, so that every extension has the same size (1040 bytes sealed) whatever its flags. A reader refuses a plaintext of another size, or any other byte after the object:

```json
{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","asker":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","digest":"0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274","expires_at":1790000300,"watch_policy":"allow_once","action_known":false,"flags":["secret_output"],"signature":"<b64u DER>"}
```

| Field | Rule |
| --- | --- |
| `v` | `1` |
| `qid` | the `qid` of the record |
| `asker` | the asker's `trusted_device.uuid`, equal to `asker.device` of the card |
| `digest` | the `digest` of the card |
| `expires_at` | the `expires_at` of the record |
| `watch_policy` | `allow_once` or `deny_only` (section 22.4) |
| `action_known` | the certainty of the argv alone, with no flags: `classify_certain(command, &Analysis::default()).is_some()` (`src/broker/action_kind.rs`; `Analysis` derives `Default`, `src/broker/shell_risk.rs:53`: no flags, and `known_safe`, `known_command`, `known_write` false). With the empty analysis this is `Some` exactly when `certain_command` is true, so no flag changes it: `git log` with `hook_unverified` is `true`. `false` for an unknown or unclear command, and for a program by a path outside the system folders (section 22.4). `true` for a file read (`Ask::File`), a connector operation with a declared action, and mail. A warning on the watch only; it never changes the policy. |
| `flags` | the policy flags: the rule flags of the run (`QuestionInfo.flags`), and `real_recipient` for a mail question (section 22.4), sorted by their bytes, without duplicates: at most 24, each 1 to 24 bytes of `a-z0-9_`. Every one of the 18 names of section 22.4 fits. When the flags of a run do not fit, the asker posts the question without a policy (body v1): it never cuts the list. |
| `signature` | the asking Mac's signature of `policy_message` with its `sign_key` |

```text
policy_message = "apassy-watch-run-policy-v1\0" || F(team_id) || F(qid) || F(key_id) || F(to)
                 || F(asker) || D || U64(expires_at) || F(watch_policy) || B(action_known) || L(flags)
policy_hash    = lowercase hex of SHA-256(policy_message)
```

- **Size.** The asker writes the object without whitespace. Its worst case is 1013 bytes: a 22-character `qid`, a 36-character `asker`, a 64-character `digest`, an `expires_at` of 20 digits, `allow_once`, `false`, 24 flags of 24 bytes (no flag needs a JSON escape), and a signature of 72 DER bytes (96 b64u characters). So the padding is never negative. With the 18 names of this version the object is at most 650 bytes.
- A reader refuses a duplicate field, an unknown or missing field, an unknown `watch_policy`, a flag out of its form, more than 24 flags, an unsorted or repeated flag, a non-canonical b64u, and any value that differs from the card or the record. An extension that fails any check of this section or of section 22.8 has one result everywhere: the record shows as having no extension. The watch offers Open on iPhone only, with no answer controls; the iPhone and the Mac read the record as one without `card_ext`.
- **The policy is fixed when the question is published.** The flags are not in the digest v2. A later call that joins the waiting run (`QuestionRefusal::Superseded`, section 12.1 step 4) keeps the first run: the queue compares calls without their flags (`template_of`, `src/broker/approvals.rs`), so it does not change the flags, `action_known`, or the policy (`template_of` clears `action_known` as it clears the flags). The asking Mac keeps the published `policy_message` and its hash next to the digest of the posted question. When an answer arrives, it builds `policy_message` again from the run as it waits (the snapshot in the queue; the vault is not read for it) and needs the same hash for an `approve` (section 22.6 step 6). A correction (section 12.5) changes the digest and replaces the question as today; the new `qid` gets its own policy.

### 22.4 `watch_policy`

The asking Mac computes it from the run as it waits, when it posts and again when a watch answer arrives:

- `deny_only` when `valid_answers` has no `once`, when `question.action` is `delete`, when a flag is `data_loss` or `irreversible`, when an item has `unconfirmed: true`, or when `valid_answers` has `correct_environment`;
- else `allow_once`.

Production (the run or an item), every other flag, and `action_known: false` do not change it. A team production question is not posted (section 5.4, `TEAM_PRODUCTION`).

**The action of every question with a policy is classified.** A run has the action of `classify` (`src/broker/action_kind.rs`). Two other kinds of question carry a constant action today, and the asker posts them with a policy only as follows:

- **A capture command** (`Ask::Command`, `src/broker/agent_items.rs`) has the constant action `read`, no flags, and no classifier, although the command runs outside the sandbox with the network. This is a change to the asking Mac in PR 1: it classifies the argv of the capture, as the card shows it, with the classifier of a run: `classify` over `analyze_run(&argv, purpose, &[], &[])`, the call form of `src/broker/run.rs:3072`, with no env names and no provider hosts. `purpose` is the capture's own purpose text (the `purpose` argument of `ask_first`, `agent_items.rs:2347`: the trimmed `purpose` of the request, `""` when it has none, `agent_items.rs:2946`; on the card it is `agent_request`), not `PendingRun.purpose`, which holds the question text. The question carries the resulting action and flags; a `delete` (also from `data_loss` or `irreversible`) makes it `deny_only`; `action_known` is computed as for a run (section 22.3). Until the asking Mac has this change, it posts a capture question without a policy (body v1).
  - `argv[0]` of a capture question is the resolved path of the program (`agent_items.rs:2840-2841`). Outside `/bin`, `/usr/bin`, `/sbin`, and `/usr/sbin`, `certain_command` is false (`action_kind.rs:286-288`) and a read becomes `change` (`action_kind.rs:1132-1135`: a path can name a program that the agent wrote). So `/opt/homebrew/bin/gh auth status` is `change` with `action_known: false`, where `gh auth status` is a certain read; `/opt/homebrew/bin/gh auth token` is `change` with `action_known: false` too. This is conservative: it adds a warning and never makes a Deny-only question eligible. Delete detection still works: the classifier reads the base name of the program (`program_name`) and the delete words, so `/opt/homebrew/bin/rm -rf build` is `delete` and `deny_only`.
- **A file read** (`Ask::File`, `src/broker/agent_items.rs:2396-2441`, the argv `["read", <path>]`) keeps the action `read` and no flags, and has `action_known: true`. It is not classified: Apassy itself reads one file that it already opened, and no program runs.
- **A connector operation** (`src/broker/decide.rs`) has the constant action `read`. Each connector operation must declare its real action. The two operations of this version (`get_sales_summary` and `get_report_job_status`, `src/broker/profile.rs`) are reads. A new operation without a declared action is posted without a policy.
- **A mail send** (`src/broker/mail_policy.rs`) has the action `change` and the flags of its check: `resolved.flags` (`hook_unverified`, `hook_ambiguous`) and `injection_phrase` from the task, the intent, the subject, or the body (`mail_policy.rs:142-151`, in `QuestionInfo.flags` at `:279`). A mail question sends to real people, so the asking Mac adds `real_recipient` to the policy flags of every mail question that it publishes, and again when it builds the policy at the answer. The watch then asks for the second tap and shows "The command sends to real people.".

**Policy flags.** The flags of a policy may be a superset of the flags of the run: in this version only by `real_recipient` on a mail question. The flags are not in digest v2 (section 8) and not in the card, so this changes no digest and no card byte; `real_recipient` does not change `watch_policy`.

**The flags.** The policy never depends on a flag except `data_loss` and `irreversible`. The watch uses the flags for its warnings and for the second tap (ADR 0051 decision 5). This table is the same in ADR 0051 and ios-core-v1 section 5.13:

| Rule | Flags |
| --- | --- |
| Second tap (serious risk) | `secret_output`, `foreign_host` ("The secret would go to an unknown host"), `remote_code`, `production`, `privilege`, `system_change`, `real_recipient`, `remote_access`, `new_dependency`, `hook_channel` ("touches the agent's prompt hook") |
| Deny-only (they make the action `Delete`) | `data_loss`, `irreversible` |
| Warning only, one tap | `db_host_from_command`, `ask_owner`, `rule_pack_error`, `hook_unverified`, `hook_ambiguous`, `injection_phrase` |
| A flag name that the watch does not know | Second tap, with "Another warning: <name>" |

The warning text of each flag is the sentence of the broker's `FLAGS` table (`src/broker/reasons.rs`), listed in ADR 0051 decision 5. These are the 18 names of this version.

### 22.5 The watch answer v2

The answer post (section 10.5), its body, and its AAD (section 6.1, with the stamped device id) stay v1. The sealed plaintext is answer v2, sent only by a `watch` device:

```json
{"v":2,"qid":"oKGio6SlpqeoqaqrrK2urw","asker":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","by":"9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d","kind":"approve","digest":"0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274","watch_policy":"allow_once","policy_hash":"af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad","expires_at":1790000300,"time":1790000030,"signature":"<b64u DER>"}
```

| Field | Rule |
| --- | --- |
| `v` | `2` |
| `qid`, `asker`, `digest`, `expires_at` | of the card and the record |
| `by` | the watch's `trusted_device.uuid` |
| `kind` | `deny` or `approve`. `approve_once` and every other kind of section 9.1 are refused in v2. |
| `watch_policy`, `policy_hash` | of the extension that the watch verified |
| `time` | the watch's clock when it prepares the answer, before the wrist check |
| `signature` | see below |

```text
answer_message = "apassy-question-answer-v2\0" || F(team_id) || F(qid) || F(key_id) || F(asker)
                 || F(by) || F(kind) || D || F(watch_policy) || H || U64(expires_at) || U64(time)
```

| `kind` | Signed with | `watch_policy` | Effect at the asker |
| --- | --- | --- | --- |
| `deny` | the watch's `sign_key`, no local check | `deny_only` or `allow_once` | `ApprovalQueue::deny` |
| `approve` | the watch's `answer_key`, which must differ from its `sign_key`, after a fresh wrist check (ADR 0039 §3) | `allow_once` only | `OwnerAction::ApproveRun(run)`, one run |

The iPhone and the Mac keep answer v1. A Mac refuses answer v2 from a row that is not `watch`, and answer v1 from a `watch` row (section 5.3).

### 22.6 What the asker checks for answer v2

In order; the first failure skips the answer with an Activity line, as section 12.3:

1. It opens with the question's key and the answer AAD with the stamped `device_id`.
2. The JSON has exactly the fields of section 22.5, `v` is 2, `qid` is this question's, and `asker` is this Mac's own `trusted_device.uuid`.
3. `by` is a live `trusted_device` of kind `watch`, and its device number in the questions team (`relay_devices[team id]`) is set and equals the stamped `device_id`. A missing mapping refuses it.
4. The question was posted with a policy, `policy_hash` equals the hash that this Mac published for this `qid`, and `watch_policy` and `expires_at` equal the published ones.
5. `digest` equals the digest v2 of the run as it waits now ("the request changed" otherwise).
6. `kind` is `deny`; or `kind` is `approve`, the published `watch_policy` is `allow_once`, and the `policy_message` built again now from the run as it waits (section 22.4: `watch_policy`, `action_known`, and the flags) has the published `policy_hash`. A run whose policy would now differ refuses the `approve` ("the request changed"); a `deny` still counts.
7. `now - 60 <= time <= now + 60` on the Mac clock, `time < expires_at`, and the queue deadline has not passed. Making a proof never renews the age of the signature.
8. The signature verifies over the rebuilt `answer_message`: `deny` with the row's `sign_key`; `approve` with the row's `answer_key` (a NULL `answer_key`, or one equal to `sign_key`, refuses it), through `OwnerGate::authorize` with a new check for a watch (`OwnerCheck::RemoteWatch`), which can make a proof only for `ApproveRun` of this waiting run.
9. Section 12.3 steps 6 (`to: "approvers"`) and 7a (newer than the answers of this device that took effect).
10. The queue takes it. The first valid terminal answer from any device wins: the winner is chosen and recorded under the queue's lock, so a late Touch ID on the Mac and a watch answer cannot both take effect. The asker builds the settle from that record and posts it after the lock is released (as `Verdict::Settled` in `src/questions/worker.rs` today).

### 22.7 The signed settle v2

For a question posted with an extension, the asker seals settle v2 and never settle v1, also when the relay was downgraded after the post and lists the question without `card_ext`. For a question posted as body v1, it keeps settle v1 (section 9.4) in this version.

```json
{"v":2,"qid":"oKGio6SlpqeoqaqrrK2urw","asker":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","digest":"0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274","policy_hash":"af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad","expires_at":1790000300,"outcome":"approved","answered_by":"9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d","device_name":"Test Watch","device_kind":"watch","kind":"approve","at":1790000031,"replaced_by":null,"signature":"<b64u DER>"}
```

| Field | Rule |
| --- | --- |
| `v` | `2` |
| `qid`, `asker`, `digest`, `expires_at` | of the posted question |
| `policy_hash` | the published policy hash. `null` is reserved: no sender uses it in this version (a question without a policy gets settle v1), and a reader refuses a settle v2 with `policy_hash: null` on a question that it received with a valid extension. On a record without a valid extension, the reader does not check `policy_hash` (below). |
| `outcome`, `answered_by`, `device_name`, `at`, `replaced_by` | as section 9.4. `replaced_by` is always present: a `qid`, or `null`. |
| `device_kind` | `mac`, `iphone`, or `watch`, or `null` as section 9.4 |
| `kind` | the answer kind of section 9.1 or of section 22.5 (`approve`, `deny`), or `null`. The v1 kind `approve` (`Choice::Approve`, `src/questions/envelope.rs`) is an answer v1 of an iPhone or a Mac; a watch's Allow Once is told apart only by `device_kind: "watch"` together with `kind: "approve"`. |
| `signature` | the asking Mac's signature of `settle_message` with its `sign_key` |

```text
settle_message = "apassy-question-settle-v2\0" || F(team_id) || F(qid) || F(key_id) || F(asker)
                 || D || P(H) || U64(expires_at) || F(outcome) || N(answered_by) || N(device_name)
                 || N(device_kind) || N(kind) || U64(at) || N(replaced_by)
```

- The asker signs, then seals with the settle AAD of section 6.1. The plaintext limit stays 1024 bytes: the asker shortens `device_name` to fit before it signs (at most 64 bytes, on a UTF-8 boundary). Identifiers, the digest, the hash, and the times are never shortened.
- The asker keeps the sealed settle and sends the same envelope again on a retry (section 10.7).
- A reader verifies the settle before it shows "Answered on …", "Denied", "Expired", or the new question: the asker row is the live `mac` row of `asker` whose device number in the team equals the record's `from_device_id`; the signature verifies with its `sign_key`; `qid`, `digest`, `expires_at` equal the card and the record; and, on a record that the reader received with a valid extension, `policy_hash` equals the hash of that extension. On a record without one (no `card_ext`, or one that failed its checks), the reader accepts a settle v2 whose signature, `qid`, digest, and `expires_at` verify against the asking Mac, with `policy_hash` null or not: it has no policy to check a non-null hash against, and does not check it. This is the case of a relay downgraded after the post. Any failure: the result stays "Not confirmed".
- A record with an extension and a settle v1, or a settle v2 without a valid signature, is never confirmed. A reader never downgrades a record that it received with a valid extension.
- **Residual risk.** The reader cannot know that a record should have had an extension. A relay that works with a holder of the question key can list the question without its `card_ext` and serve a forged, unsigned settle v1: old and new iPhones and Macs then show a false "Answered on …". This is display only, as it is today for every question. The asking Mac's decision and the watch are not affected: without an extension the watch shows no answer controls. No pinning is added.

### 22.8 What the watch checks and shows

For each run record, in order:

1. The checks of section 7.3 for the card (card v1 only; a connect card is never shown on a watch). A failure shows "This question could not be read" with no control.
2. The asker row has kind `mac`, and its device number in the team is set and equals `from_device_id`. A failure shows "This question could not be read" with no control.
3. The record has an extension; it opens with `ext_aad`, parses with exactly the fields of section 22.3, and its values equal the card and the record.
4. The policy signature verifies with the asker row's `sign_key`.
5. The watch checks the policy against the card and the flags: when the card's `action` is `delete`, a flag is `data_loss` or `irreversible`, an item is unconfirmed, `valid_answers` has no `once`, or it has `correct_environment`, an `allow_once` policy is read as `deny_only`.

A failure of check 3 or 4 has the result of a record without an extension (section 22.3): the card shows, with **Open on iPhone** only and no answer controls. The same holds for a record without an extension, from an old Mac, through an old relay, or from a Mac whose team had no watch: an old Mac refuses every watch answer to a run, so the watch offers no Deny there. The card, the second tap, and the redaction are in ADR 0051 ("The watch card"). The second tap is watch UX: the answer does not claim it, and the Mac cannot verify it.

### 22.9 Limits

| Limit | Value | Where |
| --- | --- | --- |
| Extension plaintext / ciphertext | exactly 1024 bytes with the padding / 1040 bytes (the relay refuses more with `413`) | asker; readers; relay |
| Flags in an extension | 24, each 1 to 24 bytes of `a-z0-9_` (worst-case object 1013 bytes, section 22.3); more: no policy, never a cut list | asker; readers |
| Answer v2 plaintext | the answer limit of section 6.3 (8192 bytes) | relay: `413` |
| Settle v2 plaintext | the settle limit (1024 bytes) | asker; relay: `413` |
| Watch answers per question | the relay's 3 per device (section 15); the watch reserves each POST in its guard storage first | relay; watch core |

A list page of 100 records grows by at most 100 extensions (about 140 KB of b64u); the client body limits of the app and the core (2 MiB) are not changed by this section.

### 22.10 Compatibility

| Combination | Behavior |
| --- | --- |
| New Mac, no live `watch` row in the questions team | Body v1 and settle v1, exactly as today. |
| New Mac with a watch, old iPhone | The iPhone reads card v1, answers v1, and ignores `card_ext`. It cannot read settle v2: a question with an extension that it answers, or sees answered, shows "Not confirmed". Display only: its answer counts. |
| New Mac with a watch, new iPhone | The iPhone answers v1 and verifies settle v2 before "Answered on …". |
| New Mac, old watch | The watch lists access requests only. |
| Old Mac, new watch | No extension: Open on iPhone only. |
| New Mac, old relay | No `card_ext_v`: body v1, no policy, settle v1. Open on iPhone only. |
| A relay that refuses body v2 | `400`: the asker posts body v1 with the same `qid`. |
| A relay downgraded after the post | The list has no `card_ext`: the watch offers Open on iPhone only. The asker still sends settle v2; a new reader confirms it with the checks of section 22.7 for a record without an extension. |
| Old Mac as an answering device | It ignores `card_ext` and answers v1. It cannot read settle v2, so it does not show who answered a question with an extension. |

### 22.11 Test vectors

In section 20.7.
