# Relay declaration-request contract v1

Date: 2026-12-31. Status: implemented for review; physical iPhone (Face ID) acceptance pending.
Decision: [ADR 0053](../adr/0053-declaration-requests-on-iphone.md).
Code: `src/questions/declaration_request.rs` (the parts), `src/questions/declaration_worker.rs`
(the asking Mac), `src/vault/declaration_request.rs` (the request and the write),
`src/broker/declaration.rs` (the agent action), `ios/ApassyCore/src/core/declaration_requests.rs`.

A new **inner protocol** over the [relay questions v1](relay-questions-v1.md) carrier. The carrier,
trust, padding, AAD, strict JSON, `F`, `H`, `U64`, and the wrapper are those of
[relay-credential-request-v1](relay-credential-request-v1.md) sections 1 and 3. This document names
the differences. MUST and MUST NOT are implementation requirements.

## 1. Identity

- Every plaintext names `protocol: "apassy-declaration-request"`, `v: 1`, and `part` (`card`,
  `answer`, `settle`). No parser of another protocol takes it, and this parser takes no other.
- `to` is `member`. No name, value of a declaration, or choice is in clear outer metadata. No secret
  value is in any part.

## 2. The card

The body has exactly these fields:

| Field | Rule |
| --- | --- |
| `vault_id`, `team_id`, `qid`, `key_id`, `to`, `expires_at` | As in the credential card. `qid` is the nonce: 16 random bytes, never reused. |
| `request_id`, `agent.id`, `agent.name`, `asker`, `vault_name` | As in the credential card. |
| `item` | `uuid` (the immutable ID of the credential: 32 lowercase hex digits), `revision` (positive), `event` (the last declaration event on the asking Mac, 0 for none), `name` (1–256 bytes). |
| `project` | The label of the project of the agent, 0–256 bytes. |
| `reason` | Agent text, 1–500 bytes, shown as "The agent says". |
| `before` | `null` without a declaration, else `values` and `sources`: for environment, risk, scope, and reversibility the exact source (`owner`, `signal`, `usage`, `default`). |
| `after` | The values to store. |
| `found` | What Apassy found in the credential: `environment`, `risk`, `scope`, `reversibility`, each a value or `null`. |
| `created_at`, `expires_at` | `expires_at = created_at + 300`. No renewal. |

Values are `project` (0–64 bytes; 1–64 in `after`), `provider` (0–64 bytes), `environment`, `risk`,
`scope`, and `reversibility` (the words of ADR 0008). `after.provider` MUST equal `before.provider`,
and MUST be empty without a declaration. Where a source is `owner`, `after` MUST NOT be less strict
than `before`, and a project that is not empty MUST stay. A reader refuses any other card.

```text
D = H("apassy-declaration-request-card-v1\0" || F(B));  digest = lowercase_hex(D)
card_signature_message = "apassy-declaration-request-card-sign-v1\0" || D
```

The asking Mac signs with its relay key. A reader verifies as in the credential contract, section 3.

## 3. The answer

`{"protocol","v","part":"answer","qid","request_id","asker","by","kind","digest","item_uuid",
"item_revision","expires_at","time","signature"}`; `kind` is `approve` or `deny`.

```text
answer_message = "apassy-declaration-request-answer-v1\0"
    || F(vault_id) || F(team_id) || F(qid) || F(request_id) || F(asker) || F(by) || F(kind)
    || F(item_uuid) || U64(item_revision) || D || U64(expires_at) || U64(time)
```

`D` covers every byte of the values before and after.

| Device | `approve` | `deny` |
| --- | --- | --- |
| iPhone | its per-team `answer_key` with a new Face ID for this answer; refused when it equals `sign_key` | its relay `sign_key` |
| Another Mac, Apple Watch | never | never |

Freshness: `now-55 <= time <= now+5`, `created_at <= time < expires_at`, `now < expires_at`. A device
posts at most three times for a card and prepares no new answer after a successful POST.

## 4. The asking Mac

It posts a card while a call of the agent waits for at least 30 more seconds, no run question waits
to be posted, and no other declaration card of this Mac is open. It takes the first answer that
passes all of these, under one vault lock:

1. the vault is unlocked, with the path and the epoch of the session that asked;
2. the card's key is still the question key of the vault;
3. the sender is a live trusted iPhone with its requests on ([connect-requests-v1](connect-requests-v1.md)
   section 9), whose exact relay number in the team of the card is the stamped one and whose UUID is `by`;
4. the signature verifies with the key of section 3, for this card, and is fresh;
5. the request is open and its call still waits;
6. for `approve`: the agent is connected and sees the credential, which is not archived and waits for
   no review; no strong signal contradicts the values; the UUID, the revision, the earlier values with
   their sources, and the last declaration event are unchanged.

Check 6 failing ends the request (`ended`). Checks 1–5 failing refuses the answer with an Activity
line; the request stays open. The write is one transaction: the declaration, its sources (all from
the owner), one history event, and the removal of the remembered answers and the active patterns of
the credential. The existing triggers also remove the evaluation scopes of the credential.

## 5. The settle

Body: `vault_id`, `team_id`, `qid`, `request_id`, `asker`, `digest`, `outcome` (`applied`, `denied`,
`ended`), `answered_by`, `device_name`, `device_kind` (`mac`, `iphone`), `at`, `expires_at`. Tags
`apassy-declaration-request-settle-v1\0` and `apassy-declaration-request-settle-sign-v1\0`. A device
shows "Approved on DEVICE" only after a verified settle with `applied`.

## 6. Tests

- `tests/fixtures/declaration-request-v1/`: vectors that `generate.py` makes with the Python standard
  library and OpenSSL, independent of the product code. `src/questions/declaration_request.rs`
  checks them, each changed body byte, strict JSON, and that no other protocol takes a part.
- `src/vault/declaration_request.rs`: the write, its rollback, an undone change, a changed source, a
  lock, a revoked agent, and the removal of old permissions.
- `tests/relay_questions.rs` (`declaration_requests`): the MCP tool of the agent, a real broker and
  worker, the fake relay, and an iPhone, with the answers that must not count.
- `ios/ApassyCore/tests/declaration_requests.rs` and `DeclarationRequestsModelTests`: the iPhone.
