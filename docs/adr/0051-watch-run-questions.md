# ADR 0051 — The Apple Watch answers run questions, production included, never deletes

Date: 2026-12-04. Amended by the owner 2026-12-18.
Status: accepted by the owner as a direction (2026-12-04: "rozszerzyć"), amended by the owner on
2026-12-18 (below). The contract of this ADR is written (2026-12-18) and waits for its independent
review. Not implemented. No release, deployment or account change is authorized by this ADR.

Amends [ADR 0039](0039-apple-watch-access-requests.md), owner decision 2 ("access requests only"),
the table of its section 3, its pairing text and its threat table. UX evidence: the owner's live test
of 2026-12-03 (R5: "the watch answers only access requests"), and the journeys of the Apassy design
system (J5, storyboard OwnerAway).

The wire is in [relay-questions-v1](../contracts/relay-questions-v1.md) section 22, the core calls in
[ios-core-v1](../contracts/ios-core-v1.md) section 5.13, and the relay storage in the relay
[SPEC](../../crates/apassy-relay/docs/SPEC.md) section 25.13. When this ADR and a contract differ,
the contract wins.

## Owner amendment of 2026-12-18

The owner decided, on 2026-12-18:

- **Everything except deleting.** "Wszystko poza usuwaniem". Allow Once on the watch, while it is
  unlocked on a wrist, covers production runs, production items and runs with warning flags, such
  as a command that may show a secret.
- **Unknown commands too.** "Zezwól też na nieznane". An unknown or unclear command is eligible. The
  watch shows a warning for it. It is not a gate.
- **A second deliberate tap** on the watch for a production run or item, and for a run with a
  serious risk flag: Allow Once, then a confirmation screen with the warnings, then Confirm.
  Other flags and an unclear command show a warning only ("Tylko poważne ryzyka"; "Nie, tylko
  napis").
- **Watches that are already paired gain this authority** when Apassy updates. There is no Mac
  confirmation and no new pairing. The pairing text for new watches changes.
- The watch answers run questions itself. A Watch double-click on the Mac is not part of this work.

This replaces decision 2 of 2026-12-04 (see "Superseded" below) and adds decisions 5 and 6.

## Decision

1. **Run questions on the watch.** The watch shows run questions and answers them with **Deny**
   and, when permitted, **Allow Once**, in the words and order of the design system (Deny first).
   **Open on iPhone** opens the same verified request; when the iPhone cannot be reached, the
   question stays open for the Mac.
2. **Everything except deleting, and never to remember** (owner amendment of 2026-12-18).
   - Allow Once needs all of these, checked by the asking Mac when it publishes the question and
     again when the answer arrives:
     - `valid_answers` offers a one-time approval (`once`);
     - the action is not `delete`, and no flag of the run is `data_loss` or `irreversible`;
     - no item of the run is unconfirmed, and `valid_answers` does not offer `correct_environment`.
   - Production (the run or any item), a warning flag, and an unknown or unclear command do not
     stop Allow Once.
   - Any other run question shows on the watch with **Open on iPhone** and **Deny** only.
   - The watch never gives a lasting answer: "Allow in PROJECT", "Allow production", never for this
     agent, always ask, disconnect, a correction or a classification of an item, "Allow this
     program", or any answer that lasts beyond one run.
3. **The same local check as access requests.** Allow Once needs the watch unlocked on the wrist:
   a fresh `LAContext` with `.deviceOwnerAuthenticationWithWristDetection`, passed to the
   signature with the Secure Enclave `answer_key` (ADR 0039 section 3). Deny is signed with the
   relay device key, as for access requests. The watch app enforces wrist detection for each
   signature; the Mac can verify only the use of the key. Locked and off-wrist refusal is tested
   on a physical watch before release. The owner accepts again that this is weaker than Face ID.
4. **The Mac decides what the watch may answer.** The asking Mac publishes, with each run
   question, a policy signed with its `sign_key`: `allow_once` or `deny_only`. Today the questions
   worker and `owner_auth` refuse every watch answer to a run question; this changes only as
   follows:
   - the asking Mac requires a live `watch` row whose device number in this team is exactly the
     device that the relay stamped on the answer;
   - it verifies the choice, the signature, freshness, the current question digest, the hash of
     the published policy, and the eligibility again at the time of the answer;
   - `deny` is accepted with `sign_key`, also on a Deny-only card; `approve` (one run) only with a
     distinct `answer_key`, a published `allow_once` policy, and the same policy when the Mac
     computes it again at the answer. This recomputation reads the snapshot of the waiting run in
     the queue (`PendingRun`: its action, items, `valid_answers`, flags and `action_known`); it does not read the
     vault again. The vault is checked again later, by the broker: after any approval of a run it
     checks the vault epoch (`src/broker/run.rs:2174`), runs the check of the run again
     (`check_inner`, `run.rs:2190`), and refuses the run with "The credential or its access
     changed while Apassy checked this run. Send the request again." when the item authorization,
     the folder, the project, the provider hosts or the command binding differ
     (`run.rs:2232-2236`). A call with other credentials never joins a waiting question
     (`baseline`, `src/broker/approvals.rs:1803-1808`). A capture uses no credential; its
     baseline is the pinned program (`src/broker/agent_items.rs:2446-2449`);
   - the queue applies the first valid terminal answer from any device; everything else is refused
     fail closed. For a question that a reader received with an extension, other devices show
     "Answered on …" only after a settle signed by the Mac. A question without one keeps the
     unsigned settle v1 of today (see the threats: a relay can strip the extension).
5. **A second deliberate tap** (owner amendment of 2026-12-18). On a question with Allow Once, the
   watch asks for a second tap when the run or any item is production, or when the run has a flag
   of the first row below. The flags of the third row and an unclear command
   (`action_known: false`) show their warning on the card, with one tap. The flow is Allow Once,
   then a confirmation screen with each warning, then **Confirm**. One fresh wrist authentication
   is used, at the signature, after Confirm. This is watch UX: the Mac cannot verify it, and the
   answer does not claim it.

   | Rule | Flags |
   | --- | --- |
   | Second tap (serious risk) | `secret_output`, `foreign_host` ("The secret would go to an unknown host"), `remote_code`, `production`, `privilege`, `system_change`, `real_recipient`, `remote_access`, `new_dependency`, `hook_channel` ("touches the agent's prompt hook") |
   | Deny-only (they make the action `Delete`) | `data_loss`, `irreversible` |
   | Warning only, one tap | `db_host_from_command`, `ask_owner`, `rule_pack_error`, `hook_unverified`, `hook_ambiguous`, `injection_phrase` |
   | A flag name that the watch does not know | Second tap, with "Another warning: <name>" |

   The warning line of each flag is the sentence of the broker's `FLAGS` table
   (`src/broker/reasons.rs`; `injection_phrase` is its `INJECTION` sentence):

   | Flag | Warning on the watch |
   | --- | --- |
   | `secret_output` | The command could print the secret. |
   | `foreign_host` | The secret would go to an unknown host. |
   | `remote_code` | The command runs code from the internet. |
   | `production` | The command targets production. |
   | `privilege` | The command asks for admin rights. |
   | `system_change` | The command changes system files. |
   | `real_recipient` | The command sends to real people. |
   | `remote_access` | The command reaches into a remote machine. |
   | `new_dependency` | The command installs an unknown package. |
   | `hook_channel` | The command touches the agent's prompt hook. |
   | `data_loss` | The command could delete data. (Deny-only card) |
   | `irreversible` | The command cannot be undone. (Deny-only card) |
   | `db_host_from_command` | The command names its own database host. |
   | `ask_owner` | A rule asks you about this command. |
   | `rule_pack_error` | A rule pack did not load. |
   | `hook_unverified` | Apassy could not confirm your prompt. |
   | `hook_ambiguous` | Apassy could not tell which agent session asked. |
   | `injection_phrase` | The request text mentions the bouncer or an approval. |
   | any other name | Another warning: <name> |
   | `action_known: false` | Apassy can't tell what this command does. |

   These are the 18 flag names of this version. A new flag of the broker gets a row of this table
   in the same pull request; until a watch app knows it, it shows "Another warning: <name>" with a
   second tap.
6. **Watches that are already paired gain the new authority on update** (owner amendment of
   2026-12-18). The `watch` row, its keys and its pairing do not change. A watch paired before
   this change answers run questions once the watch app, the asking Mac and the relay of the
   questions team have this version: the relay must announce team schema 9 (`card_ext_v: 1`,
   relay SPEC section 25.13), or the Mac posts no policy and the watch offers Open on iPhone only.

### Superseded: decision 2 of 2026-12-04

Decision 2 of 2026-12-04 ("Not for production, not for deleting, not to remember") allowed Allow
Once only for a known action with no flags and no production or unconfirmed item. The owner
replaced it on 2026-12-18 with decision 2 above. Deleting and lasting answers stay off the watch.

## Eligibility on the Mac (`watch_run_policy`)

One Mac-side predicate gives `deny_only` or `allow_once` for a waiting run. It is narrower than the
answers that an iPhone may give (`Choice::valid_for`, `allowed_answer_kinds` in
`src/questions/envelope.rs`), so the watch has its own predicate.

| Condition | Result |
| --- | --- |
| `valid_answers` has no `once` | `deny_only` |
| `question.action` is `delete` | `deny_only` |
| a flag is `data_loss` or `irreversible` | `deny_only` |
| an item has `unconfirmed: true`, or `valid_answers` has `correct_environment` | `deny_only` |
| otherwise | `allow_once` |

- **Flags and deleting.** `classify` (`src/broker/action_kind.rs`) makes a run with a `data_loss`
  or `irreversible` flag a `delete` (`DELETE_FLAGS`). In `src/broker/run.rs` the action is
  classified after every flag is added, and later code only removes `db_host_from_command`. The
  predicate still checks the two flags, so a later change to the classifier cannot make a deleting
  run eligible.
- **Capture commands** (`Ask::Command` in `src/broker/agent_items.rs`). Today the question of a
  capture has the constant action `read` and no flags, and no classifier runs, although the command
  runs outside the sandbox with the network. PR 1 changes the asking Mac: it classifies the argv of
  a capture, as the card shows it, with the classifier of a run: `classify` over
  `analyze_run(&argv, purpose, &[], &[])`, the call form of `src/broker/run.rs:3072`, with no env
  names and no provider hosts. `purpose` is the capture's own purpose text, the `purpose` of
  `ask_first` (`agent_items.rs:2347`): the trimmed `purpose` of the request, `""` when the request
  has none (`agent_items.rs:2946`), the text that the card shows as `agent_request`. It is not
  `PendingRun.purpose`, which holds the question text. The question carries the resulting action
  and flags; a `delete` (also from `data_loss` or `irreversible`) makes it `deny_only`, and
  `action_known` is computed as for a run (below). Until PR 1 has this change, the Mac posts a
  capture question without a policy (body v1), so the watch offers Open on iPhone only for it.
  - `argv[0]` of a capture question is the resolved path of the program
    (`agent_items.rs:2840-2841`). Outside `/bin`, `/usr/bin`, `/sbin` and `/usr/sbin`,
    `certain_command` is false (`src/broker/action_kind.rs:286-288`), so `action_known` is
    `false`, and a read becomes `change`, because a path can name a program that the agent wrote
    (`action_kind.rs:1132-1135`). For example `/opt/homebrew/bin/gh auth status` is `change` with
    `action_known: false`, where `gh auth status` is a certain read. This result is conservative:
    it shows a warning and never makes a question eligible that would otherwise be Deny-only.
    Delete detection still works, because the classifier reads the base name of the program
    (`program_name`) and the delete words: `/opt/homebrew/bin/rm …` is `delete`.
- **File reads** (`Ask::File` in `src/broker/agent_items.rs:2396-2441`, the argv
  `["read", <path>]`). A capture of a file outside the project keeps the action `read` and no
  flags, and uses `action_known: true`. It is not classified: Apassy itself reads one file that is
  already open, no program runs, and `read` is not a program name.
- **Connector operations** (`src/broker/decide.rs`) carry the constant action `read`. Each
  connector operation must declare its real action. The two operations of this version
  (`get_sales_summary` and `get_report_job_status` of `reporting-api-v0`, `src/broker/profile.rs`)
  are reads. A new operation without a declared action is posted without a policy.
- **Mail** (`src/broker/mail_policy.rs`) carries the action `change` and flags:
  `resolved.flags` (`hook_unverified`, `hook_ambiguous`) and `injection_phrase` from the task,
  the intent, the subject and the body (`mail_policy.rs:142-151`, into `QuestionInfo.flags` at
  `:279`). A mail question sends to real people, so the asking Mac adds `real_recipient` to the
  flags of the policy of every mail question that it publishes: the watch then asks for the second
  tap and shows "The command sends to real people.". The flags of a policy may so be a superset of
  the flags of the run (`QuestionInfo.flags`); the Mac adds `real_recipient` again when it builds
  the policy again at the answer, so the hash stays the same. The flags are not in digest v2
  (relay-questions-v1 section 8), and the card has no flags, so this changes no digest and no
  card. `real_recipient` changes no policy (only `data_loss` and `irreversible` do).
- **Unclear commands.** `action_known` is the certainty of the argv alone, with no flags:
  `classify_certain(command, &Analysis::default()).is_some()`. `Analysis` derives `Default`
  (`src/broker/shell_risk.rs:53`): no flags, `known_safe`, `known_command` and `known_write`
  false. `classify_certain` itself uses `classify(command, &Analysis::default())` for its rules
  (`action_kind.rs:239`), so with the empty analysis it is `Some` exactly when
  `certain_command(command)` is true. No flag and no known write of the analysis changes it, so
  `git log` with `hook_unverified` is `true`, and the flag shows its own warning. The broker
  computes the certainty today (`run.rs`, next to `classify`) with the full analysis, for the
  production allowance; PR 1 keeps this separate value for the run. It is `false` for an unknown
  program, a program by a path outside the system folders, a project script, inline code, a
  wrapper that runs other commands, and a command that prints the environment. A file read, a
  connector operation with a declared action, and mail use `true`. It never changes the policy.
- **The policy is fixed** when the question is published. A later call that joins the waiting run
  keeps the first run: the queue compares calls without their flags and without `action_known`
  (`template_of`, `src/broker/approvals.rs`), so a joined call never changes the flags,
  `action_known` or the policy. When the answer arrives, the Mac computes the policy of the run as
  it waits again, from the snapshot in the queue, and accepts Allow Once only when its hash equals
  the published one.
- **Team production.** A production question about a team item stays on the asking Mac
  (`TEAM_PRODUCTION`, `src/questions/worker.rs`), as today. No watch sees it.

## Contract summary

The full rules are in relay-questions-v1 section 22. In short:

- **Card v1 stays byte for byte.** The card, its AAD and digest v2 do not change. The policy goes in
  a separate sealed **card extension** (`card_ext`), posted with the card in `POST /v1/questions`
  body `v: 2`, on a relay that announces `card_ext_v: 1` (team schema 9), and only when the
  questions team has a live `watch` row. Without a watch the Mac posts body v1 and settle v1, as
  today, so a user without a watch loses nothing on an old iPhone.
- **Extension plaintext:**
  `{"v":1,"qid","asker","digest","expires_at","watch_policy","action_known","flags","signature"}`, padded with spaces to
  exactly 1024 bytes so that its size says nothing about the flags. At most 24 flags of at most 24
  bytes each, so all 18 names fit; a run with more is posted without a policy, never with a cut
  list.
- **Watch answer v2:**
  `{"v":2,"qid","asker","by","kind","digest","watch_policy","policy_hash","expires_at","time","signature"}`,
  `kind` `deny` or `approve`. The outer answer post and its AAD stay v1.
- **Settle v2**, signed by the asking Mac:
  `{"v":2,"qid","asker","digest","policy_hash","expires_at","outcome","answered_by","device_name","device_kind","kind","at","replaced_by","signature"}`.

Notation: `F(x)` is a u32 big-endian byte length and the UTF-8 bytes; `U64` is big-endian; `D` is
the 32 bytes of digest v2; `L(flags)` is a u32 count, then `F` of each flag; `B(x)` is the byte
`00` or `01`; `N(x)` is `00` for null, or `01 || F(x)`; `H` is the SHA-256 of `policy_message`;
`P(H)` is `00` without a policy, or `01 || H`.

```text
ext_aad        = "apassy-question-ext-v1\0" || F(team_id) || F(qid) || F(key_id) || F(to) || U64(expires_at)
policy_message = "apassy-watch-run-policy-v1\0" || F(team_id) || F(qid) || F(key_id) || F(to)
                 || F(asker) || D || U64(expires_at) || F(watch_policy) || B(action_known) || L(flags)
answer_message = "apassy-question-answer-v2\0" || F(team_id) || F(qid) || F(key_id) || F(asker)
                 || F(by) || F(kind) || D || F(watch_policy) || H || U64(expires_at) || U64(time)
settle_message = "apassy-question-settle-v2\0" || F(team_id) || F(qid) || F(key_id) || F(asker)
                 || D || P(H) || U64(expires_at) || F(outcome) || N(answered_by) || N(device_name)
                 || N(device_kind) || N(kind) || U64(at) || N(replaced_by)
```

| Message | Signed by | Key |
| --- | --- | --- |
| `policy_message` | the asking Mac | its `trusted_device.sign_key` |
| `answer_message`, `kind` `deny` | the watch | its `sign_key` (relay device key), no local check |
| `answer_message`, `kind` `approve` | the watch | its `answer_key`, which differs from `sign_key`, after a fresh wrist check; `allow_once` only |
| `settle_message` | the asking Mac | its `sign_key` |

Signatures are ECDSA P-256 with SHA-256, in DER, sent as canonical unpadded base64url. A holder of
the question key alone cannot forge a policy, a watch answer or a settle.

## Compatibility

| Combination | Behavior |
| --- | --- |
| New Mac, no `watch` row in the questions team | Body v1 and settle v1, exactly as today, for every iPhone and Mac. |
| New Mac with a watch, old iPhone | The iPhone reads and answers card v1 and ignores `card_ext`. It cannot read settle v2: a question that it answers, or sees answered, shows "Not confirmed" until the question leaves the list. This is display only: its answer still counts. |
| New Mac with a watch, new iPhone | The iPhone answers with v1 as today, and shows "Answered on …" only after it verifies settle v2. |
| New Mac, old watch | The old watch lists access requests only, as today. It gains nothing until the watch app updates. |
| Old Mac, new watch | No `card_ext`. The watch shows the run with **Open on iPhone** only, and no Deny: an old Mac refuses every watch answer to a run. |
| New Mac, new watch | Deny on every listed run; Allow Once when the signed policy is `allow_once`. |
| Old Mac, watch answer v2 | Cannot happen: a watch sends v2 only after it verified a policy of the asking Mac. An old Mac refuses it anyway. |
| New Mac, old relay | The relay has no `card_ext_v`. The Mac posts body v1 with no policy and keeps settle v1. The watch offers Open on iPhone only. |
| New Mac, relay downgraded after the post | The question has no `card_ext` in the list. As with an old relay: the watch offers Open on iPhone only. The Mac still sends settle v2 for it. A reader that has no extension for the record accepts that settle v2 when its signature, `qid`, digest and `expires_at` verify against the asking Mac; its non-null `policy_hash` is not checked, because the reader has no policy to check it against. A body v2 refused with `400` is posted again as body v1, with the same `qid`. |

## Threats

| Threat | Guard | Residual risk |
| --- | --- | --- |
| Someone wears or holds the owner's unlocked watch | A fresh wrist check for each approval, no reusable window, one run per answer, a second tap for production and serious risk flags, accurate pairing text | A person who has the owner's watch unlocked on a wrist can allow one run at a time, production included. The owner accepted this. |
| A compromised asking agent | The watch shows the real command with its argument boundaries, the folder, the agent, the asking Mac, the items, the environment and every warning. The agent's purpose text is shown as the agent's text. The bouncer still checks the run. | The owner can misread a long command on a small screen. Long commands expand; the second tap shows the warnings again. |
| A misleading command or a hidden delete | A `delete` action, `data_loss` and `irreversible` are Deny-only; an unclear command shows "Apassy can't tell what this command does" | An unclear command that deletes data, which the classifier does not see, can be allowed once. |
| Repeated requests | No bulk approval, no automatic approval, no notification action, one interaction per question | Fatigue. The second tap slows production runs and runs with a serious risk flag. |
| A relay or a question-key holder | The policy, the watch answer and the settle are signed; the Mac checks eligibility again when the answer arrives | Denial of service: the relay can drop the extension, so the watch shows Open on iPhone only. |
| A relay that strips `card_ext`, working with a holder of the question key | A reader confirms a question that it received with an extension only from a signed settle v2. No pinning: a reader cannot know that a record should have had one. | The relay can list the question without its extension and serve a forged, unsigned settle v1. Old and new iPhones and Macs then show a false "Answered on …". This is display only, as it is today for every question: the asking Mac's decision and the watch are not affected (the watch shows no answer controls without an extension). |
| A relay that moves or replays a watch answer | The outer AAD binds the stamped device; the Mac needs an exact device mapping; `time` ±60 s, the digest, the policy hash, the queue deadline and the first winner | None known. |
| A removed or compromised watch | Removal tombstones the row and rotates the question key (ADR 0039 §8) | Until the asking Mac syncs the removal, the watch can still sign **new** answers with its keys (Deny, and Allow Once while it is unlocked on a wrist), not only replay old ones, for the questions that it can still read. |
| A watch key used for a lasting answer | Answer v2 has only `deny` and `approve`; answer v1 from a `watch` row is refused for every kind | None known. |
| A changed run after the watch showed it | Digest v2 and the policy hash are in the signed answer. The policy is fixed at publication; a joined call does not change it; the Mac rebuilds the policy when the answer arrives and needs the same hash. | None known. |
| A cloud-agent run | Cloud runs offer only `once` (`valid_answers: [once]`, `src/broker/run.rs`), so the watch can give nothing lasting; the card names the agent and shows its texts as the agent's; the bouncer still checks the run | A cloud-agent run gets Allow Once on the watch with one tap, unless the run is production or has a serious flag. The owner accepted Allow Once for every run with `once`. |
| A misleading purpose or request text | The card shows `why`, `risk`, `user_request` with its `request_source`, and the agent's purpose as the agent's text; the digest covers all of them | The owner can trust a text that the agent wrote. `request_source` says where the request text came from. |

The Mac cannot attest that watchOS checked the wrist (ADR 0039 section 3, "What the Mac cannot
verify"). It cannot verify the second tap either.

## The watch card

- Order of the controls: **Deny** first, then **Allow Once** when the signed policy is
  `allow_once`, then **Open on iPhone**. A Deny-only card has Deny and Open on iPhone.
- At the top: the agent, the asking Mac, and the time when it expires.
- A **Production** badge when the run or any item is production.
- One warning line for each flag, with the words of the table of decision 5 (for example
  `secret_output`: "The command could print the secret."), and for an unclear command ("Apassy
  can't tell what this command does."). An unknown flag name shows "Another warning: <flag>".
- The real command with its argument boundaries (one row per argument), the folder, the project,
  the items with their environment, the question's `why`, the run's `risk`, the `user_request`
  with its `request_source` (where the text came from), and the agent's purpose as the agent's
  text. The digest covers all of them. Long texts and commands expand; the answer controls follow
  the facts.
- The second tap (decision 5): Allow Once opens a confirmation screen with the warnings and the
  Production badge, then **Confirm** and **Cancel**. Confirm starts the one wrist check.
- After an answer: "Sent. Waiting for the Mac to confirm." Only a verified settle v2 shows
  "Allowed once" or "Denied". After 60 seconds or the expiry without it: "Not confirmed. Check on
  <Mac>."
- When the watch is inactive or in Always On, the card hides the command, the folder and the
  items.
- The watch keeps no history of run questions.

## Changes this needs

| Where | Change |
| --- | --- |
| `relay-questions-v1` | Section 22: `card_ext`, `card_ext_v`, body v2, watch answer v2, settle v2, verification, limits, compatibility, vectors |
| Relay (`apassy-relay`) | Team schema 9: the extension columns of `question`; body v2; `card_ext_v`; the list field (SPEC section 25.13) |
| Broker (Mac) | Keep `action_known` for a run (computed as in "Unclear commands"); classify capture commands (`Ask::Command`) like runs, with their action and flags, and keep `read` and `action_known: true` for a file read (`Ask::File`); a declared action for each connector operation; `real_recipient` in the policy flags of a mail question |
| Broker queue (Mac) | The new `action_known` field of the waiting run is cleared in `template_of` (`src/broker/approvals.rs:677-687`), like the flags, so a joined call compares the same way and keeps the first run |
| `owner_auth` and the questions worker (Mac) | Publish the signed policy, only to a questions team with a live `watch` row; keep `card_ext_v` from every list result; accept answer v2 from a `watch` row (`deny` with `sign_key`, `approve` with `answer_key` after the recomputed policy has the same hash); keep refusing answer v1 from a watch; sign settle v2 |
| Questions worker (Mac): `400` | New behaviour: a body v2 refused with `400` drops the policy of that question only and is posted again as body v1 with the same `qid`; `card_ext_v` stays until the next list result. Today every `400` ends the post with "The relay did not take this question. Answer it on this Mac." (`src/questions/worker.rs:2286-2321`) |
| Mac texts of the old authority | The texts that state the old authority of a watch ("It cannot approve runs", or access requests only): `src/desktop/ui/sync/relay.rs:1641` (after a link) and `:6402` (`WATCH_CONFIRM_LINE`), `src/desktop/owner_check.rs:939,950` (the Touch ID reasons of a watch link), and `src/host/devices.rs:170` ("Access requests: Allow Once and Deny."). They get the text of ADR 0039 section 2 |
| `ios-core-v1` | Section 5.13: `watch_runs_list`, `watch_run_open`, `watch_run_prepare`, `watch_run_answer`, `watch_run_cancel_prepared`; section 5.10: settle v2 verification on the iPhone |
| Watch app | Run questions next to access requests; the card above; Open on iPhone |
| ADR 0039 | Decision 2, the section 3 table, the pairing text and the threat table point here |
| `relay-access-request-v1` | Section 4: what a watch answers |
| `push-gateway-v1` | Section 11: the watch lists run questions |

## What does not change

- Access requests on the watch (ADR 0039).
- Deleting, classifying an unconfirmed item, and every remembered answer: the iPhone or the Mac only.
- Card v1, its AAD and digest v2; answer v1 and settle v1 for the iPhone and the Mac.
- The watch holds no vault items and no secret values.

## Owner answers (2026-12-18)

1. **Which flags need the second tap:** the serious risks only ("Tylko poważne ryzyka"), as in
   decision 5. The other flags show a warning with one tap.
2. **An unclear command alone:** a warning, no second tap ("Nie, tylko napis").
