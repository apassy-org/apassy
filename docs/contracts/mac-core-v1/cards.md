# Cards

A native Mac answers service cards through the same owner check as run and
credential questions. See [the service interfaces](README.md) for `CardDesk`,
`CardTicket`, and the meaning of each terminal result.

`{"op":"cards"}` gives the waiting cards in arrival order. The reply contains:

- `questions`. Each card has an `id`, a `title`, a `source`, a list of plain-text
  `facts`, and `seconds_left`. `read_only` marks cards without live controls.
  `can_allow` says whether the owner can allow the request. `device` names the
  other Mac. `notification_key` identifies the remote request to open after a click.
  `rows` supplies plain-text `label` and `value` fields with a `kind` for each
  row. The kinds are `value`, `origin`, `recipient`, `target`, and `detail`. A
  `target` row contains an account, credential, or similar value that the panel
  shows in full. Each recipient gets its own row. The panel keeps `detail` rows in Details. It places
  `warnings` outside the scroll area and shows `mail_body` in a separate box.
  `choices` lists the plain-text `label` and `detail` of each account or
  access duration, or of each answer to a run of another computer. Its index
  identifies the selected choice. `default_choice` is the index of Allow Once when
  the card has several durations or answers; it is absent otherwise. `auto_start` gives the panel permission to start one
  automatic check when the card is visible.
- `request` (added 2026-12-27) is present for an access request and for a run of
  another computer. It has `agent`, `cloud`, `credentials`, `project` (or null),
  `folder`, `effect`, `production`, `environment`, `hosts`, `limited_to_hosts`,
  `why`, `purpose`, `purpose_is_mixed`, `note`, and `command` (absent for an access request). The panel
  shows it as the effect, then agent, credentials and hosts, then the words of the
  agent. `effect` is `read`, `change`, `deploy`, `delete`, `send_mail`, `capture`, or
  empty when the request names none. `limited_to_hosts` says whether Apassy gives the
  credential to `hosts` only; it is null for a run, which nothing limits. `purpose`
  has only words of the agent, and `note` only words of Apassy, by the rules of
  [questions](questions.md). `purpose_is_mixed` marks a sentence with words of both. The `rows` of such a card
  have only the rest (folder, variable, vault, identities), and the panel shows
  them in Details. A target of `request` or of these rows over the display limit
  still refuses Allow.
- `attempt`. The current or last answer attempt, or null. It uses the
  [questions attempt fields](questions.md). The card answer `allow` appears as
  `once` in the attempt.
- `interrupted_run`. The run ID whose automatic check ended or was blocked
  before it started for a service card, or null. Cards with `priority: true` go in front of this run. The run stays
  in the queue. It can also be the ID of a card of another computer whose
  automatic check a browser, AutoFill or platform card ended: Rust ends that
  prompt, so a touch meant for the new card cannot answer the other computer's
  request, and the panel moves to the new card as it does for a run.
- `interruption`. A number that grows each time Rust records an interruption, or
  null when `interrupted_run` is null. Two interruptions of the same run have
  different numbers, so the panel acts on each one once. The panel does not
  leave a run that the owner opened from the menu or a notification. See
  [fixtures/cards.json](fixtures/cards.json).

The first row of a group of target rows (`origin`, `recipient`, or `target`) has
the label; the next rows of the group have an empty label. The panel shows the
count in the label, for example "Recipients (10)". If the card
body does not fit, Allow waits until the last target value, including the last
untyped fact, was visible. The automatic check does not wait (owner decision
2026-12-18). Deny, Later, and Close do not wait.

While an automatic Touch ID check waits for a finger, the tray shows "Touch ID
to allow" beside the glyph in place of Allow, because a touch allows (owner
decision 2026-12-20). Allow comes back when the owner cancels the check or it
fails. The run panel does the same with Allow Once and ignores Return.

`{"op":"card_answer","id":9007199254740993,"answer":"allow"}` starts an attempt.
The reply contains `state: "checking"` and the numeric `attempt` ID. The
`deny` answer also returns an attempt because some requests need a service reply.
A read-only card cannot receive either answer. A second owner check cannot start
while a card check is active.

For a card with several accounts, the panel starts with no selection. The Allow
button becomes available after the owner selects an account. Send its zero-based
index in `choice` with the Allow answer. Rust binds the owner check to the action
for that index. A missing or invalid index is refused. The selection cannot change
during the check. A card with one account needs no index in the Allow answer.

A card with durations has a `default_choice` (added 2026-12-27). The panel shows
"Once" and sends that index without a selection of the owner. A longer duration
always needs a selection and its own owner check: Rust refuses an automatic check
with any other index.

Use `post_choice(card, choices)` to post an account list. An empty list returns
`Denied`. A single account behaves like `post` for that account. After
`try_take` returns `Passed`, `chosen()` gives the index for a choice card.
Other results leave `chosen()` empty. `is_busy()` reports a waiting service
card, a check that the owner started or acted on, or a run answer that started
its commit. Selecting Use Passphrase, first entering text, or submitting the
passphrase makes an automatic check the owner's. An untouched automatic check
and a local list entry that only waits do not make the desk busy.

Posting more than 256 facts returns `Denied`, which the service sees like an
owner refusal. The core keeps all facts for a
card that fits this count. If a target value exceeds the display limit of 2,000
characters, `can_allow` is false and Rust refuses Allow. An untyped service
fact can contain a target, so the same limit applies to every service fact.

The panel sends `auto: true` only for an eligible card at the front of the
queue: a service card, or the execution card of a run from another computer
that is not a cloud run (ADR 0030, amendment of 2026-12-18) and has no credential
without a confirmed environment (amendment of 2026-12-30), once for each
asking computer and run digest in a vault session. An access request also starts
by itself, for Allow Once only (ADR 0030, amendment of 2026-12-27). It does not
when it has more than four hosts: the panel folds a longer list, and Allow waits
until the owner opened it. Other local cards (mail, connect, credential requests)
keep their buttons. Browser debugging, cards with several accounts, and cards with
more than eight facts require an explicit answer. An automatic check cannot use an open owner window. If the
window covers an explicit click, the panel waits for the click. After an
explicit Allow, Rust can reuse the window for `fresh: false`. Rust applies the
existing browser gesture, AutoFill, browser debugging, or local owner policy
to the exact action. A successful fresh card check can open the owner window
under the existing policy. Mail task approvals always need a fresh check.

The panel requests the automatic check as soon as a card with `auto_start`
becomes visible. Only a request that follows an earlier owner check in the panel, or a
vault unlock, waits about one second first, so one touch cannot answer two
requests. It does not
retry `busy`. An accepted automatic
start can only occur once for each card, including if the owner opens it again
after Later. A busy reply before a check starts does not use this one start.

The owner check uses `subject: "card"` and puts the card ID in `question`.
Use the existing `owner_check_finish` operation. Three incorrect passphrases
end the check. A reply for a closed check cannot authorize anything.

A service card usually waits behind the displayed request. A browser or AutoFill
card ends an automatic run check that has not started its commit. The run keeps
its place and stays unanswered. The panel shows the service card first and can start its
check when the shared prompt is free. Later hides only the current card.

If the peer disconnects, the deadline passes, or the vault session changes,
Rust removes the card and discards later proof. The service checks its own
request again before it uses a proof. Its service keeps the secret values.

A mail task presents From, all recipients, Subject, Purpose, and the complete
body. Allow stays off until the end of the body is visible. Allow lets Apassy
decide individual sends.

`{"op":"notification_activation"}` reads one pending notification click. The
result contains `route: null` or a route with `kind` and an optional `id`.
The kinds are `run`, `credential`, `remote`, `history`, `history_activity`,
`updates`, `requests`, and `unlock`. A `history_activity` ID identifies an
activity, so the panel opens History without a decision ID. A click grants no
authority. `notification_activated` asks the notification watcher to check
for new clicks when the app becomes active.

## Requests from another Mac

A native Mac can send Deny for an execution question, and each approving answer that
the question offers. Allow Once is first and is the `default_choice`, so Allow and the
automatic check still mean one time. The other `choices` need a selection and their own
fresh owner check:

- **As Development** and **As Production** label the first credential without a confirmed
  environment. The `detail` names that credential.
- **Always** is the project answer or the production allowance for the kind of
  action of the run (ADR 0025, ADR 0048). The `detail` names the project, the kind of action,
  each credential that the answer covers, and that it covers every agent. A project answer
  covers no production credential. A production allowance is also a project answer for the
  other credentials of the run. The signed answer has no duration, so it stays until the owner
  removes it. It is not there for a delete, for a run with a credential without a confirmed
  environment, or when its `detail` is longer than the display limit.

The panel shows the `detail` of the selected answer again, in full, while its owner check waits.

A run of a cloud agent has only Allow Once. A run with one answer has no `choices`. The
asking computer checks each signed answer against its own question. The card
shows the command as one line. An argument that is not a plain word is quoted, and
a hidden character in it is escaped. The line has every argument, so the display limit of 2,000 characters does not
apply to the command and a longer command can receive Allow. The card limit
of 32,768 bytes bounds its size.
A native Mac can send a credential or dismiss a credential request. Credential cards supply
`credential_fields` in the required order. The `allow` request carries one
hex-encoded UTF-8 entry in `values` for each field. The values go through the
secret-input path, and the core seals the signed reply before submission.
The UI shows that an answer was sent. The origin decides whether it counts.

Scoped access cards use the duration choices from the
[relay access contract](../relay-access-request-v1.md). Every affirmative
answer requires a fresh owner check bound to its choice. The native item
detail calls `scoped_access_grants` with `item` for outstanding grants and
unused Allow Once permits on this Mac. The `available` field indicates whether
the grant meets the current execution checks. A grant remains revocable while
its project folder is unavailable.
It uses `scoped_access_revoke` with `item`, `id`, and `digest` to revoke the
specific grant displayed. Revocation makes outstanding delivery checks fail.
