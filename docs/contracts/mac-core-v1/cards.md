# Cards

A native Mac answers service cards through the same owner check as run and
credential questions. See [the service interfaces](README.md) for `CardDesk`,
`CardTicket`, and the meaning of each terminal result.

`{"op":"cards"}` gives the waiting cards in arrival order. The reply contains:

- `questions`. Each card has an `id`, a `title`, a `source`, a list of plain-text
  `facts`, and `seconds_left`. `read_only` marks a request from another Mac.
  `can_allow` says whether the owner can allow the request. `device` names the
  other Mac. `notification_key` identifies the remote request to open after a click.
  `choices` lists the plain-text `label` and `detail` of each account. The position
  in this list identifies the account. `auto_start` gives the panel permission to start
  a fresh owner check when it shows the card.
- `attempt`. The current or last answer attempt, or null. It uses the
  [questions attempt fields](questions.md). The card answer `allow` appears as
  `once` in the attempt.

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

Use `post_choice(card, choices)` to post an account list. An empty list returns
`Denied`. A single account behaves like `post` for that account. After
`try_take` returns `Passed`, `chosen()` gives the index for a choice card.
Other results leave `chosen()` empty. `is_busy()` reports a waiting service
card or active owner check. A local list entry that only waits does not make
the desk busy.

The panel sends `auto: true` only for an eligible service card at the front
of the queue. Browser debugging and cards with several accounts require an
explicit answer. An automatic check cannot use an open owner window. If the
window covers an explicit click, the panel waits for the click. After an
explicit Allow, Rust can reuse the window for `fresh: false`. Rust applies the
existing browser gesture, AutoFill, browser debugging, or local owner policy
to the exact action.

The owner check uses `subject: "card"` and puts the card ID in `question`.
Use the existing `owner_check_finish` operation. Three incorrect passphrases
end the check. A reply for a closed check cannot authorize anything.

A service card waits behind the displayed request. If the peer disconnects,
the deadline passes, or the vault session changes, Rust removes the card and
discards later proof. The service checks its own request again before it uses a
proof. A card contains display facts only. Its service keeps the secret values.

A mail task presents the complete recipient list, subject, and body. The panel
allows the owner to scroll through the task before the Allow button becomes
available. Allow lets Bouncer decide individual sends.

`{"op":"notification_activation"}` reads one pending notification click. The
result contains `route: null` or a route with `kind` and an optional `id`.
The kinds are `run`, `credential`, `remote`, `history`, `updates`,
`requests`, and `unlock`. A notification click opens a view and grants no
authority. `notification_activated` asks the notification watcher to check
for new clicks when the app becomes active.
