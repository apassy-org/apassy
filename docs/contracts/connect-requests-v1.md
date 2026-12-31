# Requests through Apassy Connect v1

A device of an Apassy Connect account gets the requests of a vault without a code: it asks
through the synced vault, and the owner allows its exact keys once on the Mac that holds the
requests. An iPhone that is allowed can allow its Apple Watch itself with Face ID (section 8.1). The
requests then go through the account tunnel ([connect-tunnel-v1](connect-tunnel-v1.md)).
Each further Mac that the owner allowed then serves its own requests (section 7.1).

Source: `src/relay/requests.rs`, `src/relay/requests/watch.rs`, `src/vault/requests.rs`, `src/host/requests.rs`,
`src/connect/dial.rs`, `ios/ApassyCore/src/core/requests.rs`,
`ios/ApassyCore/src/core/mac_queues.rs`. Operations:
[mac-core-v1 devices](mac-core-v1/devices.md) and [ios-core-v1](ios-core-v1.md) section 5.17.

## 1. What stays the same

- The questions team of the vault is on the **node of one Mac** ([node-pairing-v1](node-pairing-v1.md)).
  This contract makes no hosted questions team. The own queue of another Mac (section 7.1) is a team on
  the node of that Mac.
- Requests, answers, digests, and the question key are those of
  [relay-questions-v1](relay-questions-v1.md) and
  [relay-access-request-v1](relay-access-request-v1.md).
- Connect gets no new route and no new data. It sees the vault ciphertext and the TLS records of
  the tunnel, as before.
- The vault schema does not change. Pairing with a code, self-hosted relays, and the pairings of
  version 0.5.30 keep working as they are.

## 2. The records

The records are rows of `vault_secret`, so only devices with the open vault read them. The newest
write of a row wins. A row is never deleted; a closed one has the value `{"v":1,"closed":true}`.

| Name | Written by | Content |
| --- | --- | --- |
| `requests-ask-v1:<id>` | the device that asks | an ask (section 4) |
| `requests-team-v1` | the Mac that holds the requests | the route (section 6) |
| `requests-device-v1:<device uuid>` | the Mac that allowed the device | the link to its account device (section 5.1) |
| `requests-mac-v1:<mac uuid>` | the Mac that serves its own requests | its own queue (section 7.1) |
| `requests-off-v1:<device uuid>` | any device with the open vault | `{"v":1,"off":true\|false}` (section 9) |
| `requests-grant-v1:<id>` | the iPhone that asks for its watch | the owner's Face ID for that ask (section 8.1) |
| `requests-revoke-v1:<hex SHA-256 of a key>` | any device with the open vault | the end of a watch key (section 8.2) |
| `requests-removed-v1:<hex SHA-256>` | each Mac that asks | it has the revoke, and the key is in its team no more (section 8.3) |
| `requests-switch-v1:<device uuid>` | the iPhone | the watch that this iPhone turned on, or a watch that it turned off (section 8.4) |

A name has only lowercase letters, digits, `-`, and `:`, and at most 96 bytes. A value has at most 8 KiB,
and one read selects the 256 newest records for a prefix and returns them in name order. A value that did not change is not
written again, because a new trust record ends the open scoped access of the vault.

An ask, a route, and a link are signed: `{"v":1,"body":"<JSON text>","account_key":"<b64u>","signature":"<b64u>"}`.

- The signature is of the account device key, over `apassy-connect requests v1`, `ask`, `team`, or
  `device`, and the body text, joined with one `0x00` byte ([connect-account-v1](connect-account-v1.md)
  section 5).
- The record counts only while that key is in the **verified** device list of the account, and
  only for the vault ID, the account ID, and the Connect origin in its body.
- Any other record is left out without an error. A device name never decides anything.

The record of a queue has the same form with the tag `mac` and one more field, `key_signature`
(section 7.1). A removal has that form too, with the tag `removed`. A grant has the signature of the
answer key of the iPhone instead.

## 3. The key that waits

A device that asks for the first time makes a new P-256 relay key. The vault keeps it as a local
`relay_membership` row with the purpose `requests-ask` and the placeholder team `t_requestask`.
The row never syncs, is no questions membership, and makes no relay call. A second ask uses the
same key. A paired device asks with the relay key that it has. A key of a removed device is never
used again.

**A cancel keeps the key.** `requests_ask_cancel` closes the ask and nothing else: a Mac can have
allowed the key before the cancel reaches it, and only this device has the key. Without an allowance the
state is `off`, and a later ask uses the same key. Only the key of a removed device goes.

**An allowance wins over a cancel**, in each order of the cancel, the sync, and the route:

| The allowance | After the cancel |
| --- | --- |
| is on this device with its route | The device takes the route: `on`. |
| is on this device without its route | `waiting` for `sync`, then `on`. |
| comes with a later sync | `off` until then, then `on`. |

The owner turns the requests off with the switch (section 9), or removes the device on the Mac. An app
reads the state again after a cancel and never assumes `off`.

## 4. The offer and the ask

An **offer** is `{"offer":"<JSON text>","key_signature":"<b64u>"}`. The text has `v`, `kind`
(`iphone`, `watch`, or `mac`), `name`, `sign_key`, `answer_key`, and `at`. The relay key signs it
over `apassy-connect requests-key v1`, `offer`, and the text, which proves that the device holds
the key. The account key never signs that tag.

- An iPhone and an Apple Watch need an `answer_key` that is not the relay key. A Mac has none.
- An offer and an ask end after 30 days. `at` can be a short time ahead of the reader's clock.

An **ask** has `v`, `vault_id`, `account_id`, `origin`, `offer`, and `at`. Its `<id>` is the first
16 hex characters of the SHA-256 of the relay key, so a device that asks again replaces its own ask.

## 5. The owner allows an ask

Only the Mac that holds the requests, or that can start to hold them, shows an ask. The app gives
back the fingerprint and the revision of the row that the owner saw. The revision is a hash of the
id, the kind, the name, the relay key, the answer key, and the account key of the ask, because the
fingerprint alone does not show a change of the relay key or the answer key. `requests_allow`:

1. Compares both with the ask of now: another one is `changed`. Then it reads the signed device list
   from Connect again. Without an answer nothing happens.
2. Asks for a **fresh** owner check. The check covers the team, the name, the kind, the relay key,
   the answer key, and the account key.
3. Starts the node, and makes the questions team on it if there is none.
4. Reads the device list and the ask again. Another key, kind, or name, or an account key that left
   the account during the owner check, is `changed`. It compares the ask once more in the step that
   writes.
5. Adds exactly that relay key to the team: this Mac makes a device link, redeems it for the key,
   and confirms it. The same key again gives the same device number.
6. In one vault transaction, writes the route, the trusted device row, its number and the link of
   section 5.1, turns requests on and closes the ask.

A row is found by its relay key. The same relay key with another answer key or kind is refused.
If step 6 fails, the transaction rolls back. A new device gains no trust, a paired device keeps its
previous settings and the ask stays open. Team enrollment in step 5 is separate. For a new device
the Mac tries to undo that enrollment unless the vault now trusts the device with that number.

`requests_refuse` closes the ask. It adds and removes no device. The refused ask of a watch with a grant also ends
the keys of that watch (section 8.1).

### 5.1 The link to the account device

The relay key of a device is not its account key, so the row alone does not say which device of the
account it is. The Mac that allowed or moved a device writes the link. It has `v`, `vault_id`,
`account_id`, `origin`, `device` (the UUID of the row), `sign_key` (its relay key),
`device_account_key` (the account key that signed the allowed ask), and `at`.

A link holds only for the live row with exactly that relay key, and only while both account keys are
in the verified device list. An Apple Watch never gets one: its ask has the account key of its iPhone.
The link only joins two rows of a list. No check of an answer or an ask reads it. A version without
links shows two rows.

## 6. The route

The route has `v`, `vault_id`, `account_id`, `origin`, `team_id`, `relay_url`, `pin`, `alt`,
`mac_key`, and `at`. A device takes it only when all of these are true:

- the team is the questions team that the vault names;
- `mac_key` is the relay key of a live trusted Mac with a number in that team;
- the address has a pin, and its tunnel route goes through the origin of the account;
- the vault has a trusted device row with this device's exact relay key and a number in that team.

The change of the membership is one transaction. It never takes a membership whose key this device
does not hold, and it leaves relay sync as it is. A device that is in the team already takes only
a new pin and new addresses. The Mac that holds the team never takes an address from the record.

The Mac writes the route again when its pin or its addresses change. While its tunnel is away for a
moment, it keeps the earlier tunnel route.

### Move from a hosted team

A version 0.5.30 pairing through a hosted relay stays there until the owner moves it. Each paired
device asks with the keys that it has. The old relay can know a device that did not reach this vault
yet, so the Mac reads the device list of the **old team** two times. `requests_move`:

1. Reads the signed device list of the account and the asks. Each paired device must have an open ask
   with exactly its keys.
2. Reads the old list for the first time, and compares it with the vault. Until here the owner is asked
   nothing.
3. Asks for one **fresh** owner check. It names the old team, the devices, and their relay keys.
4. Starts the node, then reads the device list of the account, the asks, and the vault again.
5. Adds the same keys to a new team on this Mac's node.
6. Reads the old list for the second time. It must have the same device numbers with the same keys. A
   new name is no change.
7. Compares the devices, the keys, and the asks once more in the step that writes the numbers and the
   links. Then it changes the team once, and writes the route.

A device that the owner no longer uses never asks, so it holds back the move. The owner can remove it
instead. The move is ready after the relay confirmed the removal and no other device is missing. A
device that only the old relay knows has no row on this Mac, so it cannot be removed here.

The move stops, and the requests stay where they were, when:

| Condition | Code |
| --- | --- |
| A paired device did not ask with its keys. | `not_ready` |
| The old list has a device that this vault does not know with this number and key, and that did not ask with this key. In a team that also syncs the vault, a device that sent no answer key and that the vault never trusted only syncs: it does not stop the move. | `not_ready` |
| The old relay did not answer, its list is not complete or not clear, this Mac is not in it with its own key, or this Mac may see only a part of the team. | `devices_unread` |
| Between the reads a device joined, left, or got another key, or an ask, an account key, or the team changed. | `changed`, or `not_ready` when a device does not ask any more |
| No paired device is on a hosted team any more. | `changed` |
| The owner cancels before the team changes. | `cancelled` |

An old relay that ended this service (`410`) has no list, and no request goes through it any more. That
does not stop the move. It must say the same at both reads.

After the change of the team nothing makes the move fail: a route that was not written then is written
by the next tick. This Mac leaves the old hosted team when that team is only for requests. It does not
remove the other devices from it. After a failure the new team stays on the node without use.

After a successful move, the Mac retires its old trusted device row if no local membership still
uses that key. The removal syncs with the vault. A key still used for vault sync keeps its row.
The Mac identifies its old row by its signing key, so another Mac with the same name keeps its
pairing. The question key stays the same. If the cleanup write fails, the old row may remain in
Devices even though the move succeeded.

## 7. A second Mac

A second Mac asks as an iPhone does, without an answer key, after an owner check on that Mac. The check
covers the Connect origin, the account, and the questions team that the vault names (`AskRequests`), and
its text names no relay. Another account or team after the check is `changed`, and no ask is written. An
ask gives no right: the owner allows the Mac on the other one (section 5). Its host opens a dialer with the account
session: the tailnet first, then the Connect dial, with the rules of ios-core-v1 section 5.15. The
dialer closes when the vault locks. A pinned address of another node is never dialed with an account
of another origin.

### 7.1 Each Mac's own queue

The questions team of the vault is the **primary** route. A Mac that the owner allowed in it serves its
own requests from a second team on its own node, so they do not need the first Mac. In the operations of
the iPhone such a team is an `own_queue`.

**Start.** The Mac needs all of these. No new owner check is asked:

- a live row and a number in the questions team that the vault names, on the pinned node of another Mac;
- its own account key in the verified device list;
- the first time, the link of section 5.1 for exactly that account key. A Mac that only a code paired has
  none, and asks through the questions team as before.

The Mac makes the team with the relay key that it has already. The membership is a local
`relay_membership` row with the purpose `requests-mac`, and never syncs. The Mac adds each other live
device that has a number in the questions team, by its exact relay key. A device that is off keeps its place.
A device that cannot be added now does not hold back the others. Without a Connect route the Mac writes no
new record, and the earlier one stays.

**The record** `requests-mac-v1:<mac uuid>` is
`{"v":1,"body":"<JSON text>","account_key":"<b64u>","signature":"<b64u>","key_signature":"<b64u>"}`.
The body has `v`, `vault_id`, `account_id`, `origin`, `primary_team`, `mac` (the UUID of its row), `mac_key`,
`team_id`, `relay_url`, `pin`, `alt`, `devices`, and `at`. `devices` has `{key, number}` for each device of
the team, the Mac included: its relay key and its number there. Two signatures cover the body:

- `signature`: the account key of the Mac, over `apassy-connect requests v1`, `mac`, and the body;
- `key_signature`: the relay key `mac_key`, over `apassy-connect requests-key v1`, `mac`, and the body.

The numbers are only in this record, not in the synced device rows.

**A device uses the queue** only while all of these are true:

- both signatures verify, and the account key is in the verified device list;
- the vault, the account, and the origin are its own, and `primary_team` is the questions team that the
  vault names;
- `mac` is a live trusted Mac with exactly that relay key and a number in the questions team;
- the address has a pin and a tunnel route through the origin of the account;
- the device has a live row, a number in the questions team and in the record, and its requests are on.

It uses the relay key that it has. The core of an iPhone reads this proof again right before an answer
goes out. In the queue only the Mac and the device itself count, so a card of another asker is not shown.

**Changes and end.** The tick of the Mac brings the team to the live devices, and writes the record again
when a device, the pin, or an address changed. A removed device leaves the team only in a pass in which
every other device has a known number. Before that its answers do not count, because its row is gone.

The Mac drops its local queue membership when it takes over the questions team, leaves Connect,
loses or changes its questions key, or is removed. It can use the primary team again only if it still
belongs to that team and is trusted. While the questions team moves, the membership can stay out of use.
The end does not delete, close, or rewrite the record. Other devices leave it out when a condition above
fails, such as after the account key left the account. Until then such a queue can show as a Mac that does
not answer.

**Earlier versions.** A version without this record ignores it. It does not get the requests that a Mac
sends through its own queue. A vault without such a record works as before.

## 8. The Apple Watch

A watch has no account key and opens no dial.

1. The watch makes an offer. The paired iPhone puts it into an ask, signed by the account key of the
   iPhone.
2. The owner allows the exact keys of the watch: with Face ID on the iPhone (section 8.1), or on the Mac.
3. The iPhone seals the question handoff and the route to the relay key of the watch (P-256 ECDH
   with a new key, HKDF-SHA256 and ChaCha20-Poly1305, info and AAD `apassy-connect-watch-handoff-v1`). Only that
   watch opens it. `not_ready` until the Mac allowed the watch and the vault synced. `not_allowed` after the
   Mac refused the ask: the owner can ask again on the iPhone.
4. The watch checks its own row and keys, and makes its replica.

**The other Macs.** The sealed body also has `queues`: one entry `{mac, mac_number, number, team_id,
relay_url, pin, alt}` for each own queue (section 7.1) that holds for the watch. A body with queues has
`v` 2. Without one it has `v` 1 and no `queues`, as before. The apps call these entries the Macs of the
handoff. The watch has no account, so it does not check the records: the iPhone did that when it sealed
the body. The watch keeps the queues and the device UUIDs of the last handoff in the local record
`requests-watch-v1` of its replica, at most 8 KiB. When the queues do not fit, the last ones are left out;
the primary route stays. The next handoff replaces all of them.

**New keys.** `requests_watch_revision` on the iPhone changes when the account or its verified devices, the
questions team, the question key, a device row, a switch, the route, or a queue record changes. After a read
of the requests the iPhone app compares it, and sends an open watch the message `refresh`, which holds no key.
The watch then asks for its handoff again, after an answer that runs. A watch that is away gets the message at
a later read, and asks by itself when it opens. Until the new handoff the watch uses the earlier one.

The iPhone can take the ask of the watch back (`requests_watch_cancel`) while no Mac answered it. It
needs the offer that the watch signed. The open ask must have the same relay key and answer key, and
the account key of this iPhone. An ask of another iPhone stays. After an allowance there is nothing to
take back: the owner turns the watch off on the iPhone (section 8.2), or removes it on the Mac.

The watch sends `cancel` with its offer to the iPhone. The answer is `cancelled` (the ask is closed in the
vault of the iPhone), `not_pending` (no ask is open, so a Mac can have allowed the watch), `not_allowed` (the
ask has other keys or is of another iPhone, and stays), or an error text. `cancelled` does not wait for the
sync, so a Mac can still allow the ask until the sync brings the cancel. An ask with a grant (section 8.1) ends
its keys, so the cancel then also removes a watch that a Mac allowed in between. After an error or no answer
the ask can still be open.

The offer, the ask, the cancel, the handoff, and the forwarded requests need Apassy open on the iPhone, with
the vault of the watch unlocked. The iPhone keeps no message for later. A lock ends a forwarded request.

The iPhone forwards the relay requests of the watch. It forwards only to the origin and the pin of
a team that it uses itself, which is the primary route or a queue that holds now, and only these paths: the sign-in, `GET /v1/questions`, one question
and its answers, the push handle, and the watch's own removal. The watch signs its own answers, so
the iPhone cannot answer for it. The iPhone sees the short-lived relay token of the watch.

Without the iPhone the watch reaches a Mac only through the direct route of
[ios-core-v1](ios-core-v1.md) section 2.1.

### 8.1 The owner allows the watch on the iPhone

The switch of the iPhone app needs no code and no click on the Mac. The iPhone writes the ask of the watch
and, in the same transaction, a **grant**: `{"v":1,"body":"<JSON text>","signature":"<b64u>"}`.

- The signature is of the **answer key** of the iPhone (Secure Enclave, P-256, DER), over
  `apassy-connect watch-grant v1`, `watch`, and the body, joined with one `0x00` byte. The app asks for a
  **fresh Face ID** for this one signature. No answer and no other record has this tag.
- The body has `v`, `vault_id`, `account_id`, `origin`, `team_id`, `mac` and `mac_key` (the Mac that holds
  the requests), `iphone` and `iphone_number`, `ask`, `sign_key` and `answer_key` (of the watch), `name`,
  `offer` (the SHA-256 of the whole signed offer), `attempt` (16 random bytes, hex), `at`, and `expires_at`.
- The core gives the app the exact bytes to sign. Before it writes, it builds the text again from its own
  rows, and checks the signature with the answer key of its own live row.
- A grant counts for **10 minutes**. It goes with two syncs: the iPhone sends the vault at once, and the Mac
  reads it with its next round. iCloud Drive can need some minutes for that. A shorter time would show the
  ask on the Mac without a need. A Mac that sleeps longer shows the ask.

The Mac that the grant names uses it **in place of the owner's click** of section 5, and only there. Steps 1
and 3 to 6 stay as they are, and the Mac checks the grant again in the step that writes. It builds the
text from its own vault and compares the whole text. It takes only the iPhone, the attempt, and the time from
the record. All of these must be true:

- the ask is of a watch, holds now, and has the same time as the grant;
- the iPhone has a live row of kind iPhone, its requests are on, it has a number in the questions team, and
  its answer key is not its relay key;
- the account key of the ask is the one that the link of section 5.1 names for that iPhone;
- the keys of the watch have no row, and were never removed or revoked. So a grant counts once.

In any other case the grant does nothing: the ordinary ask waits for the owner's click, also on a Mac of an
earlier version, which ignores the record.

**A refused or cancelled ask spends its grant for good.** When no row has the keys of the watch, the step that
closes the ask also ends both keys as in section 8.2. The old ask and the old grant together then allow
nothing, also in the 10 minutes and with a click. The iPhone shows Removing until the Macs confirmed it, and
then that the watch was not allowed. An ask without a grant (section 8) can be sent again with the same keys.

The owner gate has an action of its own for this (`AllowWatchByGrant`). No prompt opens, an open owner window
is not used, and none starts. The answer key gets no other right: an answer of the feed cannot allow a
device. A grant does not turn on a setting of the Mac. It needs a questions team that is on the node of this
Mac already: the Mac checks that before the node step and after it, and a grant never makes a team or moves
one. The Mac writes the Activity line `requests-watch-allow`.

Every attempt has new keys. The core refuses an offer with keys that the vault saw before
(`already_exists`), and refuses a new attempt while an earlier watch of this iPhone is allowed, or while any
watch of the vault is not removed yet. The keys of an earlier attempt that nobody allowed are revoked with the new one.

### 8.2 The end of a watch

**Off** on the iPhone asks for a confirmation, and for no Face ID, because it only takes authority away. It
writes one record for the relay key of the watch and one for its answer key, and closes the ask and the
grant, in one transaction. The record counts by its **name alone**: a damaged or changed value still
ends the key, and no write takes the end back.

**Who may revoke:** each device with the open vault. The record has no signature. Such a device can already
remove a row of the vault, and the worst that a wrong revoke does is that the owner turns the watch on again.

**A revoke is about a watch only.** With the key of an iPhone or a Mac in it, the record says nothing about that
device: its answers count, it stays in the relay, and no switch shows it. The core refuses to write one for the
key of a live iPhone or Mac (`invalid_input`).

From the moment that a Mac has the record:

- it refuses each answer of the key when it checks the answer and again when it applies it, also before it
  removed the row. A Deny is refused too;
- an access that this watch allowed and that no run used yet ends;
- no grant, ask, or code brings the key back. The end wins in each order of the syncs, a restart, and a cancel.

The next tick of each Mac then removes the row, rotates the question key (as a removal on a Mac does),
revokes the device in the teams of its node, and writes the Activity line `requests-watch-off`. The
iPhone tries at once to take the watch out of each team that it can reach (`DELETE /v1/devices/{number}`),
and tries again after a sync. The answer to that call is no confirmation.

The setting `requests-off-v1` of section 9 is a preference that can be turned on again. It is not this Off.

### 8.3 When the watch is off

A relay keeps the stored answers of a device that was removed. A Mac that did not sync the revoke yet can
therefore still take an old Allow once, also after the watch left the relay. So **each Mac that asks** must say
that it has the revoke.

A Mac says it with `requests-removed-v1:<id>`; the `<id>` is the SHA-256 of its relay key and the hex SHA-256
of the revoked key. The body has `v`, `vault_id`, `account_id`, `origin`, `mac`, `mac_key`, `team_id`, `listed`,
`revoked`, and `at`. It has both signatures of a queue record (section 7.1), with the tag `removed`. A Mac
writes it only when no row of the key is live in its own copy of the vault:

- **with a team on its node** (the questions team, or its own queue), after it took the key out and read the
  device list again without it: `listed` is `true`, and `team_id` is that team;
- **without a queue of its own** (section 7.1), with the next tick after the sync: `listed` is `false`, and
  `team_id` is the questions team. It reads no relay.

The iPhone shows **Off** only when all of these are true. Until then it shows **Removing…**, also after a
restart, offline, or while one Mac is away:

- the revoke is there, and no row of the key is live;
- the Mac of the route confirmed it for the questions team, with `listed`;
- each other live Mac with a valid queue record confirmed it for the team of that queue, with `listed`, and its
  queue record does not name the key;
- each other live Mac with a number in the questions team confirmed it, with or without `listed`.

While one of them is missing, the iPhone names it. The confirmation names the key, so it cannot be older than
the revoke, and no clock is compared. A Mac that the owner removed from Requests holds nothing back. A Mac that
cannot sign (an earlier version, or no Apassy Connect account) never confirms: update it, or remove it. A Mac
without a number in the questions team is not asked, and its queue record does not count (section 7.1).

A removal belongs to the vault and not to one iPhone. When the iPhone that started it is removed from
Requests, or comes back as a new device, each iPhone with the vault still shows it and can take the watch out
of the teams that it reaches.

### 8.4 The switch and the watch that it is about

The switch record keeps the watch of the last attempt: its keys, its name, the attempt, whether it is on, and
whether the removal finished. A second device that reads it gets no right from it. For the Off of a watch that
no switch turned on, the record has the UUID of the row of that watch. A revoke of the key wins over a record
that says on.

The watch sends the hex SHA-256 of its relay key with its connection report. The switch is **On** only while
the connected watch reports the key of a live row with a number in the questions team, and reports that it has
the keys of the vault.

**A watch that may answer never reads as Off.** When the connected watch says nothing of its key (an earlier
version, or not started since), or has the key and no open vault, the state is **registered**: a watch is
allowed, and this one did not confirm that it is the one. When the connected watch surely is another one, its
own switch can be off, and the app names each other watch that is allowed or not removed yet, with an Off of
its own. This needs no live row of the iPhone. Nothing ends or registers such a watch without the owner.

A watch that was turned on here ends without the owner, as in section 8.2, when:

- no watch is paired with the iPhone any more. Only an activated session counts;
- the paired watch reports another key or none. A watch that never confirmed its keys gets two minutes from
  the attempt, because an earlier report can arrive late.

A watch without this field in its report, or without Apassy, ends nothing. **A watch that was added with a
code or a click on a Mac keeps working**, shows On when its key matches, and is never registered again or
removed without the owner. A new, reset, or other watch is off, and never turns on by itself.

**One watch at a time.** An iPhone talks only to the watch that is active. An owner with two watches uses the
one that was turned on last: with the other one on the wrist, the first one is ended.

The identity ends a watch only while the vault is open on the iPhone. In another vault it ends when the owner
opens that vault.

**Registered is not reachable.** The switch says nothing about the way of the requests. Through Connect they
reach the watch only while Apassy is open and unlocked on the iPhone. The app shows the last contact with a Mac
only from an answer of a Mac that this iPhone passed on to the watch. The reach of the watch
itself (`WCSession.isReachable`) is no such contact.

## 9. The switch of one device

No record means on. A record that cannot be read means off.

- **Off** keeps the trusted device row, its keys, its number, and the keys of an Apple Watch.
- A Mac refuses each answer of a device that is off: when it reads the answer and again when it
  applies it. This is true for access requests, commands, credentials, declarations (ADR 0053), mail,
  and the feed. An iPhone that is off also does not count as one that can approve a declaration.
- An iPhone that is off reads no question key, shows no requests, and ends its pushes.
- A Mac that is off shows no request of another device and sends no answer to one. It also shows no
  agents and no activity of the other Macs. Its own requests still go out, and it answers them itself.
- **On** needs a fresh owner check on a Mac. On the iPhone the app asks for Face ID first; the core
  does not check it.

The switch is a preference. Its record has no signature, and the newest write wins,
so a device with the open vault can turn itself on again.

For a lost device, use both removal actions where applicable.

- **Remove from Account** revokes the device's Connect access and closes its Connect tunnels.
  It leaves local copies of vaults and the separate Requests pairings in place.
- **Remove from Requests** removes the trusted device and rotates the question key in the open vault.
  Repeat this in each affected vault. Each Mac checks its local vault when it applies an answer.
  A Mac that has yet to sync the removal may still accept an answer. Removing a watch from
  Requests does not revoke the account access of its paired iPhone.

## 10. Limits

- The asking Mac must be awake and online. No other computer stores its requests. A Mac without its own
  queue also needs the Mac that holds the questions team.
- An iPhone reads the feeds of the agents only through the questions team. A Mac with its own queue publishes
  its feed there, so the iPhone gets no new feed of that Mac, and cannot remove its exceptions.
- When a vault leaves an iPhone, or a watch forgets its replica, the device leaves each team that it can
  reach. The iPhone tries again while the app runs, until a lock or a suspend; the watch tries once. A Mac
  that is away can keep the device in its team until the owner removes it on a Mac.
- An ask, an allowance, and the switch arrive with the next sync of the vault.
- A Mac of version 0.5.31 or earlier does not know the switch and accepts answers of a device that is
  off. Update all Macs of the vault.
- The relay of the node does not know the switch. The Mac refuses the answer instead.
- The replica on an Apple Watch does not learn that the watch is off. Its answers are refused.
- Each written record ends the open scoped access of the vault.
- A Mac that has yet to sync a revoke may still accept an answer of the watch. The switch stays at Removing until
  that Mac confirmed it.
- Two Macs that end the same watch before they sync each make a new question key. The next sync gives both the
  newer one. Until then a device can fail to read a request of the other Mac, as after each removal of a device.
  A request that is open at that time does not come again under the new key: answer it on its Mac, or
  ask again.
