# Requests through Apassy Connect v1

A device of an Apassy Connect account gets the requests of a vault without a code: it asks
through the synced vault, and the owner allows its exact keys once on the Mac that holds the
requests. The requests then go through the account tunnel ([connect-tunnel-v1](connect-tunnel-v1.md)).

Source: `src/relay/requests.rs`, `src/vault/requests.rs`, `src/host/requests.rs`,
`src/connect/dial.rs`, `ios/ApassyCore/src/core/requests.rs`. Operations:
[mac-core-v1 devices](mac-core-v1/devices.md) and [ios-core-v1](ios-core-v1.md) section 5.17.

## 1. What stays the same

- The questions team is on the asking Mac's **own node** ([node-pairing-v1](node-pairing-v1.md)).
  This contract makes no hosted questions team.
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
| `requests-off-v1:<device uuid>` | any device with the open vault | `{"v":1,"off":true\|false}` (section 9) |

A name has only lowercase letters, digits, `-`, and `:`. A value that did not change is not
written again, because a new trust record ends the open scoped access of the vault.

An ask, a route, and a link are signed: `{"v":1,"body":"<JSON text>","account_key":"<b64u>","signature":"<b64u>"}`.

- The signature is of the account device key, over `apassy-connect requests v1`, `ask`, `team`, or
  `device`, and the body text, joined with one `0x00` byte ([connect-account-v1](connect-account-v1.md)
  section 5).
- The record counts only while that key is in the **verified** device list of the account, and
  only for the vault ID, the account ID, and the Connect origin in its body.
- Any other record is left out without an error. A device name never decides anything.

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
6. Writes the route, the trusted device row, its number, and the link of section 5.1, turns the
   requests on, and closes the ask.

A row is found by its relay key. The same relay key with another answer key or kind is refused.
When step 6 fails for a new device, the Mac removes the device from the team again, and its number
from the vault.

`requests_refuse` closes the ask. It adds and removes nothing.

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

## 7. A second Mac

A second Mac asks as an iPhone does, without an answer key, after an owner check on that Mac. The check
covers the Connect origin, the account, and the questions team that the vault names (`AskRequests`), and
its text names no relay. Another account or team after the check is `changed`, and no ask is written. An
ask gives no right: the owner allows the Mac on the other one (section 5). Its host opens a dialer with the account
session: the tailnet first, then the Connect dial, with the rules of ios-core-v1 section 5.15. The
dialer closes when the vault locks. A pinned address of another node is never dialed with an account
of another origin.

## 8. The Apple Watch

A watch has no account key and opens no dial.

1. The watch makes an offer. The paired iPhone puts it into an ask, signed by the account key of the
   iPhone.
2. The owner allows the exact keys of the watch on the Mac.
3. The iPhone seals the question handoff and the route to the relay key of the watch (P-256 ECDH
   with a new key, HKDF-SHA256 and ChaCha20-Poly1305, info and AAD `apassy-connect-watch-handoff-v1`). Only that
   watch opens it. `not_ready` until the Mac allowed the watch and the vault synced.
4. The watch checks its own row and keys, and makes its replica.

The iPhone can take the ask of the watch back (`requests_watch_cancel`) while no Mac answered it. It
needs the offer that the watch signed. The open ask must have the same relay key and answer key, and
the account key of this iPhone. An ask of another iPhone stays. After an allowance there is nothing to
take back: the owner removes the watch on the Mac.

The iPhone forwards the relay requests of the watch. It forwards only to the origin and the pin of
the team that it uses itself, and only these paths: the sign-in, `GET /v1/questions`, one question
and its answers, the push handle, and the watch's own removal. The watch signs its own answers, so
the iPhone cannot answer for it. The iPhone sees the short-lived relay token of the watch.

Without the iPhone the watch reaches the Mac only through the direct route of
[ios-core-v1](ios-core-v1.md) section 2.1.

## 9. The switch of one device

No record means on. A record that cannot be read means off.

- **Off** keeps the trusted device row, its keys, its number, and the keys of an Apple Watch.
- A Mac refuses each answer of a device that is off: when it reads the answer and again when it
  applies it. This is true for access requests, commands, credentials, mail, and the feed.
- An iPhone that is off reads no question key, shows no requests, and ends its pushes.
- **On** needs a fresh owner check on a Mac. On the iPhone the app asks for Face ID first; the core
  does not check it.

The switch is a preference, not a revocation. Its record has no signature, and the newest write wins,
so a device with the open vault can turn itself on again. For a lost device use Remove, which ends the
trust and changes the question key. The apps say this at the switch.

## 10. Limits

- The asking Mac must be awake and online. No other computer stores its requests.
- An ask, an allowance, and the switch arrive with the next sync of the vault.
- A Mac of version 0.5.30 does not know the switch and accepts answers of a device that is off.
  Update all Macs of the vault.
- The relay of the node does not know the switch. The Mac refuses the answer instead.
- The replica on an Apple Watch does not learn that the watch is off. Its answers are refused.
- Each written record ends the open scoped access of the vault.
