# Devices operations

The Mac core lists devices that can answer requests for the open vault. A device is
`ready` for 24 hours after the relay last saw its key. A device without a last contact
is `offline`. The current Mac has the ID `this` and state `this_mac`.
An ID of the form `q:<team>:<number>` identifies a relay device. An ID of the form
`local:<uuid>` identifies a trusted device with no relay device number.
`parent` is the ID of the only iPhone in the same team, when there is exactly one.
It is `null` when the parent iPhone is unknown. Linux sync nodes have an ID that
starts with `linux:` and `removable: false`. Disconnect them in the existing Vault
Sync settings in egui. Account-only rows have an ID that starts with `account:`
and `removable: false`. Revoke their account keys in Apassy Connect settings.

| Operation | Request fields | Result |
| --- | --- | --- |
| `devices` | None | `{devices, asks, move, can_add, add_note, pair, problem, problem_code, problem_reason}`. `asks` and `move` are in [Requests without a code](#requests-without-a-code). `pair` is what a new pairing can use, see [Pairing routes](#pairing-routes). `problem` is a short text that says why the devices paired with this Mac cannot reach it now, else null; it does not depend on remote access for agents. `problem_code` is its error code (`no_route`, `connect_setup`, `start_failed`, `io`, or `changed`), and `problem_reason` is the [reason](#reasons-of-no_route) of `no_route`; both are null without them. `remote_retry` starts the node again. Each row has `id`, `name`, `kind`, `answers`, `state`, `last_seen`, `removable`, `parent`, `requests` (`on`, `off`, or null for a row that has no switch), and `account_device` ([below](#one-row-for-one-device)). |
| `device_remove` | `id`, optional `watches` array of Watch IDs in the same team as the iPhone | `{}`. The vault revokes local trust and changes its question key. A row is `removing` until the relay confirms removal. A failed relay removal shows `not_removed`. Call again with the same ID to retry. This operation uses no owner check. |
| `pair_start` | `kind`: `iphone` or `watch`; optional `route`: `this_mac` or `relay` | `{pairing, step: "code", expires_at, via}`. Without `route`, the route of the present team, else `relay`. `via` lists the routes that this code carries: `tailscale` and `connect` for `this_mac`, `relay` for `relay`. The iPhone route can turn on this Mac's node or a hosted questions team after an owner check. With `this_mac` it can block up to 60 seconds after that check. The Watch route needs an active hosted questions team and a handoff channel. |
| `pair_code` | `pairing` | Secret reply `{link}`. Use `callSecret` and keep the link in erasable bytes for QR rendering. |
| `pair_status` | `pairing` | `{step, words, device, expires_at, error, via}`. The device, when present, has `name` and `kind`. |
| `pair_confirm` | `pairing` | `{}`. The owner confirms the six words for this device. The relay confirms the device, then accepts its encrypted keys. |
| `pair_refuse` | `pairing` | `{}`. Refuse the device that shows the words. |
| `pair_cancel` | Optional `pairing` | `{}`. Close the session and erase the code. Without `pairing`, end a `pair_start` or `pair_new_code` that waits: that call then answers `cancelled`. It is never `busy`. |
| `pair_new_code` | `pairing` | The same result as `pair_start` on the same route, with a new session ID. With `this_mac` it can wait for the node again. |
| `sync` | None | `{vaults, current}`. Each row has `id`, `name`, `kind`, `place`, `status`, `tag`, `text`, `at`, `since`, and `can_sync_now`. `current` is the ID of the vault that is open in the app, also while it is locked, or `null`. Find the open vault's row by this ID, never by its name. |
| `sync_now` | `vault` | `{}`. Sync the unlocked open vault through its current place. A folder sync runs in the call. A relay or Connect sync starts the next round of the sync worker at once, also after a failure, and returns without waiting for the network; the row shows the result. A round of an earlier vault session never sets the row. Errors: `locked`, `changed`, and `unavailable` for `store_deleted`. |
| `sync_passphrase` | `vault`, `passphrase` | `{}`. Use the new passphrase when the unlocked vault reports `needs_passphrase`. |

Pairing steps are `code`, `words`, `confirming`, `sending`, `done`, `expired`,
`refused`, and `failed`. `done` means the relay accepted the encrypted handoff.
The relay can accept a retry of the same handoff after a lost response. The code
expires after at most ten minutes. A vault lock or switch ends the pairing session.
An operation in the relay confirmation or handoff step can return `busy` on cancel
or replacement. The owner checks have subject `devices` and can use the global
Touch ID window. Subscribe to owner checks before you call an operation that needs
one.

### Pairing routes

`pair` is `{team, routes, watch, reason, text}`. It reads the vault and small files only: it makes
no network call and says nothing about Tailscale or Apassy Connect.

- `team` is where the questions team of the vault is now: `this_mac` (the node of this Mac),
  `relay` (the Apassy relay), or null.
- `routes` are the routes that a new iPhone can take, `this_mac` before `relay`. A core without a
  node never lists `this_mac`.
- `watch` is true when an Apple Watch can pair. It needs the relay.
- `reason` says why a route is missing, and `text` is its text. Both are null when nothing is
  missing.

`can_add` is true when `routes` has an entry. `add_note` is `text` when it has none, else null.
The first row that matches applies:

| Vault | `team` | `routes` | `watch` | `reason` |
| --- | --- | --- | --- | --- |
| The questions team is one that this Mac is not in, or is on the node of another computer | null | none | false | `other_mac` |
| The same, but the team is the one that this Mac's own unfinished setup made | null | `relay` | false | null |
| This Mac was removed from the team | null | none | false | `removed_here` |
| Own node, with paired devices | `this_mac` | `this_mac` | false | `remove_first` |
| Own node, a removal is not confirmed | `this_mac` | `this_mac` | false | `removing` |
| Own node, only this Mac | `this_mac` | `this_mac`, `relay` | false | null |
| Relay, a removal is not confirmed | `relay` | `relay` | true | `removing` |
| Relay, with paired devices | `relay` | `relay` | true | `remove_first` |
| Relay, only this Mac, with or without vault sync | `relay` | `this_mac`, `relay` | true | null |
| No team | null | `this_mac`, `relay` | false | null |

A team with a paired device never changes its route. The relay stays a choice.

`pair_start` with `this_mac` checks first that the route can work. A dead end asks for no Touch
ID. Then the owner permits it (`PairWithThisMac`); the core skips this check when the team is
on this node already and the direct connection is on. Then the node starts and the core makes
the team, or moves the questions of a relay team that only this Mac is in. Relay sync of the
vault stays as it is. A failure before that leaves the vault and its settings as they were.
A relay team with only this Mac moves after the relay confirms that it has no other device; a
relay that does not answer gives `network`.

The direct connection runs for the pairing, and its setting goes on with the first paired
device. It goes off after the relay of this Mac revoked the last device, and when the requests
move to the Apassy relay. A pairing that ends without a device leaves nothing on. A node that
runs without Tailscale starts again with it before the code shows.

The code names the pinned address of the node ([node-pairing-v1](../node-pairing-v1.md)
sections 4 and 7a). With Tailscale off it carries the Connect route alone. The address of a
team never changes, so paired devices stay valid. The iPhone needs an account on the same
Apassy Connect to use the `connect` route.

### Requests without a code

A device of the Apassy Connect account asks for the requests through the synced vault
([connect-requests-v1](../connect-requests-v1.md)). The owner allows it on the Mac that holds them.

- `asks`: rows of `{id, name, kind, existing, fingerprint, revision, account_device}`. `kind` is `iphone`, `watch`, or `mac`.
  `existing` is true when the device is trusted already with the same keys. `fingerprint` is of the
  account key that sent the ask; for a watch that is the key of its iPhone. The name is a label only.
  `revision` names exactly this ask with its name, kind, and all of its keys. It is opaque: give it
  back as it is. `account_device` is described [below](#one-row-for-one-device).
  An ask with an `account_device` replaces the row `account:<id>` of that device: `devices` does not
  have both.
- `move`: null, or `{ready, missing}` when paired devices still use a hosted relay. `missing` has the
  names of the devices on which Apassy must open once first: the paired devices that did not ask, and the
  devices that **only the old relay knows**, because another device paired them and that change did not
  reach this vault yet. A device without a name is `Another device`. The core reads the list of the old
  relay in the background, so `ready` can be true before the first read. `requests_move` reads it again.

| Operation | Request fields | Result |
| --- | --- | --- |
| `requests_allow` | `ask`, `fingerprint`, `revision`: all required, from the row that the owner saw | `{}`. `changed` when the ask is not exactly that one, before any owner check. Then a fresh owner check for the exact keys, a second read of the account and the ask, and the team on this Mac. It can block up to 60 seconds after the check. |
| `requests_refuse` | `ask` | `{}`. Ends the ask. No owner check. |
| `requests_set` | `id` of a device row, `on` | `{}`. Off works at once and keeps the device paired. On needs a fresh owner check. Off is not a revocation. An iPhone can turn itself on again. For a lost device use `device_remove` ([the switch](../connect-requests-v1.md#9-the-switch-of-one-device)). |
| `requests_move` | None | `{}`. Moves all paired devices to this Mac after a fresh owner check. They keep their keys. It reads the device list of the old relay before the check and again before the change ([conditions](../connect-requests-v1.md#move-from-a-hosted-team)). An error leaves the requests where they were. |
| `requests_here` | None | `{state, waiting_for}`. `state`: `this_mac` (no other Mac holds the requests), `no_account`, `off`, `waiting`, `on`, or `removed`. `waiting_for` is null, except with `waiting`: `approval` (the owner must allow this Mac on the other one; this Mac does not know whether the ask arrived there yet; also when the owner turned this Mac off there and it asked again) or `sync` (this Mac is allowed, and the rest comes with a next sync). |
| `requests_ask` | None | `{}`. This Mac asks another Mac, after an owner check for this account and this team. `changed` when one of them changed during the check. |
| `requests_ask_cancel` | None | `{}`, also when the other Mac allowed this one first: the allowance wins, and the key stays. Read `requests_here` after it: `off`, or `on`, or `waiting` for `sync`. |
| `requests_cancel` | None | `{}`. Ends the `requests_*` call that waits for an owner check, Connect, or the node. That call answers `cancelled`. |

**This Mac's own queue** ([connect-requests-v1](../connect-requests-v1.md#71-each-macs-own-queue)). When
`requests_here` is `on` through another Mac of the account, this Mac starts to serve its own requests from its
own node. There is no operation, no owner check, and no field for it: `requests_here` still says `on`, and
`devices` does not list the queue. The core adds and removes the devices of the queue by itself in the
background. A device that was removed while this Mac was away leaves its queue in a later pass; its answers do
not count after the removal reached this Mac with a sync. The queue ends when this Mac holds the requests
itself, leaves the Connect account, or is removed. A version without queues asks through the other Mac.

**Removing a device.** `device_remove` applies to the open vault. Other Macs may still accept
answers until they sync that vault. Removing the device from the Connect account closes its
Connect tunnels. For a lost device, [remove both kinds of access](../connect-requests-v1.md#9-the-switch-of-one-device)
where applicable.

Only one of `requests_allow`, `requests_set`, `requests_move`, and `requests_ask` runs at a time.
The owner checks have the subject `devices`. Read `devices` again after each `devices` event.

| Code | Meaning |
| --- | --- |
| `connect_setup` | This Mac has no Apassy Connect account. |
| `signed_out`, `connect_removed` | This Mac must sign in again, or the account removed it. |
| `network` | Apassy Connect did not answer, so the device list is not verified. |
| `changed` | The ask ended, it is not the one that the owner saw, or its device has other keys now. |
| `no_route` | Apassy Connect refuses this Mac. The error has a `reason`. |
| `move_first` | Paired devices use a hosted relay: use `requests_move` first. |
| `not_ready` | A paired device did not ask yet, or only the old relay knows a device (`missing`). Open Apassy on it, or remove a paired device that is no longer used. |
| `devices_unread` | `requests_move` got no complete device list from the old relay. Nothing changed. Try again. |

#### One row for one device

`account_device` is the ID (`dev_…`) of the device of the Connect account that a row or an ask is.
Such a device has no second row with an ID that starts with `account:`.

- The core compares keys, never names: the account key that signed the ask which the owner allowed
  (a signed record of the vault, [connect-requests-v1](../connect-requests-v1.md) section 5.1), an open
  ask with exactly the keys of the row, or an older pairing whose relay key is the account key.
- Only a device that the verified device list holds counts, and only with the same kind.
- It is null while Connect gave no list yet, for a device that was paired with a code and did not ask,
  and always for a watch: the account key of its ask is that of its iPhone.
- It is for the list only. It gives no right and proves nothing for an owner check.

#### Reasons of `no_route`

An error with the code `no_route`, also of `pair_start`, has the field `reason` beside `code` and
`message`: `no_plan`, `signed_out`, `offline`, `too_many_macs`, `key_in_other_vault`, `removed`, or
`failed`. Other errors do not have it. Read an unknown word as `failed`.

Sync kinds are `off`, `folder`, `relay`, and `connect`. Sync statuses are `off`,
`up_to_date`, `syncing`, `waiting`, `needs_passphrase`, `folder_unavailable`,
`damaged`, `problem`, `past_due`, `read_only`, `suspended`, `signed_out`,
`hosted_ended`, `store_deleted`, `offline`, `removed`, `checking_devices`,
`waiting_for_device`, `refused`, and `unfinished_move`. Date fields are Unix seconds.

The last six come from the engine of a relay or Connect copy, except
`unfinished_move`, which any row can have:

| Status | Engine fact | One action in Swift |
|---|---|---|
| `offline` | The relay or Apassy Connect does not answer. | Sync Now |
| `removed` | The relay refuses this Mac: another device removed it. `can_sync_now` is false. | Turn Off Sync |
| `checking_devices` | A head is signed by a key that this Mac has not learned yet; Apassy asks for the device list. `since` is when the core first saw it, in Unix seconds. | Try Again (`sync_retry`) after 10 minutes |
| `waiting_for_device` | A device that left the account pushed the head; this Mac waits for a device of the account to sync. `sync_choice` gives `departed`. | none, or Review… from the choice |
| `refused` | The copy is older than, or forked from, what this Mac knows, or its signer stays unknown. `sync_choice` gives `refused`. | Review… |
| `unfinished_move` | A move to Apassy Connect left its record. `sync_choice` gives `move`. `can_sync_now` is false. | Try Again (menu: Undo the Move…) |

`since` is `null` for every other status. Swift shows an unknown status with its
`text`. The core sends
`devices` and `sync` topics to request new reads. Events contain no link or passphrase.

Common errors include `invalid_input`, `no_vault`, `locked`, `cancelled`,
`owner_check_failed`, `changed`, `expired`, `unavailable`, `busy`,
`wrong_passphrase`, `io`, and `network`.

`pair_start` and `pair_new_code` can also return these codes. Show the message. It never
contains a link, a token, a key, an address, or an account ID.

| Code | Message |
| --- | --- |
| `connect_setup` | Turn on Tailscale, or set up Apassy Connect. |
| `no_route` | "Turn on Tailscale." and why Apassy Connect cannot replace it: no plan, signed out, no answer, too many Macs, the key is in another vault, this Mac was removed, or not accepted. |
| `start_failed` | Why the node of this Mac did not start. |
| `start_timeout` | This Mac did not get ready in time. Try again. |
| `other_mac`, `removed_here`, `remove_first`, `removing` | The `text` of the reason above. |
| `watch_needs_relay` | An Apple Watch needs the Apassy relay. |

[Fixtures](fixtures/devices.json)

## Sync options and actions

The operations use the `sync` event topic and the `sync` owner-check subject.
Read operations use the interactive queue. Other calls start work and return
unless specified below.

| Op | Input | Result |
|---|---|---|
| `sync_options` (read) | `vault` | `{places:[{id,kind:icloud\|folder\|connect,name,available,reason:null\|account\|plan\|helper\|relay}], current, can_change, shared}`; folder detection is cached by the desk and refreshed on its worker |
| `sync_flow` (read) | none | `{attempt, vault, kind, step: working\|owner_check\|done\|failed, text, error}` or `null` |
| `sync_on` | `vault, place` or `vault, folder` | `{attempt}`; also changes the place |
| `sync_off_check` | `vault` | `{attempt}`; result `{last_device, waiting_change, can_delete}` in the flow |
| `sync_off` | `vault, delete_copy, attempt` of the check | `{attempt}` |
| `sync_choice` (read) | `vault` | `{kind: departed\|refused\|damaged\|deleted\|move, device, at, token, options:[merge\|replace\|again\|finish\|undo]}` or `null` |
| `sync_resolve` | `vault, token, option` | `{attempt}`; `token` = opaque ID of store, version and head that Rust keeps; a different head → `changed` |
| `sync_cancel` (read) | `attempt` | `{}`; sets the cancel flag of the attempt and ends its waiting owner check. It does not wait for the work. An unknown, old or finished attempt has no effect. |
| `sync_retry` | `vault` | `{}`; wakes feed and worker |
| `sync_conflicts` (read) | none | `{copies:[{id,name,original:{id,name}\|null}]}` of the open vault; from `OwnerSession::conflict_copies()` |

A cancel before the registry commit (or, at Turn Off, before the delete request is
sent) ends the attempt with `failed` and error code `cancelled`. The list entry, the
old place and its state file stay as they were, and staged files are removed. A
provider call that runs cannot be interrupted: the attempt stays `working` until the
call returns or its time limit ends. A cancel after the commit or after the delete
request was sent is too late: the attempt ends with its actual result, never
`cancelled`.

`sync_on` from a folder (iCloud Drive is one) to `connect` is done only after Apassy
Connect confirmed a backup version of the state that it just got. The core:

1. does one normal sync with the folder. The vault gets the changes that this Mac did not read
   yet, and the folder gets the changes of this Mac.
2. asks for the backup list. A server without backups gets no copy: `backup_unsupported`.
3. pushes the vault to its store, or merges the copy that is there.
4. reads the versions of this vault ID ([connect-account-v1](../connect-account-v1.md)
   section 17) and looks for the head hash of step 3, four times with 1.5 seconds between.
   A version of another push does not count: `backup_unconfirmed`.
5. checks the SHA-256 of the file in the folder against the value recorded after step 1.
   The core holds the sync lock for this vault from this check through step 6. The lock
   only covers this process.
6. saves the new place, only for the same open vault, the same old place, and the same
   account key.

Errors of the folder in steps 1 and 5. The vault still syncs through the folder:

| Code | When |
| --- | --- |
| `not_ready` | The newest file is not downloaded yet, a previously synced file is missing, the folder is away or does not answer, the synced file has a new passphrase (`sync_passphrase` first), or its changes cannot be read. |
| `changed` | Another Mac changed the synced file after step 1, or the vault was locked or changed. Try again. |
| `busy` | Another sync of this vault runs. |

After an error, a cancel, a lock, or a change of the account the old place and its state
file stay, and the folder syncs as before. The copy at Connect can stay after step 3: a new
`sync_on` takes the same store and merges it. Apassy never deletes the synced file in the
folder, also after `done`; it gets no later changes of this Mac. The other Macs keep the
folder until the owner changes them too. From `off` to `connect` there are only steps 3 and 6:
changes that exist only in the folder are then not in the copy.

`at` in a row of `sync` is the time of the last sync, never of a backup. The times of the
backups are in the [backup operations](connect.md), by the `vault_id` of the vault; the `id`
of a row is another ID, so do not match the two, and never match by name.

`current` is the `id` of the place of the vault, or `null` when sync is off. It is
`relay` for a vault that syncs through its own server; no place has that `id`, and the
picker shows it as the current value only.

The `connect` place has `available: false` and `reason: relay` for a vault that syncs
through its own server. `sync_on` with `place: connect` then fails with `unavailable`
and the text "This vault syncs through your own server. Turn sync off first, then turn
on Apassy Connect." Turn Off and then Apassy Connect merge by vault ID.

A damaged-copy replacement checks the copy again before it writes. The copy can
change between that check and the write. A departed or refused copy permits only
merge. The owner check covers the exact departed or refused head. If that departed
head changes to a head from a live signer, normal sync can take it and end the
attempt with `done`. Another departed or refused head gives `changed`.
A shared vault (`shared: true` in `sync_options`) has `can_change: false`: its place
cannot change. `sync_on` (a new place or Apassy Connect) fails with `unavailable` and
the text "This vault is shared. You cannot change this here yet." Turning sync off
without deletion stays possible: `sync_off_check`, then `sync_off` with
`delete_copy: false` and the attempt of that check. Deletion is refused: the check
gives `can_delete: false`, so `sync_off` with `delete_copy: true` fails with `changed`;
a vault that becomes shared after the check fails with `unavailable` before any
request to delete the copy.
For a vault on Apassy Connect, `delete_copy: true` deletes the vault store
(`DELETE /v1/account/vaults/{team_id}`): the live copy and all backup versions of the vault
([connect-account-v1](../connect-account-v1.md) section 17.4). On another relay it deletes the copy with
`DELETE /v1/sync`. Without `delete_copy` both stay.
Copy deletion checks the device list just before the request. The relay can admit a new device before it applies the request.

## Use a vault from another Mac

These operations use the `sync` event topic and the `open` owner-check subject.

| Op | Input | Result |
|---|---|---|
| `open_begin` | `file` or none | `{attempt}`; a `file` goes directly to the download step |
| `open_status` (read) | none | `{attempt, step: listing\|choose\|downloading\|waiting\|confirm\|passphrase\|opening\|done\|failed, places:[{id,name,place,at,state: ready\|here\|waiting}], account: none\|needs_key\|open, text, error}` or `null` |
| `open_account` | `attempt` | opens the start session (macOS asks); never by itself at `open_begin` |
| `open_choose` | `attempt, id` | `{}` |
| `open_confirm` | `attempt` | owner check for departed or without history |
| `open_passphrase` | `attempt`, secret `passphrase` | waits for the KDF on the work queue; `wrong_passphrase` keeps the download |
| `open_cancel` (read) | `attempt` | `{}`; ends the start session, removes a partial download |

Dates are Unix seconds. Show the snapshot's `text` if the app receives a state
it does not know. A completed `sync_off_check` puts its three result fields in
`sync_flow`. The app uses that attempt when it calls `sync_off`.

Additional error codes are `backup_unconfirmed`, `backup_unsupported`, `synced_copy`, `synced_folder`, `plan_needed`,
`signed_out`, `removed`, `limit`, and `not_ready`. If `vault_open` returns
`synced_copy`, use `open_begin` with that file. `open_begin` takes a synced copy
that ends in `.apassy`. Another case of that extension is `invalid_input` with a
request to rename the file. Any other file in a synced folder (for
example a plain vault file, `.db`) is `synced_folder`: the owner moves it to a
folder on this Mac first, or chooses the synced copy.
Passphrases use the secret input buffer.
If a locked local vault has no saved sync record, a new copy with the same vault ID can appear beside it.

[Sync and open fixtures](fixtures/sync-open.json)
