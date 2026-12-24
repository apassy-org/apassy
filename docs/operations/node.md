# The node of the Mac

Date: 2026-11-03. Plan: [implementation plan S2–S3](../design/implementation-plan-s2-s3.md), decisions D1, D6, D9, units N4 (the node over the tailnet) and N7 (Settings > Devices). Mockup: [devices-settings-mockup.html](../design/devices-settings-mockup.html). Decision: [ADR 0037](../adr/0037-own-relay-open-source.md) stage 2. Contract: [node-pairing-v1](../contracts/node-pairing-v1.md). Linux: [linux-node.md](linux-node.md).

The Mac app has its own **node**: the relay of the questions, the feed, and the access requests, inside the app. With **Reachable on Your Tailnet** on, your iPhone and your other Macs reach it straight over Tailscale, at `https://<Tailscale IPv4 of this Mac>:8444`, behind a self-signed certificate that they pin. The approvals then never go to `apassy-relay.wyderka.cc`. Without Tailscale, the approvals go through Apassy relay, as before.

## Settings > Devices

| Group | What it shows |
| --- | --- |
| This Mac | "Reachable on Your Tailnet" (the route switch), Address (the Tailscale IPv4 and the port, with Copy for the whole origin), Node Words, one line for each problem, "Move to This Mac…" when it applies, and Notifications |
| Devices | One line for each device of each team, centred on its glyph: the name, a route chip only when its route differs from the most common route of the list (none when all share one), the last contact, and **Remove Device…** (see "Remove a device"); `<Kind> · <Role>` is the hover text and the VoiceOver description of the name. The title has the ⓘ of the routes and no count (the header says how many). When the most common route of the list is Apassy Connect (the node runs only on Connect), the switch of This Mac names it: "Approvals go through Apassy Connect." while the switch is off, unavailable, or on but not bound yet, and not while the move row says that the approvals go through Apassy relay. |
| (button) | **Add an iPhone or a Mac…**: through the node when the route is on, else through Apassy relay (hosted Connect, ADR 0032) |
| Wi-Fi Pairing | Only while a Wi-Fi iPhone is paired ([companion](companion.md)) |

The route words: **via your Mac** (straight to this Mac over your tailnet, green), **via Apassy relay** (through `apassy-relay.wyderka.cc`, end-to-end encrypted, grey), **Tailnet** (your own Linux node, blue), **Wi-Fi** (the old pairing, orange).

The last contact reads "Now" under a minute, then "4 min ago", "3 h ago", "Yesterday", "12 Sep".

Only one button is blue at a time: "Add an iPhone or a Mac…", or "Move to This Mac…" while that row shows.

## Turn the route on

1. Install Tailscale on the Mac and sign in. Settings shows "Tailscale is not installed." with **Get Tailscale…** (tailscale.com/download), or "Tailscale is not connected." with **Check Again**. The app also looks again every 10 s while Devices shows.
2. Turn on **Reachable on Your Tailnet**. The owner check (Touch ID or the passphrase) comes first; the switch moves only after it. Off asks too.
3. "Starting…" shows until the node listens on the tailnet address. Then Address (with the port) and Node Words show.
4. Install Tailscale on the iPhone too, and turn it on there.

The route runs while the vault is unlocked. A lock, a quit, and the end of the waiting runs stop it: Settings says "Stopped while the vault is locked." The setting stays, and the route starts again at the next unlock.

Only devices on your tailnet can connect, and nothing opens to the internet. Each device still signs in with its own key.

## Pair a device

Select **Add an iPhone or a Mac…**.

- **An iPhone**: scan the code with the Apassy app. The iPhone shows two safety words; confirm on the Mac only if they are the same, then pass the owner check. With the route on, the link names this Mac's node, its pin, and its other addresses; the iPhone needs Tailscale on to reach the Mac.
- **A Mac**: paste the link on the other Mac instead.
- **An Apple Watch** pairs from its iPhone.

**Node Words** are six words from this Mac's certificate. Your iPhone shows the same words in its Settings > Devices. Other words there mean another certificate: revoke that iPhone and pair again.

## Move the approvals to this Mac

A vault whose approvals still go through Apassy relay shows the row "Approvals go through Apassy relay" with **Move to This Mac…** while the route is on. The move makes an approvals team on this Mac (the owner check first), shows the pairing code for the iPhone (a new key and a new confirmation: identity is per team), and after the confirmed join takes the old devices off Apassy relay. The Apple Watch has its own key: pair it again from the iPhone. The move takes the iPhone and the watch; other Macs that read this Mac's feed stay where they are.

## Remove a device

Select **Remove Device…** on its row. The sheet asks "Remove NAME?" and says what changes in one line: "It can no longer see or answer requests." for an iPhone or a watch, "It stops syncing VAULT and seeing requests." for another Mac, "This Mac stops syncing VAULT through it." for a Linux node (its copy stays there), and "It leaves your Apassy Connect account." for a device that is only in the account. Removing an iPhone offers "Also remove WATCH" for each Apple Watch of the same route. Apassy does not record which iPhone a watch belongs to. When the iPhone is the only iPhone of its route, each watch is ticked by default. When the route has two or more iPhones, no watch is ticked, so the owner chooses. The Mac revokes a chosen watch's key directly, without the iPhone. Try Again on an iPhone whose relay revocation failed offers only watches whose revocation waits too, never a live watch, by the same rule. **Remove Device** is the red button; Return presses Cancel. Then the owner check, then:

- a device of this Mac's node: its tokens stop at once and its push handle goes; its row of the vault goes, with a new question key, so it cannot read the next questions;
- a device of another relay: the row of the vault is removed and a new question key is written in one vault transaction (`Vault::remove_trusted_device_and_rotate`), so the device cannot read the next questions at once; if the key cannot be written, nothing is removed. The relay revocation then stays pending in the vault (the removed row keeps its relay device number) until the relay confirms it. A pending revocation survives a restart, and any owner Mac of the team can finish it ([questions](questions.md), "Remove…");
- a Linux node: this Mac stops syncing that vault through the node.

The row of a removed device whose relay revocation is on its way says **Revoking on the relay**, with its name dimmed, a small spinner, and no button. After a failed try it says **Not revoked** in red, and its button is **Try Again**, which sends the revocation again at once. The header ("2 devices") counts only live devices, so neither row counts. A device removed by Apassy 0.5.22 or earlier that the relay still lists shows the same way and goes to the relay at the first unlock.

A node removal: the row leaves at once and "NAME revoked" shows; a failed node removal keeps the row with "Not revoked" and Try Again. A relay removal says "NAME can no longer answer. Revoking it on the relay…" first, and "NAME revoked" only after the relay confirmed every device of it (an iPhone and its watches). If any device of a grouped removal is not removed or not confirmed, the removal stays failed, also when the others went. When the same device is in the Apassy Connect account, its removal from the account (with its own owner check) comes only after the node, the Linux node, or the relay confirmed the removal from the vault's team; a cancelled owner check or an unconfirmed removal leaves the account device. This Mac itself has no Remove Device….

## The port

The node listens on port **8444** of the Tailscale address. The port is shown, not edited.

- "Another app uses port 8444." with **Use Port 8445** shows only before the first pairing: the origin changes with the port, so a paired device would need to pair again.
- After the first pairing the line is "Another app uses port 8444. Quit it." with no button.
- "The address changed. Paired devices must pair again." with **Pair Again…** shows when Tailscale gave this Mac another address than the paired devices know. Pair Again… opens the pairing of a new team on the new address.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| The switch does not move | Tailscale is not installed or not connected, or the vault is locked. |
| "Starting…" stays | After 15 s the line says why. Check Again tries again. |
| The iPhone shows "Turn on Tailscale on this iPhone to reach MAC" | Turn Tailscale on in the iPhone. The approvals wait on the Mac meanwhile. |
| The iPhone shows other Node Words | Another certificate answers. Revoke that iPhone on the Mac and pair it again. |

## The node key

The node's files (`node/` in `~/Library/Application Support/Apassy`) are sealed under one 32-byte key. On the Mac each vault that starts the node keeps it in a local table that never syncs ([ADR 0052](../adr/0052-device-keys-in-the-vault.md)); the Keychain item of an earlier version (`node-master-key`) moves there once. The file `node/key.id` has a hash of the key, so a key of another node is never used. On Linux the key is the file `node/master.key`, mode 0600, beside the files it seals, and the node reports that source (`KeySource::File`).

**`node_key_in_other_vault`.** The open vault does not have the key of this node. Unlock the vault that used remote access before, then switch to this one. If you no longer have that vault, quit Apassy and move the `node` folder away. Apassy then starts an empty node, and you add the agents and devices again.

A `master.key` that moved into the vault is removed. Since the hardening of 2026-12-01 a failed removal is an error, not a finished move. When the vault holds the key and a `master.key` is still in the node folder (a crash between the two steps, or a removal that failed), each start checks it before the node opens: it reads the file only when it is a plain file (a symbolic link or a folder is refused), checks that the file it opened is the entry it checked, and compares it with the key of the vault in constant time. Only the same key is removed (the file must not change before the unlink). Anything else, another key, a wrong length, a link, a file that cannot be read or that changed during the check, stops the node with `key_mixed_state` ("The node key is in your vault, but the plaintext key file PATH …"), and the file stays as it is. The node does not report the move as done while the file remains. Limit: a second hard link of the same key file elsewhere is not detected; only the name in the node folder is removed.

**Recovery from `key_mixed_state`.** Never print, copy into a chat, or paste the key file.

1. Quit Apassy, so the node stops.
2. Copy the whole node folder to a private backup first (`mkdir -m 700 ~/apassy-node-backup && tmutil addexclusion ~/apassy-node-backup && cp -Rp ~/Library/"Application Support"/Apassy/node ~/apassy-node-backup/`). The backup holds the plaintext key file: keep it out of cloud folders and other backups.
3. Decide which key is authoritative. The key of the vault is the one the node has used since the move; a `master.key` with another key is normally the leftover of an older node or a development build. If you restored the node folder from a backup made while the key was still a file, that file may belong to the restored data: keep both and do not go on.
4. Move the unexpected file aside, do not delete it: `mv ~/Library/"Application Support"/Apassy/node/master.key ~/apassy-node-backup/master.key.aside && chmod 600 ~/apassy-node-backup/master.key.aside`. For a symbolic link, move the link, not its target.
5. Start Apassy. Check that the node starts, that no `node-lost-*` folder appeared beside `node`, and that a paired device reaches the Mac.
6. Only after a clean restart and these checks, remove the backup folder, which holds the moved file and a plaintext copy of the key: `rm -rf ~/apassy-node-backup`. Until then keep the moved file: it is the way back. On an SSD a removal does not overwrite the data; FileVault keeps what is left encrypted.

## Development

The demo build (`cargo run --features desktop`, no vault) shows every frame of the mockup in Settings > Devices: the menu at the top picks one, and `APASSY_DEMO_DEVICES` (1, 3a, 3b, 3c, 3d, 3f, 3g, 3h, 4, 5a, 5b, 5c, 6a, 6b, 6d, 7, 9a, 9b, 9c, 9d, 9d+, 9e) opens it at start. 3e and 6c are frame 1 with the ⓘ open. The pairing and move sheets (frames 2 and 4b–4d) are those of the vault build.

The section never runs the Tailscale command line in a frame: a worker thread reads `Node::status` at most every 10 s while Devices shows and at once after a change (`NodeCache` in `src/desktop/ui/devices.rs`).
