# ADR 0052 — The keys of the Mac open with the vault

Date: 2026-12-24.
Status: accepted by the owner (2026-12-24: the Keychain stays only for the Touch ID unlock of Apassy).

Amends [ADR 0037](0037-own-relay-open-source.md) (the node master key) and section 5 of
[connect-account-v1](../contracts/connect-account-v1.md) (the account device key), for the Mac only.

## Context

The account device key of Apassy Connect and the node master key were Keychain items with an access
control of their own. After a passphrase unlock, macOS asked for the Mac password again. The owner had
already proved who they are to Apassy, and the second prompt protected little: the vault was open.

## Decision

1. **One place.** Vault schema 39 adds the local table `device_secret`. It keeps both keys, encrypted
   with the vault. An unlock of Apassy is enough to use them.
2. **Never synced.** A sync copy has no row and no table, and still uses schema 37. An adopted copy has no row.
3. **The Keychain keeps one key:** the key of the Touch ID unlock, which must be outside the vault. Three
   settings without a secret and without a prompt also stay there for now: how often Apassy asks for the
   owner, the auto-lock, and the trusted browser profiles.
4. **The move.** The first use reads the Keychain item and writes the copy in the vault. The item goes when
   a later read finds that copy. macOS can ask one last time. A cancel changes nothing, and the next unlock
   tries again.
5. **Several vaults.** The keys belong to the Mac, so each vault has its copy. A switch from a vault that
   has the Connect key gives it to the next one. A key that waits for the next vault goes at a lock, a sleep
   or a screen lock, and after 5 minutes. The node gives its key to each vault that starts it while the app runs.
6. **A vault without a key is not a loss.** Connect shows that the key is in another vault. The node does
   not start (`node_key_in_other_vault`) and is never replaced by an empty one for this reason. Only a fresh
   owner check forgets an account whose key is in another vault. A node folder that never moved its key and
   has no Keychain item, for example from another Mac, is moved aside as before.
7. **Only the right key.** A vault can hold an old key: a backup, or a vault that was closed at a "Forget".
   The Connect key counts only when the account file names it, or, without that file, when this Mac made it
   last or a step that waits for Connect names it. A creation or a recovery that waits is never replaced from
   a vault without its key: only a fresh owner check drops it. The node
   directory has the hash of its key (`key.id`), and another key never opens or changes the node.

## Consequences

- A backup of a vault has these keys, as it has the relay keys. Someone with a backup and its passphrase
  can act at Connect as this Mac until the owner removes the Mac from the account.
- A Mac that joins an account on the start screen keeps the key in memory until its first vault opens. If
  Apassy quits before that, the Mac must join again.
- An older version of Apassy cannot open a vault of schema 39.
- Linux and the iPhone do not change.
