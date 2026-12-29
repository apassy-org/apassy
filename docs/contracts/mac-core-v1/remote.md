# Remote agents

The native Mac app uses the node from the [cloud agents contract](../cloud-agents-v1.md).
The owner can turn the public route on or off, choose credentials and remove agents on the Agents page.

| Operation | Input | Result |
| --- | --- | --- |
| `remote` | None | A copy of the state below. |
| `remote_visibility` | `visible`, whether the Agents page is open | `{}`. Opening the page requests a fresh check. |
| `remote_on` | Optional `route`, `connect` or `funnel` | `{}` after the owner check and the save. The node starts on a worker. The core saves `route` only after the check passes. Without `route`, the saved route stays. |
| `remote_route` | `route`, `connect` or `funnel` | `{}` after the save. A running node starts again on that route. `connect` without an account is `no_account`, and nothing changes. |
| `remote_off` | None | `{}` after the save. The node refuses agents at once. It stops on a worker, and can start again for paired devices only. |
| `remote_agent_remove` | `id`, a vault agent ID | `{"restart": bool}` after Apassy saves the revocation. When the running node could not apply it, Apassy stops the node and retries on its next start. An offline node applies it at its next start. |
| `remote_credentials` | `id`, a vault agent ID | `{seen, restricted, items}`, the credential choice below. |
| `remote_credentials_save` | `id`, `seen` from the read, `wanted` (all selected item IDs) | `{}` after the vault save and, for a running node, catalog sync. |
| `remote_retry` | Optional `port` | `{}` after Apassy requests a new status check and start. If present, the port is 8443 or 10000. A tunnel that waits with a `reason` starts again too. |

The result of `remote` has these fields.

- `available` shows if the core has a node. `unlocked` shows if the vault is unlocked.
- `route_on` is the public route setting. `starting` and `running` show the state of the public route.
  With `connect`, `running` is true while the node serves agents through Connect, also without an
  `address`. With `funnel`, it is false without an address.
- `loaded` shows if the first status check is complete or if the core has a start failure.
- `address` is the MCP URL when agents can use it. Otherwise, it is null. With `connect`, it is
  null until the tunnel is `on` and the public certificate is valid.
- `problem` is null, or an object with a `kind`. The kinds are `not_installed`, `not_connected`,
  `policy` with an optional `link`, `port_taken` with `port` and optional `alternative`,
  `https_public`, and `failed` with a `message`. There is no `failed` while `route_on` is false, or
  when `connect.reason` says why the route does not work.
- `route` is `connect`, `funnel`, or null when the owner chose none and remote access is off.
- `connect` has `available` (this Mac has an account), `state` (`off`, `connecting`, `on`,
  `reconnecting`, or `not_on_connect` without an account or a plan), `reason`, `why`, a longer
  text for `reconnecting` (for a tooltip), and `certificate`, the reason that agents cannot use
  the address yet, or null. It is `the certificate is on its way` while an order runs. `state` is `off` when Connect is not the route of agents, also while
  the tunnel serves paired devices.
- `connect.reason` is null while Connect works or the account still opens, else one of these:

  | `reason` | Meaning | `state` |
  | --- | --- | --- |
  | `no_account` | This Mac has no Connect account. | `not_on_connect` |
  | `no_plan` | The plan has no remote access. | `not_on_connect` |
  | `removed` | This Mac was removed from its account. | `not_on_connect` |
  | `signed_out` | The account key was not read for this unlock. | `reconnecting` |
  | `offline` | Connect does not answer. | `reconnecting` |
  | `too_many_macs` | The account has the most Macs it can have. | `reconnecting` |
  | `key_in_other_vault` | Another vault of this Mac keeps the account key. | `reconnecting` |
  | `failed` | Connect did not accept this Mac. | `reconnecting` |

- `agents` has entries with `id`, `name`, and `last_used_at` (Unix seconds or null). It can include agents while the public route is off.

The core emits `remote` when the state changes. It clears the copy when the vault session changes.
A read of the copy makes no Tailscale or network calls. The worker checks Tailscale while the Agents page is open or the public route is on.

The route is a setting of this Mac, not of the vault. With `connect` the node never turns
Funnel on, and a problem of Tailscale is no `problem`. Without an account or a plan, Funnel does
not take its place.

The tunnel is open only while the vault is unlocked and one of these is true:

- `route_on` is true and the route is `connect`. Agents reach the public name.
- The questions team of the vault is on this Mac's node and has a paired device (or one whose
  removal the node did not finish yet), or a pairing with this Mac runs. Then the tunnel serves
  paired devices ([node-pairing-v1](../node-pairing-v1.md) section 7a), whatever `route_on` and
  `route` say. It refuses each public stream, and it asks for no public certificate.

A Mac whose earlier app turned Connect on beside Funnel keeps both until the owner chooses one.
`route` then names the route of `address`, and the tunnel is open for devices too.

With Connect, the node starts while Tailscale is off. When Tailscale returns, the node starts
again once and adds that route. The address that devices paired with stays the same.

`remote_route` needs no owner check. It does not turn remote access on, and each agent still
needs approval.

`remote_on` uses the owner check subject `remote` with the action `TurnOnRemoteAccess`.
The core checks the vault epoch and the route revision before it applies the proof.
Turning the route off or removing an agent takes away access and needs no owner check.
The app confirms removal in a dialog.

An unlocked vault with its route on, or with a device paired to this Mac, starts the node. Lock and quit cancel a start and
stop an active node. A start that failed for a reason that can pass is tried again after 60
seconds, and after 5 seconds while the Connect account still opens. The core checks the epoch and route after a start. A result from
an earlier session cannot become the active node for a later session.

## Choosing credentials

Both operations require an unlocked vault with a node backend, not a running public route.
An unknown, local or revoked agent is `not_found`. The read uses the active unlock fence.
It returns only active, unarchived items. Each has `id`, `name`, `kind` (as in the library),
`chosen` (visible under the agent's vault rules) and `fixed` (cannot change here).
No fields, values, usernames or notes are returned. The choice does not make an item eligible
for the node: its process binding, hosts and the other catalog checks still apply.

Add Agent keeps the IDs present when instructions began. Each new agent has its own
**Choose Credentials…** button, including later arrivals and agents added while the
token steps stay open. The app does not infer a single target from arrival order.

`never` stays unselected and fixed. An independent process or connector grant stays fixed.
The chooser changes only the agent's `only` list, never `always_ask` or any other rule.
An unrestricted agent (`restricted: false`) has no explicit list to edit: the sheet shows
the vault visibility read-only and refuses a save rather than silently switching modes.
Removing the last selected credential keeps a restricted agent restricted.

`seen` is an opaque 64-character fingerprint of the unlock epoch, agent identity, access rules
and displayed items with their revisions. It also covers the environment variable, bound field,
placeholder hosts, declaration (including provider and environment), restore review, short-lived
mode and catalog UID. Those details stay in the core. Send `seen` back unchanged. The save accepts at most
16 KiB and 500 distinct IDs. An invalid selection, including an unknown or archived ID or
a change to a fixed row, is `invalid_input`. A stale snapshot is `changed`: reload rather
than replaying the edit. The core compares the snapshot before prompting and again inside
one immediate vault transaction, without holding the vault switch lock across the prompt.

Only additions require a fresh `remote` check (Touch ID or passphrase) for
`ChangeGrants { agent_id, item_ids }`, with exactly the newly selected IDs. The sheet alone
shows it, with the agent and every addition and removal, regardless of search. Credentials
with the same name and kind also show their item IDs. The core checks the epoch, route
revision, proof and agent again before applying the whole change. A lock, switch or
revocation withdraws a pending prompt without waiting for a reply. A failed
or cancelled check (`busy`, `owner_check_failed`, `cancelled`) saves nothing, including
removals. A locked vault is `locked`; no node backend is `unavailable`.

After commit, the core refreshes the node catalog and invalidates removed access as for
the desktop chooser. A start exposes its catalog to this refresh before its first read,
until the running node takes over. A stopped node reads the list at start. `sync_failed`
means the vault **did save**, but the node did not confirm the update. The sheet keeps
this warning even if it cannot reload the list. Do not assume old sessions ended.
Every remote run still asks the owner.
