# Remote agents

The native Mac app uses the node from the [cloud agents contract](../cloud-agents-v1.md).
The owner can turn the public route on or off and remove agents on the Agents page.

| Operation | Input | Result |
| --- | --- | --- |
| `remote` | None | A copy of the state below. |
| `remote_visibility` | `visible`, whether the Agents page is open | `{}`. Opening the page requests a fresh check. |
| `remote_on` | Optional `route`, `connect` or `funnel` | `{}` after the owner check and the save. The node starts on a worker. The core saves `route` only after the check passes. Without `route`, the saved route stays. |
| `remote_route` | `route`, `connect` or `funnel` | `{}` after the save. A running node starts again on that route. `connect` without an account is `no_account`, and nothing changes. |
| `remote_off` | None | `{}` after the save. The node stops on a worker. |
| `remote_agent_remove` | `id`, a vault agent ID | `{"restart": bool}` after Apassy saves the revocation. When the running node could not apply it, Apassy stops the node and retries on its next start. An offline node applies it at its next start. |
| `remote_retry` | Optional `port` | `{}` after Apassy requests a new status check and start. If present, the port is 8443 or 10000. |

The result of `remote` has these fields.

- `available` shows if the core has a node. `unlocked` shows if the vault is unlocked.
- `route_on` is the public route setting. `starting` and `running` show the state of the public route.
- `loaded` shows if the first status check is complete or if the core has a start failure.
- `address` is the MCP URL when the node can serve remote agents. Otherwise, it is null.
- `problem` is null, or an object with a `kind`. The kinds are `not_installed`, `not_connected`,
  `policy` with an optional `link`, `port_taken` with `port` and optional `alternative`,
  `https_public`, and `failed` with a `message`.
- `route` is `connect`, `funnel`, or null when the owner chose none and remote access is off.
- `connect` has `available` (this Mac has an account), `state` (`off`, `connecting`, `on`,
  `reconnecting`, or `not_on_connect` without an account or a plan), `why` for `reconnecting`,
  and `certificate`, the reason that agents cannot use the address yet, or null.
- `agents` has entries with `id`, `name`, and `last_used_at` (Unix seconds or null). It can include agents while the public route is off.

The core emits `remote` when the state changes. It clears the copy when the vault session changes.
A read of the copy makes no Tailscale or network calls. The worker checks Tailscale while the Agents page is open or the public route is on.

The route is a setting of this Mac, not of the vault. With `connect` the node never turns
Funnel on, and a problem of Tailscale is no `problem`. Without an account or a plan, Funnel does
not take its place. While the vault is unlocked, `connect` keeps the tunnel open
also when `route_on` is false, for devices whose pairing code carried the Connect route
([node-pairing-v1](../node-pairing-v1.md) section 7a). Cloud agents need `route_on`. The pairing
codes of the native app do not carry that route. A Mac whose earlier app
turned Connect on beside Funnel keeps both until the owner chooses one. `route` then names the
route of `address`.

`remote_route` needs no owner check. It does not turn remote access on, and each agent still
needs approval.

`remote_on` uses the owner check subject `remote` with the action `TurnOnRemoteAccess`.
The core checks the vault epoch and the route revision before it applies the proof.
Turning the route off or removing an agent takes away access and needs no owner check.
The app confirms removal in a dialog.

An unlocked vault with its route on starts the node. Lock and quit cancel a start and
stop an active node. The core checks the epoch and route after a start. A result from
an earlier session cannot become the active node for a later session.
