# Remote agents

The native Mac app uses the node from the [cloud agents contract](../cloud-agents-v1.md).
The owner can turn the public route on or off and remove agents on the Agents page.

| Operation | Input | Result |
| --- | --- | --- |
| `remote` | None | A copy of the state below. |
| `remote_visibility` | `visible`, whether the Agents page is open | `{}`. Opening the page requests a fresh check. |
| `remote_on` | None | `{}` after the owner check and the save. The node starts on a worker. |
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
- `agents` has entries with `id`, `name`, and `last_used_at` (Unix seconds or null). It can include agents while the public route is off.

The core emits `remote` when the state changes. It clears the copy when the vault session changes.
A read of the copy makes no Tailscale or network calls. The worker checks Tailscale while the Agents page is open or the public route is on.

`remote_on` uses the owner check subject `remote` with the action `TurnOnRemoteAccess`.
The core checks the vault epoch and the route revision before it applies the proof.
Turning the route off or removing an agent takes away access and needs no owner check.
The app confirms removal in a dialog.

An unlocked vault with its route on starts the node. Lock and quit cancel a start and
stop an active node. The core checks the epoch and route after a start. A result from
an earlier session cannot become the active node for a later session.
