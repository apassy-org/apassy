# Browser wire version 1

Date: 2026-10-06. Section 8 (save and create) added the same day. Section 9 (passkeys and one-time codes) added 2026-10-09. Suggestions, explicit updates, and target binding added 2026-10-17. Decision: [ADR 0021](../adr/0021-browser-extension.md). Code: `src/browser/` (types, site match, host relay), `src/bin/apassy-browser-host.rs` (native messaging host), `src/desktop/browser.rs` (app side), `extension/` (the extension).

## Owner-check frequency (ADR 0030)

On this Mac, Settings > Security > **How often to ask for Touch ID** offers
Every time (default), 1 minute, 5 minutes, 15 minutes, 1 hour, and Until the Mac
locks. A fresh local Touch ID or passphrase check, including unlock, starts an
absolute window. Browser password/code fill, save, create/update, macOS AutoFill
password/code fill, passkey sign-in, and an explicitly clicked Allow once can reuse
it. Browser fills complete without an Apassy sheet. Passkey assertions still set
UP and UV using the recent local owner verification. Passkey create/remove,
reveal/copy (including OTP), exports/backups/restores, durable permissions,
production/project approvals, bouncer evaluation permission, rule relaxations,
tokens/connections, pairing and the setting itself stay fresh. Remote/iPhone
answers neither spend nor start the window. The iPhone app is unchanged.

Use does not extend the deadline. Lock, sleep, user switch, quit, vault lock or
switch, setting changes, failed/cancelled checks and observer loss revoke it.
The policy is protected in this Mac's app-owned device-only Keychain item; the
window exists only in memory. Missing/unverified storage or lifecycle state means
Every time. Older extension/host requests without trusted gesture provenance take
the fresh path. See [ADR 0030](../adr/0030-owner-check-window.md) for the exact
allowlist, residual browser-automation exposure and native acceptance limits.
This section supersedes unqualified per-fill/per-sign-in freshness wording below;
historical device acceptance remains historical.


## 1. Transport

Two hops carry the same JSON messages.

**Extension to host: Chrome native messaging.**

- The service worker calls `chrome.runtime.connectNative("com.wydrox.apassy")`. The browser starts `apassy-browser-host` with the origin of the extension as its first argument: `chrome-extension://bbnpgnjnfjlbgggmpnhejpmfjhmmhiih/`. The host exits with status 2 for another origin.
- Each message is a 32-bit length in the byte order of the Mac (little-endian), then that many bytes of UTF-8 JSON.
- A request is at most 64 KiB. A response is at most 1 MiB (the limit of the browser). The host closes at a longer message.
- The host answers each request in order. It exits when the browser closes its input. It reads the input also while it waits for the app: when the input ends (the extension disconnected the port), it shuts down the connection to the app at once and answers nothing (section 9.5).

**Host to app: the browser socket.**

- A Unix socket: `browser.sock` in the Apassy data folder, directory mode `0700`, socket `0600` (`wire::default_socket_path`). A release build reads no environment for it: the path is the fixed data folder (`~/Library/Application Support/Apassy` on macOS, `~/.local/share/apassy` on Linux) of the home folder that the user database names for this user (`wire::real_home`: not `HOME`, not `XDG_DATA_HOME`, not `APASSY_BROWSER_SOCKET`; real and effective user must be the same). When that home cannot be found, the path is one where no socket can be (`/dev/null/apassy/browser.sock`); the host answers `not_running` and Settings shows the cause (`wire::NO_HOME_MESSAGE`: "Apassy cannot find your user in the user database of this computer, so the browser cannot reach it."). On Linux an app of an older release may still listen at `$XDG_DATA_HOME/apassy/browser.sock` until it restarts. The host never connects there. When nothing listens at the fixed path and a socket of this user (not a link) is at that old path, it answers `not_running` with "Restart Apassy to finish its update." (`wire::unreachable`); the environment can change only this text. The extension shows the message of a `not_running` answer. Only debug and test builds read `APASSY_BROWSER_SOCKET` and the data-directory overrides (`APASSY_DEBUG_DATA_DIR`, on Linux `XDG_DATA_HOME`); `scripts/build-app.sh` checks that a release host ignores both the override and the fixture hook. The guarded commands of section 9 also need the host-side caller check of section 9.4.
- **The app checks its peer** (hardening of 2026-12-01): in the desktop app and in the headless node (`apassy owner serve`, `src/owner/serve/browser.rs`) alike, every command but `status` and `show` comes only from a peer that the caller check of section 9.4 accepts (`needs_peer` of each, `BrowserWire::check_peer`, `PeerCheck::check`), `logins` and `suggestions` included; a direct client of the socket gets `unsupported` ("Apassy cannot verify this browser, so the browser handles this request itself.") and its request goes no further. On Linux every connection must also be the same user by kernel peer credentials, and the check runs again before the answer leaves (`check_same_peer`).
- **The host checks the app** before every request (`relay::check_server`, hardening of 2026-12-01): every command, `status`, `show`, `logins` and `suggestions` included, because the host has no answer of its own. After the connect and before it writes any byte or reads any answer, it authenticates the process at the other end of that connected stream, never a path. A failure answers `unsupported` ("Apassy cannot verify the app on its browser socket, so nothing was sent to it. Open Apassy again.").
  - macOS: the signed guard (section 9.4) in mode `socket-server` gets a copy of the connected stream as its standard input. Its parent must be `apassy-browser-host` of the same Apassy.app, signed by the guard's team, of this user; the socket peer (`LOCAL_PEERTOKEN` audit token) must be another process, the Apassy app of the same Apassy.app: signed `com.wydrox.apassy` by that team, main executable `Contents/MacOS/apassy`, of this user (effective and real user). The guard reads the peer token and the process's audit token again after the checks, so a process that exited or ran another image fails. A missing, unsigned or refusing guard refuses, so a source build of the host reaches no app. What this proves: the peer is the genuine signed app of the same Apassy.app. An agent in `apassy-sandbox` cannot pass it: the profile denies the socket, and a process inside the sandbox cannot present itself as that signed peer. What it does not prove: who started that app and how. Any process of the same user outside the agent sandbox can pass it, because it can start the genuine signed app itself. The check of the host by the app (section 9.4) has the same limit. Same-user processes outside the sandbox are outside this boundary (ADR 0021, D1).
  - Linux (`caller_linux.rs`): from `SO_PEERCRED` and procfs, the listener is this user and group (all four user IDs and all four group IDs of `/proc/PID/status`), never root, a live process named `apassy` (`comm`, a consistency check only) with no tracer (`TracerPid: 0`), with the same PID start time across the check (a pidfd watches that it does not exit); when the kernel shows its executable it must be `/usr/bin/apassy`, root-owned and not group/other-writable, and the running file. The packaged app is not dumpable, so the kernel hides its executable (`/proc/PID/exe` owned by root); that case passes on the other properties. What this proves: the listener is a live, untraced process of this user and group, not root, and not a visible executable other than the trusted `/usr/bin/apassy`. What it does not prove: the program. Any process of the same user can pass it, not only a non-dumpable one named `apassy`: its name, its dumpable state and the file it runs are under that user's control. This is the same-user limit of ADR 0045. The app is checked again after its answer (`confirm_server`).
  - As a second, path-based check on every system, the socket must be a socket of this user in a real directory (not a link) of this user with mode `0700`.
  - Debug and test builds only: a fake app of the tests passes with the explicit hook `APASSY_BROWSER_FIXTURE_APP`, and only on the socket that `APASSY_BROWSER_SOCKET` names. A release build reads neither variable.
- One request per connection: one line of JSON, at most 64 KiB, then one line back, at most 1 MiB. The host waits up to 240 s, because an owner check waits up to 180 s for Touch ID.
- At most 4 connections at one time. The 5th gets `busy`.
- The agent profile denies the socket, because it is in the data directory.

When the socket is missing or refuses the connection, the host answers `not_running` itself.

## 2. Request

```json
{ "v": 1, "cmd": "fill", "url": "https://github.com/login", "item": 7 }
```

| Field | Value |
| --- | --- |
| `v` | `1`. Another value gets `bad_version`. |
| `cmd` | `status`, `show`, `logins`, `fill`, `save`, or `create`. `suggestions` and `update` below, and section 9 commands `passkey_get`, `passkey_create`, and `fill_code`, each use their own strict packet. |
| `url` | The address of the active tab, from the browser. At most 2048 bytes. `logins`, `fill`, `save`, and `create` only. |
| `item` | The item ID from `logins`. `fill` only. |
| `title` | The title of a new login: 1 to 128 bytes after trim. `save` and `create` only. |
| `username` | The username of a new login: 1 to 1024 bytes after trim. `save` and `create` only. A title or a username with a control character (also a line break) or a bidirectional format character gets `bad_request`. |
| `password` | The password that the owner typed on the page: 1 to 4096 bytes. `save` only. Also used by the strict `update` packet below; these requests carry a secret value. |
| `length` | The length of a new password: 12 to 64. `create` only. |
| `symbols` | `true` when a new password has symbols. `create` only. |

An unknown field gets `bad_request`.

The added commands use separate strict packets; they do not extend the legacy request with permissive combinations:

```json
{ "v": 1, "cmd": "suggestions", "url": "https://example.com/login", "username": "raf" }
{ "v": 1, "cmd": "update", "url": "https://example.com/password", "item": 7, "username": "rafal", "password": "<typed password>" }
```

`suggestions.username` is optional (default empty); it is a visible username prefix, at most 1024 bytes, trimmed and compared without regard to case. `update` requires `item`, the exact stored `username`, and `password` (1 to 4096 bytes); it has no title, generator, or other editable fields. Both keep the URL limit and reject unknown fields, missing required fields, wrong types, control/bidirectional characters in usernames, and another version.

## 3. Response

```json
{ "ok": true, "code": "ok", "message": "Filled.", "data": { "type": "fill", "item": 7, "origin": "https://github.com", "username": "rafal", "password": "…" } }
```

`message` is text for the owner. It has no secret value. `data.type` is one of `none`, `status`, `logins`, `fill`, `saved`, `updated`, and from section 9 `passkey`, `passkey_created`, `code`. Only `fill` and `code` hold a secret value.

## 4. Commands

C: asks for the owner check in the app, then answers.

| `cmd` | Fields | C | `data` |
| --- | --- | :-: | --- |
| `status` | | | `{ "type": "status", "vault": "unlocked" \| "locked" \| "none", "version": "0.3.2" }` |
| `show` | | | `none`. Brings the window to the front, for example to unlock. |
| `logins` | `url` | | `{ "type": "logins", "origin": "https://github.com", "host": "github.com", "logins": [ { "item": 7, "title": "GitHub", "username": "rafal", "has_totp": false } ] }`. At most 50, by title. An empty list is `ok`. `has_totp` (default `false`) says that `fill_code` can fill a one-time code; never the code or the seed. |
| `suggestions` | `url`, optional `username` | | The same whitelisted `logins` response: only item, title, username, and `has_totp`. Site matching and username-prefix filtering happen before the 50-result limit. Focus does not authorize a fill. |
| `update` | `url`, `item`, `username`, `password` | C | `{ "type": "updated", "item": 7, "origin": "https://example.com", "username": "rafal" }`. No secret in the response. |
| `fill` | `url`, `item` | C | `{ "type": "fill", "item": 7, "origin": "https://github.com", "username": "rafal", "password": "…" }` |
| `save` | `url`, `title`, `username`, `password` | C | `{ "type": "saved", "item": 12 }`. A new login with the website `origin`. |
| `create` | `url`, `title`, `username`, `length`, `symbols` | C | `fill`, for the new login. Apassy makes the password. |
| `bypass_status` | | | `{ "type": "bypass", "identity": {…} \| null, "remaining": 120 \| null, "asks_each_time": true }`. `identity` is the unsafe instance that asks (section 9.4), else `null`; `remaining` is the seconds left of a bypass grant. `asks_each_time` (absent when false): the asking browser is a verified unsafe instance, so each `fill`, `save`, `create` and `update` asks for a fresh owner check. The extension then shows "Asks each time: this browser allows remote control" in its waiting state (the field menu, the save banner and the popup). An older app omits it, and an older extension ignores it. |

`origin` is `scheme://host` with a port only when the page has one that is not the default. The extension fills only a frame whose `location.origin` is this value.

## 5. The site match

`logins`, `suggestions`, `fill`, and `update` use the same site match. The app checks it at the request, before the owner check, and after the owner check.

- The page must be `https:`. `http:` works only for `localhost`, `127.0.0.1`, and `[::1]`. Another page gets `unsupported_page`.
- The websites of a login: its visible fields `website` and `url`, and its visible custom details whose label, without regard to case, starts with `website` or `url`. A value without `://` counts as `https://` and the value.
- The page host matches when it is the website host, or ends with `.` and that host. A website with one label matches only itself. A website host `www.H` also matches `H`, but not the other subdomains of `H`. An IP address matches only the same address.
- The port of the page must equal the port of the website. A website without a port, or with the default port of its scheme, matches only a page on the default port.
- The item must be a login with a non-empty `password`, and not archived.

## 6. Errors

| `code` | When |
| --- | --- |
| `bad_request` | Not JSON, an unknown `cmd`, an unknown field, a missing field, or too long. |
| `bad_version` | `v` is not 1. |
| `not_running` | The host found no app on the socket. |
| `none_open` | No vault file is open in the app. |
| `vault_locked` | The vault is locked. |
| `unsupported_page` | The address is not an `https:` page, or not a local `http:` page. |
| `unsupported` | Section 9: the caller check failed, or Apassy does not sign for this relying party. The extension lets the browser do the request. |
| `excluded` | Section 9: `passkey_create` after the owner check, when Apassy has a passkey of `excluded`. |
| `no_match` | The item is not a login for this page, or it does not exist. |
| `busy` | Another owner check is open, or too many connections. |
| `cancelled` | The owner closed the owner check, or the vault locked before it passed. Nothing was filled. |
| `owner_check_failed` | The owner check failed. |
| `refused` | The vault refused the fill, the save, or the new login after the check. |
| `exists` | A login with this username is already in Apassy for this page. `message` names it. Nothing was saved. |
| `timeout` | The app did not answer in 230 s. |
| `stopped` | The app is quitting, or it closed the connection without an answer. |
| `bad_response` | The host got an answer longer than 1 MiB. |

The extension makes these codes itself. They never cross the wire.

| `code` | When |
| --- | --- |
| `host_missing` | The browser found no host manifest, or the manifest does not allow the extension. |
| `host_failed` | The host closed without an answer. |
| `timeout` | No answer in 250 s. |
| `no_page` | The extension cannot read the address of the tab. |
| `page_changed` | The tab is no longer on the origin of the answer. Nothing was filled. |
| `no_fields` | The page has no login field. For `create`: Apassy made the login, but the page has no new password field; the message says that the login is in Apassy. |
| `no_password` | "Save this login" found no typed password on the page. |
| `fill_failed` | The browser refused to run the fill function in the page. |

## 7. The host manifest

`apassy setup browser` writes `com.wydrox.apassy.json` into the `NativeMessagingHosts` folder of each browser:

```json
{
  "name": "com.wydrox.apassy",
  "description": "Apassy: fill logins from your Apassy vault",
  "path": "/Applications/Apassy.app/Contents/MacOS/apassy-browser-host",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://bbnpgnjnfjlbgggmpnhejpmfjhmmhiih/"]
}
```

| Browser | Folder under `~/Library/Application Support` |
| --- | --- |
| Helium | `net.imput.helium/NativeMessagingHosts` |
| Google Chrome | `Google/Chrome/NativeMessagingHosts` |
| Brave | `BraveSoftware/Brave-Browser/NativeMessagingHosts` |
| Microsoft Edge | `Microsoft Edge/NativeMessagingHosts` |
| Arc | `Arc/User Data/NativeMessagingHosts` |
| Vivaldi | `Vivaldi/NativeMessagingHosts` |

## 8. Save and create

**`save`: "Save this login".** The owner types a username and a password on a page and clicks "Save this login" in the popup. The service worker reads the two fields from the top frame of the tab, in the isolated world of the extension, and sends `save`. The popup never gets the password. The app checks the page and the fields, refuses a duplicate with `exists` (the same username, without regard to case, in a login that matches the page), and asks for the owner check: "For https://example.com: save the login "Example" (rafal). The password comes from the page." After the check it adds a login with the fields `username`, `password`, and `website` (the origin of the page), and answers `saved`. The password waits in the app only while the dialog is open.

**`create`: a new password.** On a sign-up page the owner opens "New password" in the popup, checks the title and the username, chooses the length and symbols, and clicks "Create and fill", or chooses "Use Strong Password" in the field menu or the popup on a detected sign-up form (the title is the host name, the username comes from the bound form, the length and symbols from the field's `maxlength`, `minlength` and `pattern`; it is offered only when every password of the generator fits them). For "Use Strong Password" the extension fills only while the page still shows the approved account, and reports a fill that missed a new-password field instead of a plain success. A field-menu press sends `trusted_gesture` (which allows the ADR 0030 window) only for a mouse press: a trusted pointerdown at least 500 ms after the panel became visible, unoccluded and in place in the top layer, then a click on the same button near the same point, with no change between them. A key press never sends it; the owner check is then fresh. A popup save or create carries the account that the popup showed, and the extension refuses it when the page shows another one. The app asks for the owner check: "For https://example.com: create the login "Example" (rafal) with a new 20-character password with symbols, and fill it in your browser." After the check it makes the password, adds the login, and answers `fill`. The extension fills the username and each new password field of the page (a sign-up form often asks twice). So a new password is in the vault before the page gets it, and it never goes to the pasteboard.

The password of `create` comes from the random generator of the Mac (`getrandom`). It has at least one lowercase letter, one uppercase letter, and one digit, and one symbol when `symbols` is `true`. The symbols are `!#$%&*+-.:;=?@^_~`.

**`update`: “Update login”.** The owner explicitly chooses an existing account and the password typed in the bound page form. The app checks the exact item, its site match, its exact stored username, and its revision before opening a fresh owner check. Approval binds that snapshot and origin. It revalidates them after approval, then replaces only the password; title, username, websites, tags, notes, folder, custom details, passkey material, and TOTP remain. A changed or deleted item fails instead of updating another account. A missing password or ambiguous/stale target at capture changes nothing. Save and update use the explicit captured-snapshot semantics below. `updated` confirms the vault change, not website acceptance; the extension never submits the page.

### 8.1 Page target and optional suggestions

The toolbar popup remains available without permanent host permission. The owner may separately enable login suggestions for a supported site; optional host access installs the isolated login chooser there. Focusing an eligible field requests only site-scoped account metadata, optionally narrowed by the typed username. It neither releases nor fills a secret. Selection asks for the same fresh owner check as toolbar fill.

For `fill` and the page-delivery part of `create`, the extension captures the tab, browser document, frame, and form/field identity before approval. After the app answers, it checks that the same connected, eligible fields and form still belong to that document and origin. Navigation, replacement fields, a changed form, or a stale account selection prevents delivery to the page. Account choice is explicit for multiple forms and accounts, including username-first pages and supported open shadow roots. A login fill changes only its chosen form; it never auto-submits. A created login can already be saved when delivery fails; recovery reports that vault result without claiming the page was filled.

Explicit `save` and `update` instead request a vault write from captured page fields. The extension checks source eligibility and the selected form at capture. Navigation during the fresh owner check does not cancel that requested write: after approval, the app may finish saving the captured login or updating the exact captured password. It revalidates the intended vault item, exact username, origin/site eligibility, and revision where applicable before committing. Neither operation follows the write with a fill or secret release. `saved` and `updated` confirm only the vault write; neither claims website acceptance.

Toolbar actions and optional field suggestions target the top frame or a same-origin frame, each with its own frame/document identity. The toolbar takes the frame and form of the field that is focused or, when opening the popup took the focus, of the eligible field that last had a trusted focus in its document (at most five minutes before, same URL, still connected and eligible; kept only in the extension's isolated world); then the only login form of the tab. Otherwise it names the reason: several forms, no login form, a frame of another origin, or a form that posts to another origin. Passkeys and one-time codes remain top-frame only. A form of another origin is not filled through its parent: recovery directs the owner to open that sign-in page in its own tab and grant its own site access for an explicit new choice. The extension stores only a secret-free result and recovery state for the tab and document for up to five minutes across popup closure and an Open Apassy handoff, clears stale state on navigation, and checks that opening the app succeeded. The UI distinguishes missing host, stopped app, locked vault, no matching account, missing fields, cancellation, and page/target changes rather than reporting a successful fill.


## 9. Passkeys and one-time codes

Added 2026-10-09. The commands of version 1 are unchanged. Code: `src/browser/wire.rs` (packets), `src/browser/webauthn.rs` (client data, relying party, base64), `src/browser/caller.rs` and `native/ApassyBrowserGuard/main.swift` (caller check), `src/browser/relay.rs` (host).

### 9.1 Requests

Each command has its own packet. An unknown field, a missing field, or a field of the wrong type gets `bad_request`; `v` other than 1 gets `bad_version`. The app reads `cmd` first and parses these three commands only with their own packet, so a packet of version 1 still parses as before.

```json
{ "v": 1, "cmd": "passkey_get", "rid": "3b241101-e2bb-4255-8caf-4136c566a962", "origin": "https://login.example.com", "rp_id": "example.com", "client_data_json": "<standard base64>", "allowed": ["<standard base64>"] }
{ "v": 1, "cmd": "passkey_create", "rid": "…", "origin": "…", "rp_id": "…", "client_data_json": "…", "user_handle": "<standard base64>", "user_name": "owner@example.com", "user_display_name": "Owner", "algorithms": [-7, -257], "excluded": ["<standard base64>"], "title": "Example" }
{ "v": 1, "cmd": "fill_code", "url": "https://example.com/2fa", "item": 7, "field": "Backup" }
```

| Field | Value |
| --- | --- |
| `rid` | The request ID of the service worker: a lowercase UUID (`crypto.randomUUID()`). Every answer repeats it; the extension drops an answer with another `rid`. |
| `origin` | `port.sender.origin` from the browser, never from the page: `https://<host>[:<port>]`, or `http://localhost[:<port>]`. The host is a lowercase ASCII DNS name with at least two labels (or `localhost`), not an IP address. No path, no trailing slash, no default port, no opaque `null`. |
| `rp_id` | Lowercase ASCII DNS name, or `localhost`. |
| `client_data_json` | Standard base64 of the exact `clientDataJSON` bytes, at most 4096 bytes (section 9.2). |
| `allowed`, `excluded` | At most 256 credential IDs, each 1 to 1023 bytes. `allowed` empty: any passkey of `rp_id`. |
| `user_handle` | 1 to 64 bytes. |
| `user_name`, `user_display_name` | From the page, untrusted: at most 256 bytes, no control character and no bidirectional format character. |
| `algorithms` | 1 to 16 COSE algorithms. Apassy makes only ES256 (-7); without -7 the app answers `unsupported`. An imported passkey can also be ES384, EdDSA, or RS256 (section 9.3); it signs with its own algorithm. |
| `title` | The title of the new login: 1 to 128 bytes after trim, no control character. |
| `url`, `item` | As in `fill`. |
| `field` | Optional label of the one-time code detail: 1 to 128 bytes, no control character. |
| `prf` | Optional, `passkey_get` only (section 9.1.1). |
| `large_blob` | Optional, `passkey_get` only (section 9.1.1). |

Byte fields are standard base64 (RFC 4648 section 4) with padding, and canonical: no white space, no URL alphabet, padding only at the end, unused bits zero. So one byte string has one encoding. The page side (DOM `toJSON`) uses base64url; the extension converts.

#### 9.1.1 WebAuthn extensions of `passkey_get`

Added 2026-11-03 (vault schema 25). `passkey_get` takes two optional fields:

```json
"prf": { "eval": { "first": "<standard base64>", "second": "<standard base64>" },
         "eval_by_credential": { "<credential ID, base64url without padding>": { "first": "…" } } },
"large_blob": { "read": true }
"large_blob": { "write": "<standard base64 of the uncompressed blob>" }
```

- `prf`: the raw WebAuthn inputs of `eval` and `evalByCredential`, as the page gave them. `eval`, `eval_by_credential`, and `second` are optional. Each input has 0 to 1024 bytes: WebAuthn sets no minimum, and an empty input (the empty text) makes a salt like any other. `eval_by_credential` has at most 256 entries. Each key is a credential ID in base64url without padding (the WebAuthn form), 1 to 1023 bytes, and must be in `allowed`; so a non-empty `eval_by_credential` needs a non-empty `allowed`. For the credential that the owner chooses, the app takes its `eval_by_credential` entry, else `eval`. The app makes each salt, SHA-256 of `"WebAuthn PRF"`, a zero byte, and the input, as the WebAuthn client does. The extension never sends a salt.
- `large_blob`: exactly one of `{"read": true}` and `{"write": <bytes>}`. A write needs exactly one credential in `allowed`, as in WebAuthn. A write has at most 65536 bytes, but the whole request is at most 64 KiB (section 1), so a write above about 47 KiB does not fit. The app stores the blob compressed (raw DEFLATE, the form of CTAP).
- Anything else gets `bad_request`: an unknown field, `{"read": false}`, both `read` and `write`, a key that is not base64url or not in `allowed`, an input of more than 1024 bytes.

The owner check names the extensions of the request for the chosen credential, so a proof never makes PRF outputs or writes a blob that the request did not have. A write is a passkey edit: the login gets a new revision and a history event without values.

### 9.2 Client data and relying party

The service worker builds the client data, with the keys in this order and no white space:

```json
{"type":"webauthn.get","challenge":"<base64url, no padding>","origin":"<origin>","crossOrigin":false}
```

`type` is `webauthn.create` for `passkey_create`. There is no `topOrigin`: only the top frame asks. The app (`webauthn::client_data`) before the owner check:

1. decodes `client_data_json` strictly, and requires exactly these bytes: the JSON `type` matches the command, `origin` equals the request `origin`, `crossOrigin` is `false`, the challenge is canonical base64url of 16 to 1024 bytes. Another key order, white space, an escape, a duplicate or an extra key gets `bad_request`;
2. checks `rp_id`: the origin host equals `rp_id` or ends with `.` and `rp_id`; `rp_id` is not a public suffix of the pinned public suffix list (`psl` 2.1.238, ICANN and private sections: not `com`, `co.uk`, `github.io`); its suffix is on the list; the registrable domain of `rp_id` equals that of the host. `localhost` only for the host `localhost`. A failure gets `unsupported`, so the browser does the request and its own check;
3. computes SHA-256 of the decoded bytes. The app never takes a hash from the extension.

The owner check binds the origin from these bytes, `rp_id`, the request (`rid`, the credential ID or the new account), and the hash. The answer repeats `client_data_json` unchanged.

### 9.3 Answers

| `cmd` | C | `data` |
| --- | :-: | --- |
| `passkey_get` | C | `{ "type": "passkey", "rid", "credential_id", "user_handle", "authenticator_data", "signature", "client_data_json", "algorithm": -7, "prf": {"first", "second"}, "large_blob": {"data"} or {"written": true} }`. `algorithm` is the COSE algorithm of the passkey: -7 (ES256), -35 (ES384), -8 (EdDSA), or -257 (RS256). `signature` is DER ECDSA for -7 and -35, 64 raw bytes for -8, and RSASSA-PKCS1-v1_5 for -257. `prf` and `large_blob` are only there for a request with the extension (section 9.1.1). |
| `passkey_create` | C | `{ "type": "passkey_created", "rid", "item": 12, "credential_id", "attestation_object", "authenticator_data", "public_key_spki", "algorithm": -7, "client_data_json" }` |
| `fill_code` | C | `{ "type": "code", "item": 7, "origin": "https://example.com", "code": "493817", "remaining": 21 }`. `code` has 6 to 8 digits and is a secret value. |

Extension results of `passkey_get`:

- `prf`: the PRF outputs (32 bytes each, secret values), only when the request had PRF inputs and the passkey has PRF secrets (from Credential Exchange). `second` only with a second input. A passkey without secrets gives no `prf`. The outputs use the secret with user verification: the owner check verifies the owner.
- `large_blob`: for a read, `{"data": <the uncompressed blob>}` when the passkey has a blob; no `large_blob` when it has none or the stored blob does not inflate to its size. For a write, `{"written": true}`, or `{"written": false}` when the blob is empty, is larger than 65536 bytes, does not fit a vault field after compression, or the vault could not store it; then the stored blob stays. The sign-in itself still succeeds.
- A write is stored in the vault before the answer goes to the extension. If the browser stops waiting after the owner check, the page gets no passkey but the blob stays stored. The Apassy status then says: "The browser stopped waiting. The page got no passkey. The data the page sent is stored with the passkey." The next write replaces the blob.
- The owner dialog and the Touch ID text say what the page gets beyond the signature: "The page also gets a key made from the passkey" (PRF), "… the data stored with the passkey" (read), and "The page also stores N bytes with the passkey in Apassy." (write).

Byte fields are standard base64 with padding. Before the owner dialog the app may answer `not_running`, `none_open`, `vault_locked`, `no_match`, or `unsupported`: the extension then lets the browser do the request. Protocol errors `bad_request` and `bad_version` also permit fallback. They occur before the dialog; an older app returns them for commands it does not support. After the dialog opens, every failure (`cancelled`, `owner_check_failed`, `excluded`, `refused`, `timeout`, `stopped`) is final: no fallback. An unknown code, a wrong `rid`, or another `data.type` is a failure. No secret, signature, client data, or credential ID goes to a log; `Debug` of the request and answer types hides them.

### 9.4 Caller check

The browser starts the host with the extension origin as its first argument, but any local process can do the same. The argument is not proof. `apassy-browser-guard` (Apassy.app/Contents/MacOS, signing identifier `com.wydrox.apassy.browser-guard`, team `7S3F9767BM`) checks the callers from the operating system, by audit token and code signature:

- **Host** (`caller::check_browser_parent`, before each `passkey_get`, `passkey_create`, `fill_code`): the parent of the guard is `apassy-browser-host` of the same Apassy.app (identifier `com.wydrox.apassy.browser-host`, the team of the guard), and the parent of the host is a known browser. A failure answers `unsupported`; the app never sees the request.
- **App** (`caller::check_peer`, on the accepted connection): the guard gets the connection as its standard input. Its parent is the Apassy app that contains it; the socket peer (`LOCAL_PEERTOKEN`) is `apassy-browser-host` of the same app; the parent of that host is a known browser. In the desktop app and the headless node this check runs for every command but `status` and `show` (section 1), so a macOS source build, which has no guard, refuses `logins`, fills and writes as well as passkeys and codes ("Apassy cannot find its browser check. The browser extension works only with Apassy.app.").

Known browsers are Developer ID applications, checked by exact identifier and team, with the same certificate chain (Apple Developer ID CA, a Developer ID Application leaf, the team in the leaf): `net.imput.helium` (S4Q33XPHB4), from the signature of the official Helium on 2026-10-09; `com.google.Chrome`, `com.google.Chrome.beta`, `com.google.Chrome.dev` and `com.google.Chrome.canary` (EQHXZ8M8AV), each its own exact entry; and `com.brave.Browser` (KL8N8XSYF4), `com.microsoft.edgemac` (UBF8T346G9), `company.thebrowser.Browser` (Arc, S6N382Y83G) and `com.vivaldi.Vivaldi` (4XF3XNRN6Y), each from the signature of the vendor's own download on 2026-12-02 (the addresses and SHA-256 values are in the comment above `knownBrowsers`). For Chrome, the official disk image (`https://dl.google.com/chrome/mac/universal/stable/googlechrome.dmg`, the address that google.com/chrome gives; SHA-256 `88257ad17f1bda730f2a0600e1c7b9155bff2ae5ff9500386f5d4734bb411d55`, 282304813 bytes, Chrome 155.0.8059.40) was mounted read-only and checked on 2026-10-09: `codesign --verify --strict --deep` passes, the app is "Developer ID Application: Google LLC (EQHXZ8M8AV)", notarized (`spctl`: accepted), and its designated requirement is Google's. That requirement also admits `com.google.Chrome.beta`, `.dev`, and `.canary`; each channel app was checked again on 2026-12-02 from its official image. The disk image itself is not signed (only the app in it is). Chrome has the same argument rules as Helium (below) and the same limit: a positive passkey ceremony in Chrome was not run by an automated test. A browser joins the list only after the designated requirement of its official build is checked the same way. Another browser, a Chromium build, or an unsigned browser gets `unsupported` and keeps its own passkeys. The official Chromium build is signed ad hoc, without a team, so the guard cannot tell it from another program; on macOS Apassy does not connect Chromium. The guard compares each audit token again after the signature checks, so an exit, an exec, or a reused process ID fails. It refuses when it has no team signature. Before it starts the guard, Rust checks the guard with `codesign --verify --strict` against its identifier and team, at its place in the bundle; a source build has no guard and refuses. Only a debug build reads `APASSY_BROWSER_GUARD`. The legacy commands keep their checks of sections 1 and 5.

The guard answers `ok\n` with status 0 on success, `unsafe-switch\n` with status 2 only for an unsafe browser switch, and status 1 with no stdout for other refusals. Status 3 answers one fixed line for a refusal that the owner can fix: `restart-browser <name>\n` when the running browser is not the code on its disk (it updated itself and was not started again), or `move-app\n` when signed Apassy code runs from another copy of Apassy.app or from an App Translocation folder. The name comes from the guard's list, at most 32 ASCII bytes. Rust shows "Restart <name> to finish its update." or "Move Apassy to Applications and open it from there."; any other status-3 line gets the generic refusal. The host's check of the app accepts only `move-app`. The check itself stays strict: an updated browser is refused until it starts again. Rust recognizes only the exact status and output pair; timeout, missing or unsigned guard, and unknown output retain their existing refusal messages. All refusals still use `unsupported`. The unsafe-switch message explains that other programs can control this browser and asks the owner to quit and open it normally. The extension displays it for passkeys and codes. Revealing this category is safe: the process that set the switch already knows it, and it reveals nothing about the vault.

**Browser switches.** A signed browser is not enough: Helium started with `--load-extension=<folder>` runs an unpacked copy of the extension with the public key of the store extension, so it has the same ID and the host gets the expected origin. So the guard also reads the arguments of the browser process from the kernel (`sysctl` `KERN_PROCARGS2`, not the text of `ps`) and refuses:

- `load-extension`, `disable-extensions-except`, and every switch that starts with `remote-debugging` (`-port`, `-pipe`, `-address`, …);
- in each form: with `--` or `-` or more dashes, any case, a value after `=` or in the next argument, and also after a `--` argument (Chromium reads no switch there; the guard refuses more than Chromium reads);
- arguments it cannot read: the process is gone or belongs to another user, `kern.argmax` is over 4 MiB, `argc` is not 1 to 256, the executable path and arguments are over 64 KiB, a string has no terminator, or a string is not UTF-8.

It checks every parsed string, `argv[0]` too, so an empty `argv[0]` (which looks like padding) shifts the parse to check more, not less. It reads the audit token of the browser again after the arguments. The environment of the browser is not read. `--user-data-dir` is allowed: a process of the owner can change the default profile as well. There is no switch, environment variable, or file that turns this off. The test build of the guard (`-D APASSY_BROWSER_GUARD_SELFTEST`, `tests/browser_passkeys.rs` only) adds self-test modes that answer `allowed` or `refused` and never `ok`; the release guard has none.

So a browser that Playwright or another automation tool starts (it adds `--remote-debugging-pipe`, and loads an extension with `--load-extension`) never passes. An automated test can check only refusals (`extension-tests/tests/passkey-signed-app.spec.mjs`). The positive check is manual: Helium or Chrome started from the Finder or the Dock, the extension from the Chrome Web Store, a real owner check.

**What the check does not prove.** It proves that a signed known browser (above), started without these switches, started the signed host. It does not prove the extension: the origin argument and the extension ID come from the browser, which trusts its profile. A process of the owner can change the profile of the browser (its preferences, an unpacked extension registered there, a debugging session that the owner turns on in the browser), or start Helium with switches that this list does not name. These are accepted residuals of a same-user attacker. The two socket checks (host to app in section 1, app to host here) have the same limit: on macOS any process of the same user outside the agent sandbox can pass them, and on Linux any process of the same user. So every passkey, new passkey, and code still needs an owner check (Touch ID or the passphrase) in the Apassy app, which shows the origin from the signed bytes and the note that the request comes from a browser; inside an opted-in owner window (ADR 0030) a passkey sign-in or a code can use the window, and a new passkey is always fresh. A verified browser never skips the owner check. A browser that the guard reports as an unsafe instance (`unsafe-switch`, for example remote debugging) gets passkeys and codes only with an owner bypass grant (`browser::bypass`), and a password `fill`, `save`, `create` or `update` (`bypass::password_operation`) only after a fresh owner check of that exact request: the app ignores its `trusted_gesture`, so the owner window never covers it, and no bypass grant does (ADR 0030, Always fresh). The owner check of such a request says "This browser allows remote control, so Apassy asks each time.", and `bypass_status` tells the extension with `asks_each_time` (section 4).

**The passkey switch of the extension** (`extension/background.js`, hardening of 2026-12-01). Turning passkeys on or off in the popup writes `passkeySwitch` = `{ "on": bool, "generation": N }` to `chrome.storage.local` before anything else changes; each write takes the next generation, one write after the other. Off writes the switch first, then unregisters the page scripts, then ends every open passkey request. On registers the scripts first, then writes the switch; a failure of either step turns passkeys off again. The switch survives restarts of the service worker. A content-script bridge that a page kept from before (scripts stay in open tabs after they are unregistered) is refused: a passkey port records the generation when it opens, and the request goes on only while the switch is on at that same generation, every passkey script is still registered, and the page origin is still granted (`passkeyRequestAllowed`). The extension checks this after the bridge is ready, again before it sends the operation, and right before the first native message; a failed check lets the browser handle the request itself, and no native work starts. A switch that cannot be read, or a stored value that is not valid, is off. A missing switch (an install from before it) is taken once from the registered scripts and granted origins.

### 9.5 Cancellation

The extension opens one native port per request, and disconnects it when the page cancels, navigates, closes, sends a new request, or passes the deadline (at most 180 s). The host reads its input in a thread while it waits for the app. When the input ends, the host shuts down the socket at once (`shutdown`, not a timeout) and exits with status 0 without an answer; a broken frame, or more than 4 waiting messages, does the same with status 1. The app sees the hang-up, closes the owner dialog, and signs nothing. A late approval signs nothing.

### 9.6 Agent browser fill

Idle workers send only
`{"v":1,"cmd":"agent_wait","instance":"<32 hex characters>"}`.
The guarded native host forwards this strict packet without page, URL, tab,
document or credential data. The app holds one wait per instance; a replacement
answers the old wait with pending false. After about 50 seconds it answers
`{"ok":true,"code":"ok","message":"Agent wait completed","data":{"type":"agent_wait","pending":false}}`.
An authenticated agent fill request wakes waiting instances with the same envelope
and `pending:true`, so they can discover which instance serves its site. This
signal authorizes no delivery and reveals no requested site or credential.

Only pending true starts targeted polls, at one-second intervals for at most
60 seconds. Each instance consumes a discovery signal once; delivery readiness
can issue a fresh signal after the owner check. A completed fill or ended demand
returns the worker to waiting. Idle host processes restart roughly once per
50 seconds rather than once per second, and idle traffic contains no URLs.
Errors back off for 5, 10, 30, then 60 seconds; a successful wait resets backoff.
The singleton loop starts on worker evaluation, runtime startup and installation,
without an interval keeping the worker alive. Suspension may end a wait; the
next worker evaluation starts a fresh instance and wait.


`agent_poll` sends `instance`, `url`, `document`, `focused`, optional `receipt`,
`filled` field names and `exposed`. The document contains `window_id`, `tab_id`,
`frame_id` (always zero), the browser's `document_id`, and a random
`generation` changed on tab loading, URL updates or tab activation. A secret-free
`chrome.scripting.executeScript` probe of frame 0 obtains the browser-owned
`InjectionResult.documentId`; the probe must report the selected tab URL and frame. No
`webNavigation` permission is required. Credential delivery targets that exact
document ID, and the active document is probed again before delivery. The extension requires
Chrome 120 or later and refuses agent delivery without a browser document ID.
Approval and the `agent_fill` ticket bind to this document within that extension
instance. The response repeats `document` alongside the receipt, origin and secret
fields. Injection uses `documentIds`, with another focus and identity check.

Empty polls preserve the bound target. While unfocused, the extension checks the
selected document's continued existence without choosing a different tab. After
approval, delivery waits up to 60 seconds for a fresh focused poll of that document.
A changed target refuses with "The login page changed. Ask again." The agent
receives status only. Visibility observation and value-free exposure reports last
for the filled value's lifetime, without a two-minute expiry. Remote-debugging
browsers require the same device-local trusted-instance rule on the actual poll and fill.
