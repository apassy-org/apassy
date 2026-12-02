# ADR 0021 — The browser extension: fill a login on a website, after Touch ID for each fill

## 2026-11-02 — Explicit unsafe-instance permission

Agent fills follow [ADR 0036](0036-agent-fills-through-the-extension.md). Their
guarded polls carry the exact native-host guard identity into the bound target.
Only `bypass::authorize_agent_fill` and device-local instance trust can authorize
an unsafe instance; once and five-minute owner passkey/code grants cannot.
Trusted unsafe fills remain marked remotely readable for bouncer routing and
the owner question, with trust checked again before secret delivery.

CDP clients can read pages and drive browser controls, including the extension popup. Therefore the popup can only request permission: Allow / Dismiss and the standard owner check happen in Apassy, brought forward. The global owner-check window applies only after the owner clicks Allow in the native app. Password behavior and normal passkey/code owner checks remain in force.

The signed guard reports `unsafe-switch <compact JSON>\n` with exit 2 after verifying and rechecking the complete process chain. JSON is at most 1024 bytes and contains `bundle_id`, `team_id`, canonical absolute `profile_dir`, `debugging` (decimal port, `pipe`, or `none`), and `unsafe_switches` (names only). Unknown fields, invalid or oversized identities fail closed. Exit 0 remains exactly `ok\n`. Ambiguous profile/transport arguments, unresolvable paths and dynamic port 0 cannot obtain grants. The host forwards authenticated unsafe requests; the app independently verifies the socket peer and owns all decisions.

The identity names a browser INSTANCE, covering all profiles in that process: a CDP client controls all of them. `InstanceIdentity::user_data_root` retains the serialized key `profile_dir` for storage/wire compatibility. The prompt and Settings say “instance (data folder …, remote debugging on port …) — all its profiles”.

Identity parsing follows Chromium's POSIX `base::CommandLine`: case-sensitive names, only equals-separated values, parsing ends at `--`, and the last duplicate wins. We conservatively refuse conflicting duplicates, case variants, extra dash prefixes and valueless identity switches instead of guessing. See [Chromium implementation](https://github.com/chromium/chromium/blob/main/base/command_line.cc). Unsafe-switch detection remains separate and deliberately detects ignored variants too. Data folders expand tilde, resolve relative paths against the kernel-reported browser cwd (refused when unavailable), and use realpath without case folding.

Bypasses authorize ONLY owner extension passkey and one-time-code actions. They live only in app memory: Once consumes the exact refused command with its random extension nonce and the same native-messaging connection. The host inserts connection provenance and rejects client-supplied provenance. The app keeps a bounded, five-minute refusal registry and compares the complete parsed command before consuming Once. The extension retains the original packet and native port through permission and retry; cancellation/deadlines close them. Five minutes expires 300 seconds after approval and covers owner passkeys/codes across all profiles in this instance, as stated in the prompt. Vault epoch or owner-window generation changes revoke grants, including Mac lock/sleep, and app shutdown discards them. Exact equality includes bundle, signing team, canonical user-data root, port/pipe and switch names. Helium on port **9223** can never authorize Helium on **9222**. There are no wildcard or port-wide grants.

Agent-fill instance trust is a separate durable setting, stored with the protected native helper in the device-only, non-synchronizing Keychain access group, like owner frequency. Only Apassy exposes adding, after an owner check; the extension cannot add trust. Remove needs no check. Missing, malformed or unavailable protected storage denies agent trust. Trust alone never grants an owner passkey or code bypass. The public API for #62 is `browser::bypass::authorize_agent_fill(&InstanceIdentity) -> bool`; it consults ONLY `trust::trusted_for_agent_fill`, with no bypass argument or fallback.

Residual risk: during a bypass a CDP client can trigger covered operations (subject to normal owner checks/window), observe page data and read filled codes. A trusted agent profile permits deliberate credential exposure to that controlled browser. Directory/port identity does not identify individual CDP clients; replacing a browser process with another signed instance using the exact profile and switches retains identity. Switch values, URLs, environment, profile files and vault contents are excluded from guard output. The canonical profile path itself is local metadata and can include the Mac account name.

Date: 2026-10-06.
Status: ACCEPTED in scope by the owner on 2026-10-06 ("czy możesz stworzyć chromium extension jak 1password?"). The owner set the rule for secrets: "agenci i automatyczne użycie nigdy nie widzi hasła. wyjątkiem jest użycie przez użytkownika (człowieka) czy to pokazanie sekretu w aplikacji czy wstawianie sekretów - Touch ID lub hasło przy każdym wypełnieniu". The other choices below are proposals; the open decisions are D1 to D6 in the last section.

## Current supersession — 2026-10-17

The owner approved the main-flow UX plan on 2026-10-17. The current [browser contract](../contracts/browser-v1.md) adds metadata-only `suggestions`, optional site access for an inline chooser, document/frame/form-bound filling, and an explicit password-only `update` after a fresh check for the exact login, username, origin, and revision. Same-origin frames are supported; a cross-origin form has an explicit open-in-own-tab recovery route. This supersedes the original top-frame-only, no-inline-menu, and no-existing-login-update limits below (D2 and the update part of D3); it does not authorize direct cross-origin frame filling (D4).

The owner also explicitly accepted desktop Copy on 2026-10-17. [ADR 0027](0027-owner-desktop-copy.md) supersedes only the two-owner-routes restriction in §1 by adding freshly authenticated, expiring desktop Copy. Broker and owner socket APIs remain secret-free, and every browser fill still needs its own owner check. The sections below preserve the decisions and proposals as recorded on their original dates.

## Current supersession — 2026-10-31

[ADR 0030](0030-owner-check-window.md) supersedes the every-fill identity-check
rule below for the owner's opt-in local verification window. Every time is still
the default. Covered browser actions can complete directly from a trusted browser
gesture during that window. The earlier guarantee that browser automation always
needs a new biometric check applies only to Every time. Reveals, copies, durable
grants and passkey creation/removal stay fresh. The historical text below is
preserved as the original decision.
## Owner decision — suggestions on all sites, 2026-10-31

Suggestions are on by default for every granted HTTPS origin and `http://localhost/*`. Existing broad passkey access also enables suggestions after updating, without another setup step. The popup has one **Suggest logins on all sites** switch in Settings. Without broad access it offers one user-gesture permission request. **Not on this site** stores a hostname exclusion in extension local storage; it does not revoke another feature's access. One dynamic registration replaces the old per-host registration, without duplicates.

Focus, including an already-focused field after injection or reload, requests only site-matched titles and usernames. Username filtering has a separate empty state and Show all recovery. Missing Website guidance is conditional advice, never an assertion inferred from an empty username filter. Both stored and page hosts use IDNA canonicalization; ICANN and private public suffix Website values are refused using the existing pinned `psl` crate. Ports, HTTPS requirements and host/subdomain rules remain strict; there is no eTLD+1 or sibling widening. IDNA and PSL redistribution notices are in `licenses/browser-domains/`.

Same-origin `srcdoc` and `about:blank` frames use origin fallback only when browser sender origin equals the top-level origin, with the exact document and form token revalidated. Cross-origin frames and form actions explain refusal. The popup and closed-shadow inline chooser each have one trusted-event owner-action gate; every fill/save/update/create still goes through the app's owner gate. ADR 0030 above defines when that gate can reuse a recent local check.

The popup uses account rows, site-local metadata search and a separate settings route. Dismissing an approval panel does not cancel the app request.

## Implementation notes — post-submit offers, 2026-11-01

A trusted submit-control click or Enter followed by submit can capture a password
only after trusted input in that password field. Apassy filling clears that input
marker. Cross-origin form actions, OTP/search forms, ambiguous password pairs and
mismatching confirmations are refused. Marked new-password fields take precedence
on password-change forms. A navigation to another document in the same tab/origin,
or a same-document URL change/form removal/hiding after submission, makes an offer
eligible. A page that only clears the submitted password field does not: a failed
sign-in looks the same, and an update offer could then replace a saved password with a
mistyped one. This detects a submission and transition, not proof of authentication.

The top-frame isolated content script passes the typed value directly to a worker
Map. Each entry is bound to the tab, exact origin and source document; it is
discarded on dismissal, consumption, tab close, origin change, access revocation,
or an absolute three-minute deadline. A submission without a transition expires
after 15 seconds. Worker suspension/restart loses the offer safely. No credential
uses local/sync/session storage, logging, page attributes or the banner DOM.
Username-first metadata has a separate three-minute tab/origin bound. JavaScript
references are cleared; this is not a claim of guaranteed heap zeroization.

Existing metadata-only `suggestions` uses the app's case-insensitive duplicate
identity, then preserves the exact stored username for the update gate. Multiple
matches or a full prefix result never guess: the banner says why, offers only Close,
and the password is erased at once. When the app is locked, not running, has no open
vault or does not answer, the banner still shows, names the reason and the next step,
and offers Show Apassy; Save asks the app again and proceeds only on a clear save or
update decision. Meanwhile the password stays in worker memory under the same deadlines. The extension never requests stored passwords to compare
them. Only a trusted banner Save/Update click sends the captured password through
the existing `save`/`update` app paths and their owner gate (including ADR 0030).
Protocol negotiation contains metadata only and stays inside the capture deadline.
An uncertain response offers no automatic retry.

The closed-shadow top-right banner uses a private top-layer popover with
visibility tracking and a stable trusted pointer/key activation before an action.
Host opacity, occlusion and page focus cannot authorize a hidden action. A trusted
press that this guard refuses says so in the banner. While the banner is up, the
inline account suggestions stay closed, so the two panels never overlap.
Permission-removal messages stop existing scripts even after host injection
authority is lost, and revocation also clears credentials awaiting browser API
validation. Ungranted navigation URLs are treated as revocation.
The banner follows study 06 of the extension redesign.
**Never for this site** shares `loginSuggestionsExcluded` with **Not on this site**:
one reversible hostname choice disables both passive features, avoiding two hidden
and conflicting preference lists. Toolbar settings restores them together.

The inline menu stays vertically anchored to its field, left-aligned where the
viewport permits, at least the field width within viewport bounds. Its preferred
width is 280–420px (wide fields retain their width). It flips above when it would
cover Submit and fits there, otherwise uses the larger available vertical space
and scrolls. It never relocates beside the form; scroll and resize recompute it.

## Context

- The [product vision](../product-vision-v1.md) left "universal autofill" out of the MVP. Login items exist (`username`, `password`), and the 1Password import keeps their addresses as a visible detail "Website" ([import](../operations/import-1password.md)). The owner must copy a password out of the window today.
- The vault is open only in the app process ([ADR 0017](0017-owner-command-line.md), context). A browser extension cannot read it.
- Two channels leave the app today: the broker socket for agents never returns a secret value, and the owner socket never returns a secret value either. Only a reveal in the window shows a value, after a fresh owner check (goal item A4).
- The agent profile denies the data directory, each Unix socket in it, and the start of each program in Apassy.app except `apassy-mcp` and `apassy-hook` ([isolation](../operations/isolation.md)).

## Decision

### 1. The rule

An agent, a rule, the bouncer, or any other automatic use never receives a password. A person receives one in two ways only: a reveal in the window, or a fill in the browser. Each fill needs its own owner check: Touch ID now, or the master passphrase now. No fill reuses the check of another fill, and no setting turns the check off.

### 2. What the extension does

| The extension can | The extension cannot |
| --- | --- |
| Show the logins whose website matches the page in the active tab: the title and the username | List the vault, search it, or see another kind of item |
| Fill the username and the password of one login into the page, after the owner check in Apassy | Receive a password without the owner check, or keep one after the fill |
| Save the login that the owner typed on a page, after the owner check ("Save this login") | Make a password itself, or put one on the pasteboard |
| Create a login with a new password that the app makes, and fill it, after the owner check ("New password") | Change the password of a login that exists |
| Show whether Apassy runs and whether the vault is locked, and bring the window to the front | Unlock the vault, change or delete an item, or reach the agents and the rules |

Version 1 fills the top frame of the active tab only. It has no inline menu in the page (D2).

### 3. Parts

| Part | Where | What it does |
| --- | --- | --- |
| Extension | `extension/` in the repository, `Contents/Resources/browser-extension` in Apassy.app | Manifest V3. The popup, the background service worker, and the fill function. Permissions: `nativeMessaging`, `activeTab`, `scripting`. No content script and no host permission. |
| Native messaging host | `Contents/MacOS/apassy-browser-host` (`src/bin/apassy-browser-host.rs`) | The browser starts it. It accepts only the extension ID `bbnpgnjnfjlbgggmpnhejpmfjhmmhiih`, checks the size of each message, and passes it to the browser socket. It keeps nothing. |
| Browser socket | `browser.sock` in the data directory (`src/desktop/browser.rs`) | The app answers `status`, `show`, `logins`, `fill`, `save`, and `create`. A fill, a save, and a create open the owner check dialog. |
| Host manifest | `NativeMessagingHosts/com.wydrox.apassy.json` of each browser | "Connect" in Settings > General > Browser extension, or `apassy setup browser`, writes it (`src/browser/install.rs`). |

The wire is in [browser-v1](../contracts/browser-v1.md).

The key in the manifest is the public key of the Chrome Web Store item (made on 2026-10-08, D5), so the folder in Apassy.app and the store install have one ID, `bbnpgnjnfjlbgggmpnhejpmfjhmmhiih`, in every browser and every profile. The store keeps the private key.

### 4. A fill

1. The owner opens the popup (the toolbar button, or the shortcut of the browser). The service worker takes the address of the active tab from the browser (`tabs`, with `activeTab`), not from the page.
2. The app answers `logins` with the matching logins (section 5): the item ID, the title, and the username. No owner check: these are not secret values (see "What this does not protect").
3. The owner chooses a login. The service worker sends `fill` with the item and the address. The popup can close; the service worker keeps the native port open, so it waits.
4. The app checks the match again and opens the owner check: `OwnerRequest::FillLogin`. The proof names `OwnerAction::FillLogin { item_id, login, origin }`: one login with its title as the owner saw it, one site. The dialog says "Fill the login "GitHub" (rafal) on https://github.com in your browser" and "Your browser asked for this. If you did not choose this login in your browser just now, click Cancel." macOS shows "Apassy is trying to fill "GitHub" on github.com".
5. When Touch ID can run, the window stays where it is: the system prompt is enough. When the owner must type the passphrase, the window comes to the front.
6. With the proof, the app checks the title and the match a third time and answers with the username and the password. The response goes through the host to the service worker. Only when the socket took the answer does the app record the fill in the history of the item (a `revealed` event with the detail `browser https://github.com`). The dialog closes 225 s after the request, before the socket stops waiting, so a late owner check fills nothing.
7. The service worker runs the fill function in the top frame of that tab. The function first compares `location.origin` with the origin of the answer. A tab that went to another site gets nothing. The function sets the two fields and sends `input` and `change`. The service worker drops the values.

One owner check dialog is open at a time. A fill while another dialog is open gets `busy`. A lock, a vault switch, or a closed dialog ends the fill with nothing filled.

### 5. Which site gets a login

The match is strict, because a wrong match gives a password to the wrong site.

- The page must be `https:`. `http:` works only for `localhost`, `127.0.0.1`, and `[::1]`.
- The websites of a login are its visible fields `website` and `url`, and its visible details whose label starts with "Website" or "URL". The login form has the field Website. The 1Password import puts the first address there, and the other addresses in the details "Website 2", "Website 3", and so on. A value without a scheme counts as `https://`. The form refuses a Website that is not a web address.
- The page matches when its host is the host of the website, or ends with "." and that host. So `github.com` matches `github.com` and `gist.github.com`, and `accounts.google.com` does not match `google.com`.
- A website `www.example.com` also matches `example.com`, but not the other subdomains of `example.com`: a site that hosts other people's pages on its subdomains often has its login on `www.`.
- An IP address matches only itself. The port of the page must be the port of the website. A website without a port matches only the default port: on `localhost`, another port is another program.
- Archived logins and other kinds of items never match.

This is narrower than the "registrable domain" rule of most password managers, and it needs no public suffix list.

### 6. Agents

- A sandboxed agent cannot connect to `browser.sock` (it is in the data directory) and cannot start `apassy-browser-host` (it is in Apassy.app). The test `profile_denies_the_browser_socket` checks the socket.
- A browser starts the program of a host manifest outside the sandbox. The profile denies a write to every `NativeMessagingHosts` folder, so an agent cannot replace the Apassy host (`profile_denies_native_messaging_host_manifests`).
- A Chromium profile keeps the folder of each unpacked extension in `Preferences` and `Secure Preferences`, and a Chromium build cannot keep the check of these files secret. The profile denies a change of these files and of `Local State`, and a new, renamed, or deleted profile folder of the browsers in section 8, so an agent cannot point the Apassy extension at its own code (`profile_denies_changes_to_browser_profiles`). This rule was measured with `sandbox-exec`, not against an attack on a live browser.
- `apassy setup browser` works only from the `apassy` program inside an app bundle. The profile protects the bundle, not a source tree: from a source build, the manifest would name `target/debug/apassy-browser-host`, which an agent can rebuild.
- An agent that drives a browser cannot fill without the owner: each fill waits for Touch ID or the passphrase.
- The value goes to the page. A program that reads the page can read it there (see below).

### 7. Save and create

Accepted by the owner on 2026-10-06 (D3). The wire is in [browser-v1](../contracts/browser-v1.md), section 8.

- "Save this login": the service worker reads the username and the typed password from the top frame of the page and sends `save`. The app asks for the owner check ("For https://example.com: save the login "Example" (rafal). The password comes from the page.") and adds a login with the website of the page. The password waits in the ticket of the dialog and is erased when the dialog closes.
- "New password": the app makes the password with `getrandom` (12 to 64 characters, letters and digits, and symbols when the owner wants them), adds the login, and only then answers like a fill. The extension fills the username and each new password field. So the password is in the vault before the page gets it, and it never goes to the pasteboard. The extension has no generator of its own.
- A login with the same username for the page gets `exists`. Version 1 does not change the password of a login that exists: the owner edits it in the app.
- The title and the username of a save or a create come from the browser, and they show in the dialog. The app refuses a line break, a control character, and a bidirectional format character in them, puts the site first in the dialog, and shows at most 64 characters of the username. The Touch ID prompt names the site from the page address, not from these fields.

### 8. Install

- Settings > General > Browser extension lists the Chromium browsers on this Mac. "Connect" writes the host manifest of one browser and opens the page of the extension in the Chrome Web Store in it, where the owner clicks "Add to Chrome", once for each browser. The section shows when the extension last sent a request, so the owner sees that it works.
- `apassy setup browser` writes the same manifests from a terminal: Helium, Google Chrome, Chromium, Brave, Microsoft Edge, Arc, and Vivaldi. `--browser NAME` selects one.
- Both refuse a source build. The manifest names `apassy-browser-host` of the running Apassy.app and allows only the fixed extension ID.
- The folder in Apassy.app has the same extension with the same ID, for a load with Developer mode. A browser installs an extension from another app only through the Chrome Web Store or an enterprise policy. An update of Apassy.app updates the folder, and the browser loads it at its next start.
- A store install is checked by the browser: a changed file of the extension on disk disables it.

## What this does not protect

- **The page has the password.** After a fill, the scripts of the page, the other extensions with access to the page, and a program that controls the browser (DevTools Protocol, Playwright, an AI browser extension) can read the field. Do not fill in a browser window that an agent controls.
- **Titles and usernames.** A process of the same user outside the agent profile can connect to the browser socket and ask `logins` for a site. It gets the titles and the usernames of that site while the vault is unlocked. It gets no password without the owner check. The same process can already read the screen and the pasteboard. Since the hardening of 2026-12-01 the desktop app and the headless node (`apassy owner serve`) answer every command but `status` and `show` only to a peer that passes the caller check of browser-v1 section 9.4 (on macOS the signed host of the same Apassy.app, started by a known signed browser), so a direct client of the socket gets `unsupported`. In the other direction the host authenticates the app on the connected socket before every request (browser-v1 section 1).
- **A false fill request.** The same process can ask for a fill. The owner sees the login and the site in the dialog and in the Touch ID prompt. A request that the owner did not start must be cancelled. Such a process can also wait until the owner starts a fill and send its own request for the same login first: the extension then gets `busy`, and the prompt looks the same. The app now checks its peer for these commands (browser-v1 section 1); a same-user process that drives a verified browser is not excluded by that check. This is the limit of ADR 0017 too: a program of the owner's user outside the profile can already read the screen and the pasteboard.
- **The extension ID is public.** Any extension with the same key has the same ID, but an unpacked extension needs the Developer mode and an action of the owner, or a browser started with `--load-extension`. Such an extension still needs the owner check for each fill.
- **A site that hosts other people's content** on subdomains of a stored website (for example `sites.google.com` for a login stored as `google.com`) matches. Store the exact host of the login page when that matters.
- **Frames.** Version 1 does not fill a login form in a frame of another origin. The owner copies from the window there.
- **A false save or create.** A process of the same user outside the agent profile can ask for a save or a create, as for a fill. After one owner check that the owner did not mean, a save adds a login to the vault, and a create also gives that process the new password. The dialog and the Touch ID prompt name the site; cancel a request that you did not start. "Save this login" sends a typed password through the host that the manifest names; the agent profile denies a change of the manifest and of the browser profiles, so a sandboxed agent cannot put its own program there.
- **Addresses with other letters.** A website with letters outside ASCII (for example `münchen.de`) does not match yet. The 1Password import keeps such an address as a detail.

## Open decisions for the owner

| # | Decision | Proposal |
| --- | --- | --- |
| D1 | Pairing of the extension (one owner check makes a key in the extension, and the app answers only to it), or a check of the code signature of the socket peer and of the browser that started it. | The peer check is in the desktop app and the headless node for every command but `status` and `show`, and the host checks the app before every request (hardening of 2026-12-01, browser-v1 sections 1 and 9.4); pairing is not done. |
| D2 | An inline menu in the login fields of the page. It needs a content script on every site. | Later. |
| D3 | A password generator and "save this login". | Decided on 2026-10-06: section 7. A change of the password of an existing login is later. |
| D4 | Frames of another origin. | Later, with a host permission for the frame. |
| D5 | Distribution in the Chrome Web Store. Its ID goes into `allowed_origins` next to the unpacked ID. It would make the install one click: "Connect" would open the store page. | Accepted by the owner on 2026-10-08 ("opublikuj w Chrome Web Store"). Published on 2026-10-09 after one rejection for keywords in the description: <https://chromewebstore.google.com/detail/apassy/bbnpgnjnfjlbgggmpnhejpmfjhmmhiih>. "Connect" opens it. [chrome-web-store](../operations/chrome-web-store.md). |
| D6 | One-time passwords (TOTP) of a login. | Later, with the same owner check. |

## Relation to other records

- ADR 0006 and ADR 0010 stay valid: a fill is an owner action, with a fresh owner check and a proof for one action.
- ADR 0017 stays valid: the owner socket still never returns a secret value. The browser socket is a separate channel with a separate wire.
- ADR 0020 stays valid: the phone cannot fill or reveal.
- The product vision gets one exception to "no universal autofill": a fill by the owner, in a Chromium browser, with an owner check for each fill.
