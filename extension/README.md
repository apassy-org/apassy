# Apassy for Chromium browsers

This extension fills a login or a one-time code on a website from your Apassy vault, and can answer passkey requests with the passkeys in Apassy. You choose the login in the toolbar popup or in the field suggestions. Apassy asks for confirmation before each fill: Touch ID or your passphrase on macOS, and your passphrase on Linux by default. Agents never get a password through it.

Toolbar actions and field suggestions fill the top frame or a same-origin frame, each bound independently. For a cross-origin embedded sign-in, open that sign-in page in its own tab and enable its own site access. Passkeys and one-time codes remain top-frame only.

| Feature | Browsers |
| --- | --- |
| Fill, save, and create logins on macOS | Helium, Google Chrome, Chromium, Brave, Microsoft Edge, Arc, Vivaldi |
| Passkeys and one-time codes on macOS | Helium (`net.imput.helium`, team S4Q33XPHB4) and Google Chrome stable (`com.google.Chrome`, team EQHXZ8M8AV), from the official signed download, started normally |

| Logins, passkeys and one-time codes on Linux | Google Chrome stable on Ubuntu 24.04+ and Debian 13+, started normally (observed on x86_64, 2026-11-10). Debian 13's packaged Chromium when at least one Debian `webext-*-chromium` package is installed: its wrapper's `--load-extension` is accepted only for those root-owned folders in `/usr/share/chromium/extensions`, and its empty value without such a package is refused (ADR 0045). Snap and Flatpak browsers, Ubuntu's Chromium snap included, cannot start the host and are listed as not supported (see `docs/reviews/linux-acceptance-2026-11.md`) |

On Linux, install the desktop vault package and run `apassy setup browser --browser chrome` or `--browser chromium`. Native messaging manifests use `$XDG_CONFIG_HOME` (default `~/.config`) under `google-chrome/NativeMessagingHosts` or `chromium/NativeMessagingHosts`. The root-owned host is `/usr/lib/apassy/apassy-browser-host`; the extension folder is `/usr/share/apassy/browser-extension`. Chrome Beta/Dev/Canary, Snap/Flatpak browser packages and arbitrary source builds are not supported. Linux checks kernel peer credentials, the direct browser parent, its root-owned executable and unsafe switches; `--load-extension` passes only for root-owned Debian system extension folders. Chrome rewrites its process title, so `/proc/PID/cmdline` is one string; the check reads every word of it. A hardened peer's executable cannot be independently authenticated by the app; compromised same-user processes remain outside this defense-in-depth boundary (ADR 0045). Linux has no signed macOS browser-instance bypass. These source and synthetic checks do not establish a live browser ceremony.

On macOS, for passkeys and codes, Apassy checks that the browser is the signed Helium or Google Chrome and that it was not started with `--load-extension`, `--disable-extensions-except`, or a `--remote-debugging-*` switch (docs/contracts/browser-v1.md, section 9.4). In another browser, or in Helium or Chrome that an automation tool or a debugger started, Apassy answers that it cannot verify the browser: the browser then does a passkey request itself, and "Fill code" fills nothing and shows that message. Chrome Beta, Dev, and Canary are not accepted. The positive passkey ceremony in Chrome has not been run by an automated test. This check does not prove the extension itself, so Apassy asks for confirmation in Apassy before each passkey and each code in every browser.

## Load it

1. In Apassy, open Settings > Tools > Browser extension and click Connect next to the browser. (`apassy setup browser` in Terminal connects every browser at once.)
2. Apassy opens the extension in the Chrome Web Store: <https://chromewebstore.google.com/detail/apassy/bbnpgnjnfjlbgggmpnhejpmfjhmmhiih>. Click Add to Chrome.

Without the store: turn on Developer mode on the extensions page of the browser, and drag this folder (`/Applications/Apassy.app/Contents/Resources/browser-extension`) onto the page. An update of Apassy updates the folder. The browser loads the new version at its next start. Logins work this way; passkeys and codes need Helium or Chrome (see above).

To fill a login, focus its username or password field, then click the Apassy button in the toolbar, or press Command-Shift-L on macOS or Ctrl-Shift-L on Linux. Choose a login, then confirm in Apassy. When a page has several forms, the field you were in determines the form: the focused one, or the last one you focused in this frame (at most five minutes before, at the same page address) when opening the popup took the focus away. Without either, the popup uses the page's only login form, or asks you to click the password field you want. A navigation or a replaced form cancels delivery. Apassy never submits the website form.

Suggestions are on by default on all granted HTTPS sites and localhost. Broad access previously granted for passkeys also enables suggestions after updating. Without broad access, the popup offers **Allow suggestions on all sites** once. Open **Settings** for the **Suggest logins on all sites** switch, **Not on this site** exclusion and passkeys. Exclusions stay in extension local storage by hostname. Turning off suggestions does not revoke passkey access.

Focus a login field, including an already-focused field on reload, to retrieve site-matched titles and usernames only. Conservative label/aria/placeholder signals support username-first forms. Search, OTP, hidden, read-only, newsletter-only and text-displayed password inputs are excluded. Type part of a username to filter, or choose **Show all accounts**. A username filter miss is different from having no site logins; a missing Website prevents matching but is never inferred from a prefix miss. Popup search also filters only returned site metadata. Press Option-Down or Down to enter the menu, arrows and Enter to choose, and Escape to dismiss. The closed-shadow menu measures available space, avoids page actions and uses a field button/toolbar when space is tight. Every fill requires a trusted choice and app approval. Open page shadow roots and same-origin `srcdoc`/`about:blank` frames are supported; closed roots and cross-origin sign-in forms are not.
A username-first page reports **Username filled**. Continue on the site, then explicitly choose the account again for its password. Unlocking Apassy alone does not fill. The toolbar retains a nonsecret result for the same document for up to five minutes, including after the approval closes the popup.

To save a login that you typed on a page, click "Save this login". The extension reads the username and the password from the page and sends them to Apassy, which asks you to confirm. When that username is already saved for the page, the popup offers to update that login instead.

On sites with suggestions on, a sign-in that navigates, or hides or replaces its form, also shows a "Save this login in Apassy?" banner. When Apassy is locked, not running or has no open vault, the banner says so; unlock or open Apassy (**Show Apassy**), then press **Save**. When several saved logins match, the banner says why and saves nothing.

To replace a saved password, open **Details** for the exact existing account, then select **Update login** in the popup. Review the account, then choose **Update this login**. Apassy reads the password from the selected form and asks for fresh owner approval. It selects the new-password field in a change-password form and requires matching confirmation values. If several unmarked password fields make the source unclear, update the login in Apassy. It updates only that account’s password; Website, passkey, one-time code and other details are preserved. If a save or update answer is lost, check the account in Apassy before trying again. The extension never retries by creating a duplicate.

To sign up with a new password, click "New password". Choose the length and whether it has symbols, then click "Create and fill". After you confirm, Apassy makes the password, saves the login, and fills it into the page. The extension never makes a password itself.

On a sign-up form, the field panel shows **New account**, the account it will save (the email or username of that form, also a read-only one, and the site) and **Use Strong Password**. It does the same create: after you confirm in Apassy, Apassy makes the password, saves the login, and then fills the password and its confirmation field. The panel says **Saved in Apassy**, or why not; when you cancel, nothing is filled or saved. If the account on the page changed meanwhile, nothing is filled. If the page replaced its confirmation field, the panel says **Confirmation not filled**, and the saved login fills both fields from the list. Use Strong Password is offered only when every password that Apassy can make fits the field: its `maxlength`, `minlength` and a strictly simple `pattern` (one character class or `.` with a length, such as `[A-Za-z0-9]{16}`) set the length (12 to 64) and whether symbols are used; for any other pattern, an empty one included, make the password in Apassy. If the field's rules changed while you approved, the login is saved but not filled, and the saved login can fill it. A password that Apassy filled is never offered again by the save banner, also after an edit that comes back to it. On such a form the toolbar popup leads with the same **Use Strong Password**; it keeps **New password** only when the page has no email or username yet. A form is a sign-up when its submit button, the nearest heading, the form, the page title or the URL path says so (create account, sign up, register, join; Polish, German, French and Spanish forms too) and nothing earlier in that order says sign in; "get started" counts only when nothing says sign in. Without such words, a `new-password` field or a password-and-confirmation pair decides, unless a "new password" heading says it is a reset page. A current-password field, a third password field, or reset, forgot or change-password words mean it is not a sign-up. Saved logins of the site stay listed below the button.

A mouse press in the field panel (Fill, Use Strong Password) lets Apassy reuse a recent check of **How often to ask** only when the panel had been fully visible and in place for half a second when you pressed, and the click ended on the same button; a key press (Enter, Space) never reuses one. Otherwise Apassy asks you again. The page cannot restyle the panel. A navigation inside the page or of its top page, also one that comes back to the same address, ends a pending fill.

The popup acts on the field you chose: the one you clicked, tabbed into or typed in, also after opening the popup took the focus away. A field that the page focused by itself in another form is not taken; the popup then asks you to click the password field you want. It saves or creates only for the account it showed; if the page shows another one, it says so.

To fill a one-time code, open the account’s Details and click "Fill code" for a login that has one. After you confirm, Apassy puts the code into the one-time-code field of the page (a field marked `autocomplete="one-time-code"`, or a row of one-digit fields that starts with one). The popup never shows the code, and the extension does not copy it.

## Passkeys

In popup Settings, turn on "Use Apassy passkeys in this browser". The browser asks you to let Apassy read and change data on https sites (and on `localhost`, for a local test site). Turn it off there, or remove the site access in the browser, to stop.

When it is on, a site that asks for a passkey asks Apassy. Apassy shows the address of the site and asks for confirmation in Apassy for each sign-in and each new passkey. The browser does the request itself when Apassy cannot serve it before that check: Apassy does not run, the vault is locked, Apassy cannot verify the browser (see the table above), Apassy has no passkey for the site, or the site asks for something that Apassy does not do (a security key, a passkey in the address bar list, a "prf" or "largeBlob" extension for a new passkey, an algorithm other than ES256 for a new passkey, enterprise attestation). A sign-in can use the "prf" extension (inputs of 0 to 1024 bytes, at most 256 credentials in `evalByCredential`) and the "largeBlob" extension (a read, or a write of up to 64 KiB; a write that does not fit the 64 KiB request of the app goes to the browser, and an empty write gets `written: false`). A read of a passkey without a blob gives `largeBlob: {}`. The site gets the other results only when Apassy sends them. After you cancel the check, the site gets an error and the browser does not ask again.

How it works:

- `passkey-page.js` runs in the page, in the top frame only, and wraps `navigator.credentials.create` and `get`. It is as untrusted as the page. It sends the options to `passkey-bridge.js`, which forwards them to the service worker over a port of its own for each request.
- The service worker takes the origin from the browser (the sender of that port), never from the page. It checks that the sender is the active top-level document of a tab on an https origin (or `http://localhost`), and that the RP ID is that host or a parent of it. It builds `clientDataJSON` itself and sends it, with a random request ID, to Apassy over a native port of its own (`passkey_get`, `passkey_create`; all bytes in standard base64). Apassy checks the RP ID again with the public suffix list and hashes and signs exactly these bytes.
- The answer goes back only through the same port, after the service worker checked the request ID, the bytes, the RP ID hash, the flags, and that the same document is still on the page. A cancel, a navigation, a new request of the same tab, or the deadline (30 to 180 s) closes the native port, so Apassy ends its check and signs nothing. A late answer goes nowhere.

The extension does not use the browser's `webAuthenticationProxy`, keeps no passkey, and never logs a request or an answer.

## Permissions

| Permission | Why |
| --- | --- |
| `nativeMessaging` | To talk to the Apassy app on this computer. |
| `activeTab` | To read the address of the page and fill it, only after you click the Apassy button. |
| `storage` | To retain a short-lived nonsecret action result in extension-only browser session storage. No password, account label or page query is stored. |
| `scripting` | To put the username, the password, or a one-time code into the fields of that page, and to run the passkey scripts. |
| Site access to https sites and `localhost` (optional) | Only after your explicit choice: login suggestions run on selected sites; passkey scripts run on their granted sites. Turning either feature off stops its scripts. Remove site access in browser extension settings to revoke the grant. |

Without optional login suggestions or passkeys turned on, the extension has no access to a site until you click its button. It sends nothing to the internet, keeps no password, passkey, or code, and does not use the clipboard.

Each extension with this folder has the ID `bbnpgnjnfjlbgggmpnhejpmfjhmmhiih`. Apassy answers only this ID.

## Synthetic checks

From `extension-tests/`, run `node --test fixtures/login-journey/*.unit.mjs fixtures/passkey-bridge/*.unit.mjs` for worker and synthetic DOM checks. After the existing `npm ci --ignore-scripts`, run `npx playwright test tests/login-journey.spec.mjs --workers=1` for isolated Helium with the mock host. `support/fixtures.mjs` creates and deletes its temporary browser profile and profile-local native-host manifest. It does not use the owner's profile or vault. These checks do not establish real native owner approval, signed-browser passkeys, or real vault acceptance.

## Domain matching and development checks

Unicode Website/page hosts canonicalize to punycode on both sides. The pinned public suffix list rejects public-suffix Website values, including private suffixes such as github.io. A Website matches only itself and its children (plus the existing www alias), with exact nondefault ports and HTTPS outside loopback. There is no sibling or eTLD+1 widening.

Run `node extension-tests/cdp/suggest-smoke.mjs /absolute/evidence/path` for the isolated Helium CDP smoke on port 9371. This has no Playwright import or build step. Public sites are loaded and focused only; the mock-host screenshots do not qualify native owner checks. The post-submit save banner remains a follow-up.
