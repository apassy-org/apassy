# ADR 0030 — How often to ask for Touch ID

## Superseding owner decision — 2026-11-02: global window

This section supersedes every narrower scope and heartbeat rule below. The chosen
frequency is GLOBAL: every `OwnerAction` selected by the local owner controller
consults the same window. This includes reveals, secret and OTP copies, CLI owner
requests, backups, exports, passkey creation/removal, all agent decisions and
durable grants, production, settings, pairing, devices and token changes. Exact
question clicks, account selection, site checks and proof binding still apply.
The window never autonomously chooses an agent answer. Remote signatures do not
seed it; a local action answering a remote question can use it. Changing the
passphrase and enabling Touch ID unlock still need the actual passphrase as input.
Every time keeps asking each time. Successful Touch ID and passphrase vault unlock
already seed the window, so the first fill does not require a second confirmation.

Only the absolute deadline, real screen lock, system sleep, session resignation
(logout/fast user switch), vault lock (including auto-lock), app quit or lifecycle
helper failure/restart end authority. Display sleep and scheduling/heartbeat gaps
do not. Cancelled or failed actions do not clear a previously valid window.
Changing frequency preserves the original verification timestamp, applying the new
duration to it; failed protected-policy storage still falls back to Every time.
Switching/restoring a vault locks/replaces the session and changes its epoch.

The signed, parent-checked lifecycle helper numbers every message and maintains a
monotonically increasing lock counter for explicit lock/sleep/session events.
Rust assigns each spawned helper a distinct identity. Seeding stores that identity
and counter. Before issuing, consuming or delivering a reused proof, Rust sends a
numbered synchronous probe to that SAME helper and waits at most 500 ms for its
matching response. Probes are serialized; late responses cannot satisfy later
requests. A timeout immediately advances the revocation generation and marks the
helper unhealthy. Only one request can remain outstanding: its late response drains
that request but cannot satisfy a later probe. Subsequent probes can recover the
same helper, with retries backed off by 1, 2, then 5 seconds (capped). Broken streams
or exited helpers are terminated/restarted with the same capped restart backoff and
a new identity. Recovery never restores verification or old proofs; a fresh local
authentication must seed a new window with the recovered helper identity and lock
counter. Privacy-safe diagnostics record timeout, restart and recovery transitions.
Fresh authentication remains available throughout.

The helper reads requests off-main and schedules replies on its notification run
loop after explicitly draining pending default-mode run-loop sources, with
synchronous notification callbacks. Pending distributed lock notifications therefore
run before the response after suspension. The reply samples
`CGSessionCopyCurrentDictionary` (console, login and screen-lock state) and the
explicit `IOConsoleLocked` registry state; unknown state fails closed. Counter or
helper identity changes, inactive/locked snapshots, malformed messages, sequence
gaps, EOF and missing replies revoke reuse and force a fresh owner check. Existing
explicit revocation events remain. Heartbeats supply idle sampling and diagnostics,
not a timing-based authority lease.

Security argument: delayed scheduling alone conveys no evidence of a lock. A
fresh response from the same observer, with the same counter and a positively
active/unlocked OS snapshot, attests continuity without relying on heartbeat
cadence. An observer suspended across lock/unlock must process its queued lock
events before replying; an observer unable to reply grants nothing. Unlock events
never restore an old verification. Generation, vault epoch, exact action and
absolute deadline are still checked at use and delivery.

**Explicitly accepted residual risk:** anyone at the unlocked Mac within the
window can act as the owner, including revealing/copying secrets, approving
production access, pairing devices and changing settings. This includes synthetic
UI input and an inherited CLI owner session. The owner explicitly chose this
global policy. No physical Touch ID, App Nap, lock/sleep or signed-device
acceptance is established by fixture tests; CI and isolated device acceptance
remain required.

Date: 2026-10-31. Status: owner-approved design; shipped in 0.5.8. The global window of the section above shipped in 0.5.13.
Supersedes ADR 0021's every-fill rule for the opt-in modes below. Every time remains
the default. The owner's final decisions supersede the narrower scope proposed in
`docs/reviews/audit-2026-10-31/approvals-frequency.md`.

## Decision

Settings > Security has one row, **How often to ask for Touch ID**:
**Every time**, **1 minute**, **5 minutes**, **15 minutes**, **1 hour**, and
**Until the Mac locks**. The setting is per Mac, shared across its vaults, and never
synced. The active verification is bound to the current unlocked vault epoch.
Changing the setting always requires a fresh local owner check. The change clears
the window, including when choosing a shorter period. The next covered action
checks again.

A successful fresh local Touch ID or vault-passphrase check, including vault
unlock and the passphrase check for Touch ID setup, starts an absolute window.
Setup records verification on its worker before Keychain I/O or delayed UI polling;
its cache deadline cannot slide while storage completes. Any fresh local check can restart that window,
except changing this setting and answering a remote question. Use never extends
it. Remote and iPhone answers neither use nor seed it.

Covered actions:

- Browser password and one-time-code fill, save, create and password update,
  except from a verified unsafe (remote-debugging) browser instance: there a
  password `fill`, `save`, `create` or `update` never reuses the window (see
  Always fresh).
- macOS AutoFill password and code fill.
- Passkey sign-in/assertion through the extension or macOS AutoFill. Its signed
  authenticator data sets UP and UV, as after a fresh check: the owner verified
  locally within the configured window. This is the explicitly accepted session
  verification model, including requests that require user verification.
- Agent **Allow once** and **Development** on agent questions, only after the owner clicks that answer for each exact
  pending request. The window itself never answers a question.

A covered browser action with trusted provenance completes immediately inside the
window. There is no Apassy confirmation sheet or additional click. Multiple
passkey accounts still require selecting the exact account. No passkey is selected
by the window. The system's own AutoFill chooser and prompts remain OS-controlled.

Always fresh: vault unlock; CLI code; app UI reveal/show/copy/large type, including OTP; secret
export, backup and restore; Allow production, Allow in project and all durable
grants; Allow once and let the bouncer evaluate; rule and environment relaxations;
agent connect and token issue/rotate; devices and pairing; remote/iPhone answers;
passkey creation/removal; and this setting. Since the hardening of 2026-12-01 also:
`apassy login` (`OwnerAction::OpenCliSession`, in `needs_fresh_local_check`: a CLI
session is a bearer token for up to 12 hours, so no `LocalWindowSource` permits it);
and a browser password `fill`, `save`, `create` or `update` (`bypass::password_operation`)
whose guard reports a verified unsafe instance (`unsafe-switch`): the app drops its
trusted gesture, so it needs a new `OwnerGate::authorize` check whose proof is
issued for that exact `FillLogin`, `UpdateLogin`, `SaveLogin` or `CreateLogin`
action (item, login, origin, revision as applicable) and vault epoch. A remote-debugging
bypass grant (once or five minutes) covers only passkey and code actions, never these. The owner check and the extension's waiting state say "Asks each time: this browser allows remote control" (owner 2026-12-02; the wording of the approved extension mockup); a separate browser profile started without remote debugging keeps the window. Backup (window and CLI), CLI decision export and CLI agent registration/token
issuance now also take fresh exact-action proofs; the final owner decision
overrides the audit's earlier exemptions. Restore verifies the typed backup
passphrase afresh, and retains its locked result. Existing passphrase-change and
Touch ID setup checks are not relaxed. Unknown actions always stay fresh.

## Enforcement and storage

`OwnerGate` is the only proof issuer. The desktop vault session owns one shared
memory-only `OwnerWindow`, passed to every app gate. Reuse is available only to the
local controller with a live signed browser/AutoFill request or an explicit Allow
once or Development click, and only for the source-specific action allowlist. No wire API accepts
an authorization window or a skip-auth instruction. Each use makes a new non-Clone
proof for one exact action, target and vault epoch. Consumption rechecks the window
generation and absolute deadline as well as the existing proof lifetime. A proof
cannot outlive the remaining window. Fresh local proofs also carry a generation
fence. A read-only delivery fence rechecks the vault epoch, window generation and
deadline immediately before browser or AutoFill response delivery; revocation
between computation and delivery erases the response rather than releasing it. Clocks are injected in tests; production uses the sleep-inclusive macOS `CLOCK_MONOTONIC` through the existing safe rustix API. Rust `Instant` pauses during macOS sleep and is not used for this Mac window or its heartbeat health bound.

The effective policy is a versioned Data Protection Keychain item:
service `com.wydrox.apassy.owner-policy`, account `frequency-v1`, the signed app's
existing access group, `WhenUnlockedThisDeviceOnly`, synchronizable false. Policy
reads do not request biometry. Every native command retains the signed containing
app parent check. The narrowly typed setter is called only after validating the
fresh setting-change proof. Writes read back the exact value. Missing, malformed,
unknown, unreadable or failed storage means Every time; there is no preferences
file fallback. A source build without the protected helper cannot enable reuse.

The extension has no window timer, cache, secret or window token. Inline-menu and
popup secret actions require `event.isTrusted`. The isolated passkey bridge checks
the browser's transient `navigator.userActivation.isActive`; a fabricated page
event without activation is refused, even if it claims a gesture. The new signed
native host adds a protocol marker after its caller check. The app independently
checks the signed peer. An old extension or host without both gesture provenance
and the host marker always takes the fresh path. Existing site, document, frame,
account, revision, peer, cancellation and response-erasure checks still apply.

## Revocation

Screen lock, system sleep, session resignation/fast user switch, app quit,
vault lock/switch/rekey/backup/restore, setting changes and failed/cancelled checks
revoke the window and issued reuse proofs. A late check cannot resurrect a revoked
window. A successful fresh fallback may start a new one.

A caller-checked native helper observes NSWorkspace system sleep and
session resignation, plus the distributed screen-lock notification. Distributed
events can only revoke. A CGSession snapshot must positively report on-console and logged-in, and the
kernel IORegistry root's `IOConsoleLocked` property must explicitly report false
before reuse. Current macOS omits the CGSession lock key when unlocked; absence
is never treated as unlocked. Missing/unknown registry state fails closed.
Sequenced 250 ms heartbeats, a two-second health bound, EOF, malformed messages,
sequence gaps and process loss revoke authority; a heartbeat gap cannot restore a
previous verification. The helper is killed and reaped when its owner is dropped.
Unlock notifications never grant authority. A fresh check also remains possible
when the observer is unavailable.

## Limits and validation boundary

Opting in reduces how often the owner's identity is checked. Someone controlling an
unlocked Mac or its trusted browser can exercise covered actions until revocation
or expiry. Browser automation can generate trusted browser events; `isTrusted`
does not prove a physical human or defeat full owner-account compromise. Browser
fills expose the filled password to the page as before. The native host and peer
checks still reject the caller/debug routes they previously rejected.

No iPhone source, remote signature policy, release version or production service
changes in this PR. Fixture tests are not signed-device acceptance. Native
Keychain round trips, physical Touch ID counts and real lock/sleep/user-switch
acceptance require an isolated signed app and synthetic vault; they are not claimed
from unit tests or the screenshot tour. The existing egui kit is light-only; dark
system appearance captures do not claim that this PR implements a dark theme.

## Amendment — 2026-11-01: CLI code

[ADR 0034](0034-mfa-codes-cli-and-agents.md) initially proposed CLI code reuse.
Security review found that the owner socket's bearer session can be inherited by
an unsandboxed agent and supplies no verified interactive-owner provenance.
CLI code therefore stays always fresh until a verified owner transport exists.
A new proof still binds item, OTP field, show/copy and vault epoch, with the
revocation fence. UI Show Code and Copy Code remain always fresh. Agent code use
requires an explicit owner decision; the window never answers an agent question
automatically.

## Owner decision 2026-11-02

A. Development on the agent classification sheet follows the window, like Allow
Once. Each requires an explicit local Mac UI click for the exact pending question,
item and action. Development uses its own question-bound action; it cannot supply
an ordinary item-rule proof. The question must still offer that item correction
at completion. Classification leaves the question pending. Production and Deny
need no check. All other always-fresh actions above remain fresh, including item
rule edits elsewhere, Allow production, Allow in project and ApproveAndEvaluate.
Remote and iPhone answers neither use nor seed the window.

**Residual risk: synthetic UI input.** An agent with macOS Accessibility/UI-automation
permission can activate both Allow Once (already covered since 0.5.8, and granting
more authority) and Development inside a valid window. egui cannot distinguish
synthetic from physical input; this is an accepted residual risk. Agents should
not be granted Accessibility permission for the Apassy app. Possible future
hardening includes rejecting events whose `kCGEventSourceUnixProcessID` identifies
another process, and not exposing AccessKit press actions for approval buttons
inside a window. No such hardening is implemented here.

B. Display sleep alone does not revoke any frequency. Absolute timed deadlines
still apply. Real screen lock, system sleep, user switch/session off console,
quit, vault lifecycle, setting changes, failed/cancelled checks and observer
failure still revoke. The helper keeps sampling the explicit IOConsoleLocked
property even with the display off; a distributed com.apple.screenIsLocked event
also revokes immediately. Unknown state fails closed. Unlock cannot restore old
verification or proofs.

C. Keep the two-second health bound. An activity assertion with
userInitiatedAllowingIdleSystemSleep and a strict dispatch timer with zero leeway
maintain the 250 ms heartbeat without App Nap/coalescing. Idle system sleep remains
allowed. Four wakeups per second while the observer lives cost energy; the strict
cadence is intentional for bounded revocation. Scheduling delays can still fail
closed. App Nap was a suspected cause, not a hardware-confirmed diagnosis.

D. Each fresh local check re-probes biometry asynchronously, bound to the current
dialog identity. A transient startup failure must not permanently hide Touch ID.
Biometric-only LocalAuthentication and explicit vault-passphrase fallback remain.

E. Privacy-safe info diagnostics record seed/reuse reason kinds, heartbeat age,
generation transitions, lifecycle revocation kinds and per-check biometric status.
They never record item names, values, paths, request contents or tokens. Swift
uses os_log and Rust emits tracing events.

F. Settings copy and the Unreleased changelog describe the covered actions and
lock/sleep boundary. Added synthetic regression tests are not physical Touch ID,
App Nap, or real lock-after-display-sleep timing acceptance.

## Amendment — 2026-12-02: the question window starts the check

Owner decision: the owner check of a question starts when the floating question
window shows it, and the window shows above every app.

- Order: the window shows the questions in the order it first saw them (oldest
  first; questions seen in the same frame by time left). A question keeps its
  place while it waits, so a question of another computer never swaps places with
  one of this computer. The time left of a question of this computer is its own
  deadline in the queue (a mail send ends with its task).
- What starts: for the question that the window shows, the fresh check of
  **Allow once** for exactly that run: Touch ID, or a focused passphrase field in
  the window when Touch ID is not available. It starts once per question: a run of
  this computer by its number, a question of another computer by its asking
  computer and the digest of its run, so the same run posted again under a new
  relay `qid` does not start it again. The app keeps this in memory only; a
  restart, a vault lock or a new session forgets it, and the check can then start
  once more (accepted).
- A question of another computer starts only when its card is v2 and names a kind
  of reason other than a cloud run. A card v1, also one with an owner prompt, keeps
  its buttons. The asking computer is trusted for that kind: the devices of the
  account share the question key, so a trusted device that labels a cloud run as
  another kind is accepted.
- What does not start: a cloud run, a question that labels an unknown credential
  (Allow as dev / prod), connect cards, credential requests and browser debugging.
  Nothing starts while another owner check, a Touch ID unlock or setup, or
  "Disconnect AGENT…" is open; the check of the question then starts when they end.
- Reuse: when the global window would cover a click on Allow, nothing starts, and
  one click answers. The automatic start has its own source
  (`LocalWindowSource::QuestionShown`) that the window covers for no action, so a
  reused proof never answers by itself.
- A passed check answers only if the window still shows that question, unexpired
  and unchanged, when its result arrives; otherwise its proof is dropped. The queue
  refuses an approval past the run's deadline under its lock, also when checking
  the proof took that long. For a question of another computer, the asking
  computer's own deadline decides; the relay's time can differ from it.
- Seeds: a check of the question window keeps its window seed until its answer
  took effect, and then starts the global window from the time of the check, never
  over a newer verification. An answer to a question of another computer never
  seeds the window: the relay taking it does not mean that the asking computer did.
- Cancellation: when the window no longer shows that question (answered elsewhere,
  expired, or replaced under the same number), the check is cancelled through its
  `AuthCancel`. Cancel, the close button of the window, a cancelled or failed
  Touch ID, or an answer of the window answers nothing; the window shows its
  answers again, and the check never starts by itself again for that question. A
  wrong passphrase leaves the field open for another try. The bar names the answer
  that the check gives, with the credential of Allow as dev / prod, and keeps "Use
  Touch ID" (Linux: "Use system authentication").
- A browser fill, save, create or update, a browser debugging request, or a macOS
  AutoFill or passkey request ends an automatic check and gets its own check. Once
  the owner acts on the check (types or confirms the passphrase, chooses Touch ID,
  system authentication or "Use Passphrase"), it is theirs, and such a request is
  busy, as for a check that the owner started from the window.
- Text: the Touch ID text of Allow once names the agent, the credentials and the
  start of the command. A name with a comma, a quote or a plus is in double quotes;
  credentials that do not fit count as "+N". Each argument of the command is
  clipped first and quoted after, as the window shows it, so every quote is
  closed. Clips keep whole graphemes. For a question of another computer the text
  starts with that computer and the title names the remote answer. Control, format
  and line-separator characters become `?` (Rust), and the helper turns line
  separators into `?` too. The Touch ID panel shows the whole text, up to 200
  characters, without a clip of its own. The vault still records the old text,
  without the command. Right-to-left text, look-alike letters and combining marks
  in the owner's own device names are accepted.
- Windows: on macOS the question windows move to the status window level, on every
  Space and beside full-screen apps, without taking keyboard focus; the Touch ID
  panel moves above them (pop-up menu level, every Space). Linux keeps always on top.
- Not established by tests: physical Touch ID, the window over another app's
  full-screen Space, and Spaces behavior need a run on a signed app.

## Amendment — 2026-12-18: Touch ID at once

Owner decision (2026-12-18: "tak, Touch ID od razu po pokazaniu karty. to samo dla odblokowywania
aplikacji - od razu pokaż touch id"), for the native Mac app (ADR 0050):

- The execution card of a run from another computer starts its check by itself, and answers as
  a click on Allow would, unless the run is a cloud run (owner, 2026-12-18: "zostaw kliknięcie
  tylko dla agentów z chmury"). Every Mac publishes card v1, which names no kind of reason, so
  the receiving computer counts as a cloud run: a card v2 that names one, a run whose reason is
  one, and a card whose folder is the fixed label of a cloud run (`CloudContext::card_cwd`, it
  starts with `CLOUD_CARD_CWD_START`) or the root `/` that an older Mac showed. The folder of a
  local run is an absolute path, or empty for a connector operation of a local agent; both start
  by themselves. For
  these cards this replaces the rule of 2026-12-02, which started only a card v2 with an
  eligible reason and never a run that labels an unknown credential. Before, `CardDesk`
  started no local card, so such a card always waited for a click on Allow. Access, mail,
  connect and credential cards keep their buttons.
- A browser, AutoFill or platform card that arrives during such an automatic check ends its
  prompt and goes first, so a touch meant for the new card cannot answer the other computer's
  request. The check starts once for each asking computer and run digest in a vault session,
  also when the run comes again under a new relay `qid`.
- The automatic check of a card starts as soon as the request panel shows it. It no longer waits
  until the owner scrolled to the last target, and the first request no longer waits one second.
  The Touch ID text describes the request as before; the card keeps the whole command, and the
  owner can scroll it while Touch ID waits.
  Accepted risk: the owner can allow a command whose end they did not see. Allow, after a cancel
  or without an automatic check, still waits until the last target was visible.
- A request that follows an earlier owner check in the panel, or a vault unlock, still waits about
  one second, so one touch cannot answer two of them.
- The lock screen of the main window starts Touch ID unlock once when the owner comes to the
  locked window: the window opens, or becomes active again after the owner left it, while the
  vault is locked; also after the owner switches to another vault. It does not start after a lock
  while the owner uses the window (Lock, the timer, the CLI), nor when the main window becomes
  active within 2 seconds of the owner's Lock in the menu bar or Settings (an owner who comes to
  the window later starts it), nor for a window that the core brings up for a CLI command
  (`apassy unlock`, `show`, `open`) or the browser extension: an agent can run those. Such a
  request marks the next activation of the main window within 10 seconds, once. After a cancel, it starts again only when the owner leaves the window
  and comes back. It starts only for a vault with Touch ID unlock turned on, and not after the
  owner chose the passphrase.
- Consequence: when the owner comes to the locked window while a run waits, two touches about one
  second apart, with no click, unlock the vault and allow the run. The panel shows the request
  during the second check.
- Unchanged: an answer to a request of another computer always needs a fresh check; vault unlock
  is always fresh; the unlock of the request panel and of Quick Access waits for a click.

## Amendment — 2026-12-21: Focus for embedded Touch ID

The native Mac request panel takes keyboard focus once when the visible request starts an
automatic Touch ID check. This lets the owner touch the sensor without clicking the panel.
The panel does not bring the main window forward or reclaim focus if the owner switches
away. AppKit can report the app as active while another app remains frontmost. Other
requests still appear without asking for focus.

While the panel has focus only for Touch ID, it ignores the answer tray shortcuts for
Escape, Command-Delete, Return and Command-Return. A click in the panel, Tab or Shift-Tab,
or an explicit summon enables the usual shortcuts. Return still cannot allow a request
while the automatic check waits.

## Amendment — 2026-12-27: Touch ID at once for an access request

The request card of the native Mac app now shows the effect of a request first (owner decision
2026-12-27, variant "Skutek"). With it, two rules change:

- An access request starts its Touch ID check by itself, as a run does, on this Mac and for a
  request of another computer. The check gives Allow Once and nothing longer: Rust refuses an
  automatic check with another duration. A longer answer needs a selection in the "Once" menu
  and a check of its own. Before, the owner had to choose a duration and click Allow.
- It does not start by itself when the request has more than four hosts. The panel folds a longer
  list, and Allow and the "Once" menu wait until the owner opened it. A run of another computer
  keeps its rule of 2026-12-18 and starts at once: nothing limits a run to its hosts, and the
  command on the card names each of them.
- Folder, variable and project identity are in Details, one click away, and Allow does not wait
  for them. The card shows the project. The core keeps a request only while its folder gives that
  project, and a request without a project shows its folder on the card. Allow is still refused
  when one of these values is over the display limit.
- A cloud agent cannot post an access request: it needs a folder of the asking computer.
- Unchanged: an account list has no first choice, mail, connect and credential cards keep their
  buttons, and a request that follows an earlier owner check waits about one second.

## Amendment — 2026-12-30: a new credential waits for a click

Owner decision (2026-12-30, "tak" to turning off the automatic Touch ID for a credential without
a label), for the native Mac app:

- The execution card of a run from another computer does not start its check by itself when a
  credential of the run has no confirmed environment (`QuestionInfo::classifiable_item`). The card
  now offers **As Development** and **As Production** beside **Once**. A touch would allow once and
  label nothing, so the same question would come back.
- This changes the amendment of 2026-12-18 for these runs only. Every other run that is not a
  cloud run still starts by itself and allows once. The panel of a local run already had this rule.
