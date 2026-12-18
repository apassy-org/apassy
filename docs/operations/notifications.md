# Notifications and the inbox

Date: 2026-09-26.
Scope: goal items N1, N2, N3, and N4 ([goal](../goal.md), [ADR 0010](../adr/0010-closing-open-decisions.md), Notifications).
Host: Mac16,10 (Mac mini, Apple M4), macOS 27.0 (26A428), Rust 1.97.0.
This document does not open the real-secret gate.

## What the owner sees

- A question that waits for the owner, a credential request of an agent, and a suggestion each cause one macOS notification "Approval waiting". A suggestion uses the name "Apassy", because no agent asked for it.
- A question of another computer of the account (relay questions, [relay-questions-v1](../contracts/relay-questions-v1.md) section 13) causes the same "Approval waiting" on this computer, once per question, while this computer has its vault unlocked and the questions on. A click opens that question in Decisions. The small question window shows it too, with "from MAC" (ALERT-01, 2026-12-01).
- About one minute before a question ends, one reminder replaces its notification: "Agent "NAME" still waits for your decision. About 1 minute is left." A question that arrived with less than two minutes left gets none.
- Questions that end with no answer count as missed until the owner looks at Decisions: an orange count on Decisions in the sidebar while nothing waits, and one "N questions expired" notification, at most one every 10 minutes and only when the count grew. A click opens Decisions.
- A request of an agent that finds the vault locked is refused at once, as before, and causes one "Apassy is locked" notification: "An agent needs the vault. Unlock Apassy." While agents keep asking, at most one every 5 minutes. The unlock removes it (FLOW-07). The text names no agent: without the vault the broker cannot check the agent token, so it does not know the agent.
- The card of a question that went through the relay says where else it went: "Also on: iPhone, MacBook" (FLOW-20), from the trusted devices of the vault.
- Each question notification has the default sound. It is not time-sensitive yet: see [Time-sensitive notifications](#time-sensitive-notifications).
- A request that the broker blocks causes a macOS notification "Request blocked".
- The preview has the agent name and the event type only. It never has the command, the user request, the purpose, the credential name, or a value (N2).
- The owner decides in Decisions. A notification is not an approval (N4).
- Settings > Devices > This Mac shows the channel state, its buttons, and the number of failed notifications. When macOS cannot show a banner, Decisions shows "macOS notifications are off" with "Open Settings". Since 0.5.0 the app has no inbox view: the events stay in the activity log (`apassy activity`).

## Design

| Part | File | Work |
| --- | --- | --- |
| Watcher thread | `src/desktop/notify.rs` | Wakes when a run starts to wait, and every 1 s. Finds new waiting runs in the approval queue and new blocked requests in the activity log. |
| Sender thread | `src/desktop/notify.rs` | Calls `NativeHelper::notify` for each event. A call can block for 40 s, so the watcher does not wait for it. |
| Notifier | `native/ApassyNotify`, in `Apassy.app/Contents/Helpers/ApassyNotify.app` | The app starts it as its child for each call. Bundle ID and signing ID `com.wydrox.apassy.notify`, display name "Apassy". It checks its parent (the signed Apassy app), builds the text from fixed templates, and posts with `UNUserNotificationCenter`. See [native-app.md](native-app.md#notification-research-n1). |
| Preview | `src/native/mod.rs` | `Notification::new(event_id, agent_name, event)` is the only constructor. It takes no free text. The request has the id, the event type, and the agent name only. |
| Inbox | `src/desktop/inbox.rs` | Waiting runs from the queue, and events from the activity log in the vault. The watcher reads it; no view shows it. |
| Notice and channel view | `src/desktop/ui/decisions.rs`, `src/desktop/ui/settings.rs` | The notice in Decisions when macOS cannot show a banner. Channel state, permission buttons, and the number of failed notifications in Settings > Devices > This Mac. |

The notification center starts with the window, after the broker. It replaces the notifier of the approval queue: the notifier wakes the watcher and repaints the window.
The helper calls run on worker threads only. The UI thread never calls the helper.

### Which events cause a notification

| Event | Source | Notification |
| --- | --- | --- |
| A question starts to wait for the owner | Approval queue | "Approval waiting", one for each question |
| An agent asks for a credential (`apassy_ask_owner_for_credential`), or Apassy proposes a correction | Credential requests and corrections in the vault | "Approval waiting", one for each |
| A request is refused (a hard rule, an exception of the agent, a token, a directory check) | Activity entry with decision `deny` | "Request blocked" |
| The owner denied a run, the owner did not decide in time, or a lock ended the run | Activity entry with decision `deny` | None. The owner already knows. |
| A run that the bouncer allowed | Activity entry with decision `allow` | None |
| The open vault has not synced for 5 minutes (10 while iCloud downloads) | The sync worker ([sync.md](sync.md), section 7.3) | "Sync stopped", one for each streak of failures. It is not an inbox event. |
| A question or a credential request of another computer of the account waits | The questions waiter (`QuestionsWorker::remote_source`, `remote_credential_source`, [ADR 0049](../adr/0049-credential-requests-everywhere.md)) | "Approval waiting", once per question or request on this computer, with the agent name only |
| A question has about one minute left | The approval queue, the questions waiter | The reminder, once per question. It replaces the first notification. |
| Questions ended with no answer: a timeout of this computer, or a question of another computer that left the list at its end | The approval queue (`timed_out_total`), the questions waiter | "N questions expired", at most one every 10 minutes. It is not an inbox event. |
| A request found the vault locked | The approval queue (`locked_requests_total`), counted by the broker | "Apassy is locked", at most one every 5 minutes while the vault stays locked |

The watcher reads the activity log only when the vault is unlocked. At the first read after an unlock, it takes the existing entries as history. They cause no notification.
The broker cannot write the log while the vault is locked, so a request that arrives when the vault is locked has no log entry. The agent gets `vault_locked` at once, as before. The broker counts the refusal in the approval queue, and the watcher posts "Apassy is locked" from the count (`src/desktop/question_alerts.rs`).

When the bookkeeping of `src/desktop/question_alerts.rs` posts:

- Each question once per computer: a question of this computer by its run, a question of another computer by the SHA-256 of its `qid`. A lock and an unlock list the questions of the other computers again; a question that was announced is not announced again.
- The reminder when 60 seconds or less are left, and the question was announced at least 60 seconds earlier. Not for a question that this computer answered.
- A question of another computer that leaves the list within 5 seconds of its end, with no answer from this computer, is missed. One that leaves earlier was answered elsewhere, and its notification goes. A lock is not an end, and neither is the time after an unlock before the relay answers the first list: the notifications of the last list stay until their questions end.
- The broker counts a refusal for a locked vault once per request, where the socket server answers (`src/broker/server.rs`), so a tracked request (a run) counts too.
- "Also on" names the iPhones and the other Macs of the team of the question; an Apple Watch is not named. Until the code of [ADR 0051](../adr/0051-watch-run-questions.md) lands, a watch answers access requests only; after it, a watch can also answer a run question that the Mac posted with a policy (relay-questions-v1 section 22). "Also on" names no watch in this version.
- An expiry while the owner looks at Decisions (the main window has the focus and shows Decisions) is not missed. Opening Decisions clears the count and removes a shown "N questions expired".

The watcher finds an owner-caused denial by the start of its reason text (`src/desktop/inbox.rs`, `ENDED_WITHOUT_APPROVAL`). If a later change of `src/broker/run.rs` changes such a text, the result is one extra "Request blocked" notification. It is never a lost notification.

### Preview text (N2)

| Event | Title | Body |
| --- | --- | --- |
| Approval waiting | Approval waiting | Agent "NAME" waits for your decision. Open Apassy to review. |
| Request blocked | Request blocked | Apassy blocked a request from agent "NAME". |
| Sync stopped | Sync stopped | "VAULT" has not synced for MINUTES minutes: REASON. Open Settings > Vault > Sync. |
| Reminder | Approval waiting | Agent "NAME" still waits for your decision. About 1 minute is left. Open Apassy to review. |
| Questions expired | N questions expired (1 question expired) | No answer came in time. Open Decisions in Apassy. |
| Vault locked | Apassy is locked | An agent needs the vault. Unlock Apassy. |

NAME is the agent name from the vault, with control characters removed, at most 40 characters. VAULT is the vault name with the same limits. REASON comes from a fixed list ([native-app.md](native-app.md#notification-preview-rule-n2)).
The notification identifier is `run-<id>`, `remote-<key>`, `activity-<id>`, `questions-expired`, `vault-locked`, or `sync-<list ID>`. It has no text from the request.
The notifier builds this text itself from the event type, NAME, the reason code of a sync notification, and the count N (1 to 999) of "Questions expired". It refuses a request with a `title`, a `body`, or any other field; only `questions_expired` takes `count`, and only `sync_stuck` takes `reason`. "Questions expired" and "Vault locked" send the fixed name "Apassy".

### Time-sensitive notifications

Status on 2026-12-01: not on. A question uses the default interruption level (active) with the default sound, so a Focus can still silence it.

The time-sensitive level needs the entitlement `com.apple.developer.usernotifications.time-sensitive` in the signature of `ApassyNotify.app`. That entitlement needs a provisioning profile, and the notifier has none: `scripts/build-app.sh` signs it with the empty `packaging/Apassy.entitlements`. A restricted entitlement without its profile stops the program (AMFI), so the signing does not change until the profile exists. Owner steps, in the team of the Developer ID certificate:

1. developer.apple.com > Certificates, Identifiers & Profiles > Identifiers > "+" > App IDs > App, platform macOS, bundle ID `com.wydrox.apassy.notify` (explicit). Under Capabilities, select "Time Sensitive Notifications". Register.
2. Profiles > "+" > Distribution > "Developer ID". Select the App ID `com.wydrox.apassy.notify` and the Developer ID Application certificate. Name it "Apassy Notify Developer ID" and download the `.provisionprofile` file. If the portal does not offer the capability for a Developer ID profile, stop and tell the developer: time-sensitive then needs another way.
3. Add it as a secret: `base64 -i Apassy_Notify_Developer_ID.provisionprofile | gh secret set MACOS_NOTIFY_PROFILE --repo apassy-org/apassy`.

Then a code change, not done yet: the build embeds the profile as `ApassyNotify.app/Contents/embedded.provisionprofile`, signs the notifier with an entitlements file that has the time-sensitive key, checks both as it checks the keychain profile, and the notifier sets `interruptionLevel = .timeSensitive` for "Approval waiting", the reminder, and "Apassy is locked". The owner then allows time-sensitive notifications for Apassy in System Settings > Notifications > Apassy, and in each Focus.

Until then, the owner can make questions hard to miss in System Settings > Notifications > Apassy: the style "Alerts" (it stays until it is closed), "Play sound for notifications" on, and Apassy allowed in each Focus. The notifier's `Info.plist` asks for the "Alerts" style (`NSUserNotificationAlertStyle`), which macOS uses only when it first sees the bundle: an existing install keeps its style.

### Inbox storage (N3)

The inbox has no own table. It reuses the encrypted activity log of the vault (schema v2, table `activity`). There is no schema change.

- The broker stores each refusal and each result of a request in the log.
- A waiting run gets its entry when the wait ends: approved, denied, timed out, or invalidated.
- When the owner locks the vault, or quits Apassy, while runs wait, the app first stores a denial for each waiting run: "The owner locked the vault before a decision. The run did not start." or "Apassy stopped before the owner decided. The run did not start." The app holds the vault mutex from this entry to the lock. So the broker finds the vault locked and does not store a second entry.
- The inbox holds the last 100 log entries that are inbox events, and the runs that wait now.

After a restart, the vault starts locked (V3). The log is readable again after the owner unlocks the vault.

### Delivery failure (N3)

A delivery fails when the notifier answers `notifications_denied`, `notifications_unavailable`, or `caller_not_allowed`, when `delivered` is false, when the notifier is missing, or when the notifier does not answer in 40 s.
Then:

- Settings > Devices > This Mac shows the number of failed notifications ("1 notification failed.") and the channel state,
- Decisions shows "macOS notifications are off" when the channel cannot deliver,
- nothing changes in the approval queue. The question still waits in Decisions until the owner decides or the 5 minutes end.

The channel state comes from `notify_status` at start, from each `notify` answer, and from the "Check again" button in Settings > Devices > This Mac. After a `notifications_denied` answer, the sender reads `notify_status` again, so Settings shows the real permission state.

Permission (measured on macOS 27, [native-app.md](native-app.md#notification-research-n1)):

- macOS shows the permission prompt only while the notifier waits. An unanswered prompt ends as "denied", and macOS does not ask again.
- So `notify` never asks. When the owner has not decided, the delivery fails with "The owner has not allowed notifications for Apassy yet", and Settings > Devices > This Mac keeps the "Allow notifications" button.
- "Allow notifications" calls `notify_authorize`. macOS shows the prompt for "Apassy" at the top right of the screen for at most 120 s. Settings shows "macOS asks you now" and hides the button during that time.
- After a denial, Settings shows "Open System Settings". It opens System Settings > Notifications > Apassy. The owner turns on "Allow notifications" for Apassy there.

### Not an approval (N4)

- `ApprovalQueue::approve` takes only an `OwnerProof` from `OwnerGate::authorize` (goal item A4). The notification code and the inbox code cannot make a proof.
- The proof names the run exactly as the owner saw it. An approval of an old run (it ended, or it is from an earlier queue or vault session) fails with `NotWaiting`. An approval of a changed request (other command, directory, variables, purpose, or user request) fails with `Changed`.
- The broker checks the vault epoch again after the decision (V3).

## Evidence

Tests, all with synthetic values:

| Test | Item | What it shows |
| --- | --- | --- |
| `tests/notifications.rs` `waiting_approval_notifies_within_five_seconds` | N1, N2, N4 | Real broker, fake helper. A question waits. The `notify` request arrives in less than 5 s. Title and body are exactly the fixed text. The request log has no command, purpose, user request, or secret canary. The delivered notification does not approve: the run times out, and the command does not run. |
| `tests/notifications.rs` `blocked_request_notifies_within_five_seconds` | N1, N2 | A refused run (a credential that is "Not for this agent") causes "Request blocked" in less than 5 s. An owner denial causes no "Request blocked". |
| `tests/notifications.rs` `delivery_failure_is_visible_and_the_request_stays` | N3 | The fake answers `notifications_denied`. The delivery is `Failed`, the channel cannot deliver and offers System Settings, the run still waits, and the inbox lists it. |
| `tests/notifications.rs` `an_undecided_permission_keeps_the_allow_button` | N1, N3 | The owner has not decided. The delivery fails, the card keeps "Allow notifications", the app sends no `notify_authorize` on its own, and the run still waits. |
| `tests/native_helper.rs` `the_notifier_takes_no_free_text`, `swift_and_rust_previews_match` | N2 | The real notifier (unsigned, development build) refuses `title`, `body`, `command`, an unknown event, and a bad agent name. Its fixed text is the same as the Rust text. |
| `tests/native_helper.rs` `real_notifier_refuses_a_parent_that_is_not_apassy`, `a_notifier_built_without_the_dev_flag_ignores_the_override` | N1 guard | Each request from a parent that is not the signed Apassy app gets `caller_not_allowed`. |
| `tests/isolation/product_profile.rs` `notifier_bundle_cannot_be_opened_in_profile` | N1 guard, I2 | In the agent profile, `open` of the notifier bundle and `open -b` of its registered bundle ID fail. Outside the profile, the same `open` starts it. |
| `tests/notifications.rs` `inbox_keeps_events_after_a_restart` | N3 | A blocked request and a waiting run. The app quits with `lock_ending_runs`. A new session opens the file and unlocks. The inbox has both events, one entry for the run, and no secret. |
| `tests/notifications.rs` `old_or_changed_request_cannot_be_approved` | N4 | With a passed passphrase check: a changed command or directory gives `Changed`. After a denial, the old run gives `NotWaiting`. The command does not run. |
| `src/broker/approvals.rs` `approve_refuses_without_a_matching_fresh_proof` | N4, A4 | A proof for another action, an old proof, a changed run, and another run ID are refused. "Approve and remember" uses the same path. |
| `src/desktop/ui/owner_tests.rs` `allow_once_needs_the_owner_check` | N4, A4 | In Decisions: the question says "A notification is not an approval". "Allow Once" with a wrong passphrase approves nothing. The correct passphrase approves. |
| `src/desktop/inbox.rs` unit tests | N1, N3 | The classification of log entries, and the notification identifiers. |
| `src/desktop/question_alerts.rs` unit tests | ALERT-01, FLOW-07, N2 | Each question once per computer, also after a lock and an unlock; one reminder 60 s before the end and none for a late question or an answered one; "N questions expired" at most every 10 minutes, cleared by Decisions; a question of another computer missed only when it runs out; "Apassy is locked" with its throttle; a card with secret canaries gives notification texts with the agent name only. |
| `tests/notifications.rs` `waiting_approval_notifies_within_five_seconds` (extended), `a_question_of_another_computer_notifies_once_and_opens_that_question`, `a_request_while_the_vault_is_locked_notifies_the_owner` | ALERT-01, FLOW-07, N2, N4 | With the fake notifier: the timeout gives "1 question expired" with the count only, and Decisions removes it; a question of another computer notifies once, its click opens it, and its notification goes when it is answered elsewhere; a request while locked is still refused and gives one "Apassy is locked" with no agent, removed at the unlock. |
| `src/desktop/ui/decisions_tests.rs` `a_question_of_another_mac_opens_from_its_notification_and_from_the_small_window`, `the_card_names_the_other_places_of_a_question` | ALERT-01, FLOW-20 | A question of another Mac comes forward as the small window does, its notification opens exactly it; "Also on: …". |

Measured time from the event to the `notify` request, three runs of the two N1 tests:

| Event | Run 1 | Run 2 | Run 3 |
| --- | --- | --- | --- |
| Approval waiting | 0.14 ms | 0.12 ms | 0.09 ms |
| Request blocked | 670 ms | 679 ms | 675 ms |

The approval time starts when the test sees the waiting run. The test looks every 5 ms, so the real time can be up to 5 ms longer. The notifier wakes the watcher at once.
The blocked time starts when the agent gets the refusal. The watcher reads the log every 1 s, so the worst case is about 1 s plus the helper call.
These times are to the notifier request. The time until macOS shows the banner is below.

### N1 with the real notifier

Status on 2026-09-27: not measured yet. The owner must turn on notifications for "Apassy" once.

What the agent measured with the signed `target/Apassy.app`:

1. `apassy --notify-check status`: `authorization=not_determined`. The notifier accepted the real signed app as its parent.
2. `scripts/n1-check.sh` asked for permission. usernoted logged "Sending request for permission for com.wydrox.apassy.notify" at 23:57:13.700, and the request blocked. So the prompt was on the screen.
3. Nobody answered in 120 s. The notifier stopped waiting, macOS removed the prompt, and the permission became `denied`. A new request then failed at once, with no prompt.
4. `apassy --notify-check post` in this state: `notifications_denied` for both events, with no prompt.
5. `N1_SETTINGS_WAIT=40 scripts/n1-check.sh`: the script opened System Settings at the Notifications pane and waited 40 s. The permission stayed `denied`. System Settings stays open.

Supporting data, not N1 evidence: in the research, a scratch notifier with a provisional permission (quiet delivery, no banner) had each notification in Notification Center 10 to 17 ms after the request. The usernoted "Delivering" event came 1 ms before the probe saw the notification.

Owner step (one time, about one minute), from the repository root, outside the agent profile:

```
scripts/n1-check.sh
```

The script opens System Settings > Notifications. Select "Apassy", turn on "Allow notifications", and select "Banners". The script waits up to 300 s (`N1_SETTINGS_WAIT`). Then it posts "Approval waiting" and "Request blocked" for the agent "n1-check" and prints, for each event, the time from the request to the notifier answer (Notification Center lists it) and to the usernoted "Delivering" event. It prints `n1-check: PASS` when both are delivered within 5 s. Check that each banner shows "Apassy", the title, and the body with "n1-check" only. Record the table here.
When the permission is still `not_determined` on another Mac, the script shows the macOS prompt instead. Click "Allow" within 120 s.

End-to-end time for N1: the time from the event to the notifier request (table above, at most about 1 s) plus the time that `scripts/n1-check.sh` prints.

## Limits

- A crash or `kill -9` while a run waits leaves no entry for that run. The run did not start, and the agent got no approval. A crash-safe "waiting" entry needs a new activity decision value, which is a schema change. The worker that owns schema v7 decides this.
- The watcher reads at most 50 new log entries per second. A burst of more refusals causes notifications for the newest 50 only. All entries stay in the log and in the inbox.
- The delivery result of an event is kept in memory only. After a restart, the count of failed notifications starts at zero.
- A notification tells the owner that an event exists. It cannot prove that the owner saw it.

## Owner checklist

Use a vault with synthetic values. Record the results here.

1. Build: `scripts/build-app.sh`. Run `scripts/n1-check.sh` (see [N1 with the real notifier](#n1-with-the-real-notifier)). Start: `open target/Apassy.app`. Settings > Devices > This Mac: expect Notifications "On". If it shows "Allow notifications", click it and click "Allow" in the macOS prompt within 120 s. If it shows "Open System Settings", click it and turn on "Allow notifications" for Apassy.
2. N1, N2 waiting: connect an agent ("Connect an Agent" in Agents), turn on "Always ask me" on a credential, and send a run with that credential from the agent. Expect a banner "Approval waiting" within 5 seconds, with the agent name and no command. Measure with a stopwatch from the agent request to the banner.
3. N1, N2 blocked: answer the question with "Never for AGENT" in its "⋯" menu. Send the same run again. Expect a banner "Request blocked" within 5 seconds.
4. N4: remove the exception (Agents > the agent > Exceptions > "Remove", with the owner check), and send the run again. Click the banner. Expect that Apassy opens and the question still waits in Decisions. Allow it only with "Allow Once" and Touch ID or the passphrase.
5. N3 failure: turn off notifications for Apassy in System Settings > Notifications. Send the run again. Expect "1 notification failed." in Settings > Devices > This Mac, and the question still waits in Decisions.
6. N3 restart: while a question waits, quit Apassy. Start it, open and unlock the vault. Expect in `apassy activity` the entry "Apassy stopped before the owner decided. The run did not start.", and the earlier refusal.
