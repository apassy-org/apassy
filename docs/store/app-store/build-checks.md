# What only a real build can prove

Date: 2026-12-30. For the change "privacy policy and support on the iPhone, account deletion, `/privacy`,
`/support`". It was written **without a build**: no Xcode, no `swift test`, no Simulator, no `astro build`, no CI.

## Checked on the source

`python3 -m unittest discover -s scripts/tests -p 'test_app_store_links.py'` (10 tests), and a syntax check of the
changed Swift files (`swiftc -frontend -parse`). They prove that the links name pages that exist in the source, that
no text says that "Forget This iPhone" deletes the account, that the Mac has the control the text names, and that no
page names a seller by itself. They do **not** prove that anything compiles, looks right, or is published.

## Open until the next build

| # | Check | Where |
| --- | --- | --- |
| 1 | The app compiles; the new cases of `ConnectAccountTests` pass | CI, `swift test` of `ios/ApassyCompanion/ModelTests` |
| 2 | Settings › Advanced: the two links look like rows of the design, in light and dark, and with the largest text | Simulator |
| 3 | Each link opens Safari; back in the app, the lock behaves as set in Settings › Security | iPhone |
| 4 | VoiceOver reads both as links | iPhone |
| 5 | Settings › Apassy Connect: the footer of "Leave the account" is readable with two sentences; after a removal the second one is gone | Simulator with an account |
| 6 | The links also open in the demo | iPhone |
| 7 | The site builds; `/privacy`, `/privacy-connect` and `/support` read well on a phone and in dark mode; the list inside "Notifications" is indented | `npm run build` in `site`, a browser |

## Before a build with these links goes to App Review

1. The owner approves the texts of `/privacy`, `/privacy-connect`, and `/support`.
2. In `site/src/pages/support.astro` set `DRAFT` to `false`, add `/support` to the footer of `Page.astro`, and set
   `UPDATED` of all three pages to the day of the publication.
3. The site is live and `https://apassy.wyderka.cc/support` answers 200. Today it is 404, and guideline 2.1(a) asks
   for working URLs. **A merge to `main` can deploy the site**, so the texts need the approval before the merge.
4. If the seller changes, `site/src/lib/legal.ts`, the terms, and the imprint change first.

## Known gaps, left for the owner

- A new owner sees the privacy policy only in Settings, not on the welcome screen. The demo reaches Settings. If App
  Review finds that not "easily accessible" (5.1.1(i)), add one quiet link to the welcome.
- The policy names no end date for the event log of the relay and for the backup copy off the server.
- `/pricing` still has the section "Until Connect starts", while Connect is on sale.

# A vault made on the iPhone

Date: 2026-12-30. For the change "Create a Vault", "Save to iCloud Drive", and the safe deletion of an only copy
([the design](../../design/iphone-own-vault.md)). All of it ran on a Mac, with synthetic vaults in temporary folders.

## What the tests prove

| Tests | They prove |
| --- | --- |
| `cargo test -p apassy-core --test local_vault_flow` | After a stop at each named step of a creation or a removal, the next start has either the whole vault or none of it, and no file is left over. A file that is not Apassy's own stays. A lock during a creation wins before the commit. A creation, or a failed one, keeps the open session. A copy with another vault or another key is refused. A Mac vault opens the first copy, and an attach merges the changes of both sides and keeps a conflict copy. |
| `ICloudFirstCopyTests` (`swift test` of `ios/ApassyVaultKit`) | In a **local folder**: the copy is a new file and never replaces one, also when another file takes the name at the last moment. A name that is taken goes to the next name. After a failure right behind the write, a new start of the service continues the same copy and makes no second file. A second device opens it, and changes then go both ways. Only the explicit call deletes an only copy. |
| `CreateVaultTests` (`swift test` of `ios/ApassyCompanion/ModelTests`) | The models, without screens: the rules of the form, the steps from the creation to the first login, "Not now" for each choice, cancel and background, and that a deletion needs a new owner check, and ends the time in which an earlier Face ID counts. |

Results of 2026-12-30: `apassy-core` 317 of 317, with each test of `connect_dial` in its own process, as in CI.
`ModelTests` 780 of 780. `ApassyVaultKit` 312 of 314, without `CoreMultiVaultQuestionsTests`. The two failures are in
tests and settings that this change does not touch: `CoreSmokeTests` expects schema 34 and the core has a newer one, and
`AutoFillIsolationTests` refuses a `Sources` path that `project.yml` has. The app with its extensions and the watch app
compiles for the Simulator without signing. Nobody has started it.

A stop in the core tests is a process that ends itself at a step. It is not a loss of power: that the storage keeps what `fsync`
confirmed is not tested.

## Open until an iPhone runs it

| # | Check | Where |
| --- | --- | --- |
| 1 | The new screens look right in light and dark, with the largest text, and with VoiceOver | Simulator, iPhone |
| 2 | Face ID and AutoFill for a vault made here | iPhone |
| 3 | The folder choice of iOS gives a bookmark that still works after a restart, also at the top level of iCloud Drive | iPhone |
| 4 | The new file reaches iCloud and opens on a Mac. The app does not say that an upload finished, because it cannot know it | iPhone, Mac |
| 5 | A folder outside iCloud Drive gets its own message | iPhone |
| 6 | The UI tests, with the changed welcome | CI with `ios_ui` |

The steps are in [ios/README.md](../../../ios/README.md), "Check a vault made on the iPhone".
