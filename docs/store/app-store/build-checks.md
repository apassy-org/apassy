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
