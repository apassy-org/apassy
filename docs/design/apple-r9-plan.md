# Apassy on macOS and iOS, R9 implementation plan

Deliver the native owner experience from the R9 prototype. Read the
[design system](apple-r9/Apassy-design-system.md) and [tokens](apple-r9/Apassy.tokens.json).
The local reference package at `output/apassy-ux9` also includes PNG files under
`review/screens/` and an HTML prototype with synthetic data.
Keep user-facing app copy in English. Use current deployment targets, SwiftUI, system controls,
existing data and actions. No third-party dependencies. No web views or synthetic production data.

## Shared contract

Use the shared name R9 in each app. The Mac imports ApassyMacKit. The iPhone sees R9 in app Sources.
R9 exposes static Color values bg, panel, fg, mut, stroke, raised, edge, blue, link, selection,
outline, ok, warn, bad, warningBg, dangerBg, successBg and CGFloat inset, rowHeight, headerHeight,
buttonHeight, radius. Common views are R9Identity(symbol: String, title: String, subtitle: String),
R9SectionHeader(_ title: String), R9PrimaryButtonStyle(), R9SecondaryButtonStyle(), R9Card { ... }
(surface without padding). Use platform-native icons and existing service artwork. A single panel,
identity row, aligned data or impact rows, then actions. No nested cards or repeated screen titles.
Mac tables share named columns, filter controls and count/status footer. Use 20 pt insets on panels,
40 pt identity tiles, 44/56 pt minimum data rows (Mac/phone), 34/48 pt primary actions. Keep system
focus, keyboard navigation, Dynamic Type, VoiceOver and reduced motion. Search is persistent in the
Mac vault. Only iOS reveals search above the list by pulling down at the top. A further pull refreshes.
No gesture hint, automatic keyboard, or back button in search.

## Delivery sequence

1. Build the foundations and refactor platform shells, vault list, details, requests, agent reports,
   settings including Connect, and sharing in parallel. Keep public initializers and existing routes
   working until the final assembly. Each task has exclusive file ownership.
2. Connect real session and item services. Model identity by vault, record kind and record ID.
   Preserve unlocked scope, restore selection and discard results on lock, expiry or stale requests.
   Keep the default combined list. A vault filter changes visibility only. Folder rows can be hidden,
   expanded inline or opened as a destination. Show each item once in flat results. Distinguish same
   names by vault and folder. Ask for the target vault when creating in aggregate scope.
3. Add structured types, creation, editing and safe reveal for multiple secrets. Preserve existing
   item formats, masking and owner checks. Protect note, document, payment and file contents.
   Never store secrets in searchable metadata. Share a vault, folder or item with an explicit scope.
   Moving within a vault changes only the chosen membership. Show access consequences before commit.
   For a move between vaults, transfer the complete record and all its secrets after a named preview.
   Remove old folder memberships and direct shares. Recalculate access in the destination. Require
   both vaults unlocked and reject stale access snapshots before mutation. Preserve the source if a
   destination write fails. Surface recoverable partial transfers explicitly.
4. Integrate navigation, service contracts, model lifetimes, project membership, accessibility and
   the remaining entry points. Keep the existing Touch ID focus fix. An approval always requires the
   existing owner check. Preserve all lock paths, import/export, agent policy and recovery controls.
5. After all code is integrated, run one coordinated verification phase. Cover both platforms, light
   and dark, lock during actions, duplicate IDs, empty/error states, keyboard and search, membership
   and access changes, sensitive field handling and agent/device provenance. Run focused local checks
   within resource limits, then authorized CI. Record unsupported hardware checks and remaining gaps.

## Integration map

| Area | Binding and acceptance criterion |
| --- | --- |
| Window and tabs | Vault, Requests and Agents are reachable from the primary navigation. Settings exposes Connect. Keep earlier keyboard shortcuts, deep links and menus. |
| Vault scope | Two unlocked vaults can contain identical numeric IDs and same-named folders. Show each distinct credential in search. Reveal, edit, move and lock must target the correct vault. |
| Folder hierarchy | Show folders is independent of the stored expand/open preference. Flat results retain paths. One entry in two folders remains discoverable under either folder. |
| Details | A single selected row expands on the Mac. On iOS, open a detail screen. Clearing a selection, starting a lock or changing revisions clears previously revealed fields. |
| Types | Preserve legacy Other records and unknown fields. Separate searchable titles from protected data. Only offer actions the active store and owner policy support. |
| Sharing | Show a person once per effective access change. Keep read/edit, inherited/direct and shared copy versus synchronized item distinct. |
| Requests | Test automatic Touch ID with an inactive Mac app, fallback after cancellation, explicit denial, mismatched project, stale request and approval on a second device. |
| Reports | Group by vault and source computer. Show report generation time, distinguish outdated from missing and separate bouncer decisions from owner decisions. |
| Project integration | Include new Swift files in the right target. Keep UI out of model-only packages. Retain the Watch, AutoFill and notification extension boundaries. |

## Verification gate

The approved delivery is one separate pull request for the integrated change. After all implementation
tasks finish, reconcile project source membership and generated files. Verify affected Rust, Swift
and UI paths together on that revision. Keep a draft during fixes and run the complete workflow on
the ready revision. Do not equate simulator or fixture behavior with physical biometric verification.

## Working rules for all delegated owners

Read sources and edit only assigned files in this shared checkout. No tests, builds, typechecks,
lint, formatting commands, diff checks, screenshot generation, review or CI during implementation.
Writing focused test source for new behavior is fine. Never run it in this phase. No installs,
servers, project generation, version changes, commits, pushes, PRs or git mutations. Fetch is done.
Do not touch another owner's files. Report required integration points, APIs, decisions and
limitations. No subdelegation. AGENTS applies, including T3-only delegate_task with t3-delegation
and t3-quota before any delegation, no native agents or CLI. Do not expose secrets, weaken access
checks or simulate success. Keep the root coordinator informed of blockers.
