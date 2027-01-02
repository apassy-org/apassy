import XCTest

/// Settings (flows C01 to C21; jobs J8, J9, J10): each page with each kind of vault that a fixture gives.
/// The inventory `TourSettings.json` has the same IDs, and `C00` is the map of the settings.
///
/// A relay vault comes from the join of the preview service (`-ApassyJoinLink`). Its taps are not counted:
/// the joins belong to another tour.
@MainActor
final class TourSettings: XCTestCase {
    /// The app keeps these choices between launches, so each launch starts with the defaults. The two
    /// numbers are text in the launch arguments, and the app then takes its own defaults.
    private static let defaults = [
        "-lockAfter", "0", "-clearCopiedAfter", "60", "-ApassyQuestionNotifications", "NO",
    ]
    private static let zeros = String(repeating: "0", count: 64)
    private static let hostedLink = "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_\(zeros)"
    /// The synthetic node of the contract: the preview knows the words of this pin.
    private static let nodeLink =
        "https://mac-mini.example.test/link#apassy_lnk_t_7k2m5q4x3c_\(zeros)"
        + "&pin=u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE&name=Mac-mini"
    private static let connectCode = "apassy_alk_acc_abcdefghij_\(zeros)_\(String(repeating: "0", count: 32))"

    private func tour(
        _ flow: String, _ job: String, _ arguments: [String], textSize: Tour.TextSize = .standard, faceID: Bool = false
    ) -> Tour {
        // The Simulator keeps the enrollment between the tests.
        Tour.faceID(enrolled: faceID)
        return Tour(self, flow: flow, job: job, arguments + Self.defaults, textSize: textSize)
    }

    // MARK: Steps

    /// The Vault tab, then Settings. False when Settings did not open.
    private func openSettings(_ t: Tour) -> Bool {
        t.wait(t.app.buttons["Settings"].firstMatch, 30)
        t.tap(t.app.buttons["Settings"].firstMatch, "Settings", scrolls: false)
        return t.wait(t.app.navigationBars["Settings"], 8)
    }

    /// The pages of the Settings root in their order, by the title of their row and of their bar.
    private static let pageIDs = [
        "Security": "security", "AutoFill": "autofill", "Notifications": "notifications", "Sync and backup": "sync",
        "Devices and requests": "devices", "Export to another app": "export", "Manage vault": "manage",
        "Apassy Connect": "connect", "Help and about": "help",
    ]

    /// A page of the Settings root.
    /// - Parameter above: the root can stand below the row. A pull of a list that stands at its start closes
    ///   the sheet, so it pulls only while the row cannot be tapped.
    private func open(_ t: Tour, _ page: String, above: Bool = false) -> Bool {
        let row = t.app.buttons["settings.\(Self.pageIDs[page] ?? page)"]
        if above {
            t.settle(1)
            for _ in 0..<4 where !t.app.canTap(row) { t.app.pullDown(by: 200) }
        }
        t.tap(row, page)
        return t.wait(t.app.navigationBars[page], 6)
    }

    private func openConnect(_ t: Tour) -> Bool { open(t, "Apassy Connect") }

    private func turnOnNotifications(_ t: Tour) {
        flip(t, t.app.switches["notifications.requests"], "Request notifications")
    }

    /// Settings of the preview vault with its sync in `state` (`-ApassyPreviewSync`), at the page that solves it.
    private func syncProblem(_ flow: String, _ state: String) -> Tour? {
        let t = tour(flow, "J9", Tour.vault + ["-ApassyPreviewSync", state])
        t.wait(t.app.buttons["vault.selector"], 30)
        t.settle(3)
        guard openSettings(t), t.wait(t.app.buttons["settings.fault"], 8) else { return nil }
        return t
    }

    /// The control of a switch, not the middle of its row.
    @discardableResult
    private func flip(_ t: Tour, _ row: XCUIElement, _ name: String) -> Bool {
        t.wait(row, 6)
        let control = row.switches.firstMatch
        return t.tap(control.exists ? control : row, name)
    }

    /// Open the menu of a picker in a form. Only in lists: a tab can have the name of a picker.
    @discardableResult
    private func openPicker(_ t: Tour, _ name: String) -> Bool {
        let row = t.app.collectionViews.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", name)).firstMatch
        return t.tap(t.wait(row, 5) ? row : t.app.anything(containing: name), name)
    }

    private func choose(_ t: Tour, _ option: String) {
        t.tap(t.app.buttons[option].firstMatch, option, scrolls: false)
    }

    /// Type a passphrase and Return in the field that shows.
    @discardableResult
    private func enter(_ t: Tour, _ passphrase: String = PreviewVaultID.passphrase) -> Bool {
        t.type(passphrase + "\n", into: t.app.secureTextFields["Passphrase"].firstMatch, "Passphrase")
    }

    /// Close a confirmation without an answer: Cancel, or a tap beside it where iOS shows no Cancel.
    private func closeDialog(_ t: Tour) {
        let cancel = t.app.buttons["Cancel"].firstMatch
        if t.app.canTap(cancel) {
            t.tap(cancel, "Cancel", scrolls: false)
        } else {
            t.app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.1)).tap()
            t.settle()
        }
    }

    /// End the join of a fixture link, without counting its taps. False when no vault opened.
    private func finishJoin(_ t: Tour) -> Bool {
        let field = t.app.secureTextFields["Passphrase"].firstMatch
        guard t.wait(field, 40), t.app.canTap(field) else { return false }
        field.tap()
        field.typeText(PreviewVaultID.passphrase + "\n")
        let next = t.app.buttons["Continue"].firstMatch
        guard t.wait(next, 15) else { return false }
        t.settle()
        guard t.app.canTap(next) else { return false }
        next.tap()
        return t.wait(t.app.buttons["vault.selector"], 20)
    }

    // MARK: C01, C02 The root and every page

    func testC01SettingsFromEachTab() {
        let t = tour("C01", "J8", Tour.vault)
        t.wait(t.app.buttons["vault.selector"], 30)
        for (index, tab) in ["Vault", "Requests", "Agents", "Search"].enumerated() {
            if index > 0 { t.tap(t.app.tabBars.buttons[tab], "\(tab) tab", scrolls: false) }
            let opened = openSettings(t)
            t.capture(
                "C01-0\(index + 1)-from-\(tab.lowercased())", "Settings, opened from \(tab)", both: index == 0,
                audit: index == 0)
            guard opened else { continue }
            t.tap(t.app.navigationBars["Settings"].buttons["Done"], "Done", scrolls: false)
        }
        t.tap(t.app.tabBars.buttons["Vault"], "Vault tab", scrolls: false)
        t.tap(t.app.buttons["vault.tools"], "Folders and tools")
        t.capture("C01-05-folders-and-tools", "Folders and tools, opened from the Vault tab")
    }

    private static let pages = [
        ("C02-02-security", "Security"), ("C02-03-autofill", "AutoFill"), ("C02-04-notifications", "Notifications"),
        ("C02-05-sync", "Sync and backup"), ("C02-06-devices", "Devices and requests"),
        ("C02-07-export", "Export to another app"), ("C02-08-manage", "Manage vault"),
        ("C02-09-connect", "Apassy Connect"), ("C02-10-help", "Help and about"),
    ]

    /// Pages of a vault in iCloud Drive in the order of the root, each from its start to its end.
    private func pages(_ t: Tour, _ which: Range<Int>, root: Bool, count: Int, details: Bool) {
        guard openSettings(t) else { return t.capture("C02-01-root", "Settings did not open", state: "error") }
        for (id, page) in Self.pages[which] where open(t, page) {
            t.settle(1)
            t.captureAll(id, "\(page), vault in iCloud Drive", both: details, audit: details, pages: count)
            t.back()
        }
        guard root else { return }
        // Last: a tap of the tour looks for a row downwards only.
        for _ in 0..<4 where !t.app.canTap(t.app.buttons["settings.security"]) { t.app.pullDown(by: 200) }
        t.captureAll("C02-01-root", "Settings, root to its end", both: details, audit: details, pages: count)
    }

    func testC02EveryPage() { pages(tour("C02", "J8", Tour.vault), 0..<4, root: true, count: 3, details: true) }

    func testC02TheLastPages() { pages(tour("C02", "J8", Tour.vault), 4..<9, root: false, count: 3, details: true) }

    func testC02EveryPageAtTheLargestText() {
        pages(tour("C02", "J8", Tour.vault, textSize: .largest), 0..<4, root: true, count: 6, details: false)
    }

    func testC02TheLastPagesAtTheLargestText() {
        pages(tour("C02", "J8", Tour.vault, textSize: .largest), 4..<9, root: false, count: 6, details: false)
    }

    func testC15AddDeviceAtTheLargestText() {
        let t = tour("C15", "J9", Tour.vault, textSize: .largest)
        guard openSettings(t), open(t, "Devices and requests") else { return }
        t.tap(t.app.buttons["devices.add"], "Add device")
        t.captureAll("C15-02-add-device-connect", "Add device, Apassy Connect", pages: 6)
    }

    // MARK: C03 to C05 Notifications, export, one more vault

    func testC03TurnOnNotifications() {
        let t = tour("C03", "J8", Tour.vault)
        guard openSettings(t), open(t, "Notifications") else { return }
        t.capture("C03-01-off", "Notifications off")
        turnOnNotifications(t)
        let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow"]
        if t.wait(allow, 8) {
            t.capture("C03-02-ios-asks", "iOS asks for the permission", state: "confirm")
            t.tap(allow, "Allow (iOS)", scrolls: false)
        } else {
            t.blocked("C03-02-ios-asks", "iOS asks for the permission", "iOS showed no permission alert in this run; it asks once for each installation.")
        }
        t.settle(2)
        t.capture("C03-03-on-without-relay", "Notifications on, no vault sends its requests here", state: "error")

        let relay = tour("C03", "J8", Tour.vault + ["-ApassyPreviewDecisions", "list"])
        relay.settle(4)
        guard openSettings(relay), open(relay, "Notifications") else { return }
        turnOnNotifications(relay)
        relay.settle(4)
        relay.capture("C03-04-on-with-requests", "Notifications on, a vault sends its requests here", state: "success")
    }

    func testC03NotificationsThatIOSBlocks() {
        let t = tour("C03", "J8", Tour.vault + ["-ApassyPreviewNotifications", "denied"])
        guard openSettings(t), open(t, "Notifications") else { return }
        turnOnNotifications(t)
        t.wait(t.app.buttons["notifications.turnOff"], 5)
        t.capture("C03-05-denied", "Notifications denied in iOS, with Open Settings", state: "error", both: true, audit: true)
        t.back()
        t.settle(1)
        t.capture("C03-07-denied-root", "Settings root, notifications blocked by iOS", state: "error")

        let failed = tour(
            "C03", "J8", Tour.vault + ["-ApassyPreviewDecisions", "list", "-ApassyPreviewNotifications", "failed"])
        failed.settle(4)
        guard openSettings(failed), open(failed, "Notifications") else { return }
        turnOnNotifications(failed)
        failed.wait(failed.app.buttons["Retry registration"], 5)
        failed.capture("C03-06-registration-failed", "Registration failed, Retry registration", state: "error")
    }

    func testC04ExportAndDuplicates() {
        let t = tour("C04", "J10", Tour.vault)
        guard openSettings(t), open(t, "Export to another app") else { return }
        t.capture("C04-01-move", "Export to another app, and how to import", both: true, audit: true)
        t.tap("Export to another app")
        if t.wait(t.app.secureTextFields["Passphrase"].firstMatch, 8) {
            t.capture("C04-02-owner-check", "The passphrase before an export", state: "confirm")
            enter(t, "wrong passphrase")
            t.settle(1)
            t.capture("C04-03-wrong-passphrase", "The passphrase is wrong", state: "error")
            t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        }
        t.capture("C04-04-cancelled", "After Cancel of the owner check")
        t.back()
        t.tap(t.app.navigationBars["Settings"].buttons["Done"], "Done", scrolls: false)
        t.tap(t.app.buttons["vault.tools"], "Folders and tools")
        t.tap("Duplicates")
        t.settle(2)
        t.capture("C04-05-duplicates", "Duplicates, the entry only (the vault tour has the merge)")
        t.blocked(
            "C04-06-export-sheet", "The sheet of iOS with the other app, and the result of an export",
            "ASCredentialExportManager needs a second app that imports credentials; the Simulator has none.")
        t.blocked(
            "C04-07-import", "Import waits, and the result of an import",
            "An import starts in another app (ASCredentialExchangeActivity with a token of iOS). Settings says how to start one.")
        t.blocked(
            "C04-08-autofill-settings", "Open AutoFill settings",
            "The button leaves Apassy for the Settings app of iOS (ASSettingsHelper).")
    }

    func testC05AddAnotherVault() {
        let t = tour("C05", "J9", Tour.vault)
        guard openSettings(t), open(t, "Manage vault") else { return }
        t.tap("Add another vault")
        t.settle(1)
        t.capture("C05-01-add-a-vault", "Add a vault, from Settings (the start tour has its flows)", audit: true)
        t.tap("Cancel", scrolls: false)
        t.settle(2)
        t.capture("C05-02-after-cancel", "After Cancel of Add a vault", state: "locked")
    }

    // MARK: C06 to C10 Kinds of vaults, and removing each

    func testC06RemoveAVaultInICloud() {
        let t = tour("C06", "J10", Tour.vault)
        guard openSettings(t), open(t, "Manage vault") else { return }
        let remove = t.app.buttons["manage.remove"]
        t.app.stepDown(to: remove, steps: 6)
        t.capture("C06-01-remove-row", "Manage vault, remove a vault that is in iCloud Drive")
        t.tap(remove, "Remove from this iPhone")
        t.capture("C06-02-confirm", "Confirm the removal", state: "confirm", both: true, audit: true)
        closeDialog(t)
        t.capture("C06-03-cancelled", "After the confirmation was closed")
        t.tap(remove, "Remove from this iPhone")
        t.tap(t.app.buttons["Remove"].firstMatch, "Remove", scrolls: false)
        t.settle(3)
        t.capture("C06-04-removed", "The last vault is gone", state: "success")
        t.blocked(
            "C06-06-relay-silent", "The relay did not answer, Remove anyway",
            "Needs removeVault to fail with relay_unreachable. The preview never fails it.")
    }

    func testC06RemoveAVaultWhoseSyncFailed() {
        guard let t = syncProblem("C06", "error"), open(t, "Manage vault") else { return }
        t.tap(t.app.buttons["manage.remove"], "Remove from this iPhone")
        t.capture("C06-05-newest-changes", "The newest changes may be missing in iCloud, Remove anyway", state: "confirm")
        closeDialog(t)
    }

    func testC07DeleteTheOnlyCopy() {
        let t = tour("C07", "J10", Tour.design)
        t.settle(3)
        guard openSettings(t), open(t, "Manage vault") else { return }
        let delete = t.app.buttons["manage.remove"]
        t.app.stepDown(to: delete, steps: 6)
        t.capture("C07-01-delete-row", "Manage vault, delete a vault that is only on this iPhone")
        t.tap(delete, "Delete only copy")
        t.capture("C07-02-confirm", "Confirm the delete of the only copy", state: "confirm", both: true, audit: true)
        // The change of the look for the dark picture closes the question.
        if !t.app.buttons["Delete the only copy"].exists { t.tap(delete, "Delete only copy") }
        t.tap(t.app.alerts.buttons["Save to iCloud Drive first"], "Save to iCloud Drive first", scrolls: false)
        t.wait(t.app.buttons["copy.save"], 5)
        t.capture("C07-06-save-first", "Save to iCloud Drive first, from the question")
        t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        t.tap(delete, "Delete only copy")
        t.tap(t.app.buttons["Delete the only copy"].firstMatch, "Delete the only copy", scrolls: false)
        t.wait(t.app.secureTextFields["Passphrase"].firstMatch, 8)
        t.capture("C07-03-owner-check", "The passphrase before the delete", state: "confirm")
        enter(t, "wrong passphrase")
        t.settle(1)
        t.capture("C07-04-wrong-passphrase", "The passphrase is wrong", state: "error")
        enter(t)
        t.settle(3)
        t.capture("C07-05-deleted", "After the delete, the next vault", state: "success")
    }

    func testC08RelayVault() {
        let t = tour("C08", "J9", Tour.noVault + ["-ApassyJoinLink", Self.hostedLink])
        guard finishJoin(t) else {
            return t.blocked("C08-01-root", "A vault on the hosted relay", "The join of the fixture link did not end.")
        }
        guard openSettings(t) else { return }
        t.captureAll("C08-01-root", "Settings root, vault on the hosted relay (after a fixture join)", pages: 3)
        guard open(t, "Sync and backup", above: true) else { return }
        t.capture("C08-02-devices", "Sync and backup, vault on the hosted relay", audit: true)
        t.tap("Sync now")
        t.capture("C08-03-synced", "After Sync now", state: "success")
        t.tap("Team devices")
        t.settle(1)
        t.capture("C08-04-team-devices", "Team devices", audit: true)
        t.back()
        t.captureAll("C08-05-devices-end", "Sync and backup to its end, vault on the hosted relay", pages: 4)
        t.back()
        guard open(t, "Manage vault") else { return }
        t.capture("C08-06-remove-row", "Manage vault, remove a relay vault")
        t.tap(t.app.buttons["manage.remove"], "Remove from this iPhone")
        t.capture("C08-07-confirm", "Confirm the removal of a relay vault", state: "confirm")
        t.blocked(
            "C08-14-team-devices-error", "Team devices: the relay did not answer",
            "PreviewVaultService.devices never fails.")
    }

    /// Each sync problem: the page that solves it, one tap from the fault on the root.
    private func solve(_ id: String, _ title: String, _ state: String) -> Tour? {
        guard let t = syncProblem("C08", state) else {
            tour("C08", "J9", Tour.vault).blocked(id, title, "The preview showed no sync problem in this run.")
            return nil
        }
        t.tap(t.app.buttons["settings.fault"], "Review")
        t.wait(t.app.navigationBars["Sync and backup"], 6)
        t.captureAll(id, title, state: state == "offline" ? "offline" : "error", audit: true, pages: 3)
        return t
    }

    func testC08NewPassphrase() {
        guard let t = solve("C08-08-new-passphrase", "The passphrase changed on a Mac", "needs_passphrase") else { return }
        t.type(PreviewVaultID.passphrase + "\n", into: t.app.secureTextFields["New passphrase"], "New passphrase")
        t.tap("Use new passphrase")
        t.settle(2)
        t.capture("C08-15-new-passphrase-used", "After the new passphrase", state: "success")
    }

    func testC08SyncedCopyDiffers() {
        _ = solve("C08-10-forked-copy", "The server copy differs: without the last change", "forked_copy")
        guard let t = solve("C08-09-stale-copy", "The server copy differs: an older copy", "stale_copy") else { return }
        for _ in 0..<3 where !t.app.canTap(t.app.buttons["sync.useCopy"]) { t.app.pullDown(by: 200) }
        t.tap(t.app.buttons["sync.useCopy"], "Use the server copy")
        t.capture("C08-16-use-copy-confirm", "Use the server copy?", state: "confirm")
        closeDialog(t)
    }

    func testC08SyncStopped() {
        _ = solve("C08-11-removed", "A Mac removed this iPhone from the vault", "removed")
        _ = solve("C08-12-offline", "The sync is offline", "offline")
        _ = solve("C08-13-damaged", "The copy is damaged", "damaged")
    }

    func testC09VaultThroughTheMac() {
        let t = tour("C09", "J9", Tour.noVault + ["-ApassyJoinLink", Self.nodeLink])
        guard finishJoin(t) else {
            return t.blocked("C09-01-devices", "A vault through the Mac", "The join of the fixture link did not end.")
        }
        guard openSettings(t), open(t, "Sync and backup") else { return }
        t.captureAll("C09-01-devices", "Sync and backup, vault through the Mac over Tailscale (after a fixture join)", pages: 4)
        t.blocked(
            "C09-02-mac-silent", "Turn on Tailscale on this iPhone to reach the Mac",
            "Needs a node that does not answer (setQuestionsNode with unreachable: true). No launch argument sets it.")
        t.blocked(
            "C09-03-dial", "Mac connection: Apassy Connect, Mac is offline, Not through Apassy Connect",
            "Needs the dial state of the core (setConnectDial). No launch argument sets it.")
    }

    func testC10AnotherVaultOnTheOwnServer() {
        let t = tour("C10", "J9", Tour.vault + ["-ApassyPreviewDecisions", "locked"])
        t.settle(4)
        guard openSettings(t), open(t, "Devices and requests") else { return }
        t.captureAll("C10-01-questions-of-vaults", "Devices and requests, the requests of several vaults", pages: 4)
        t.back()
        guard open(t, "Manage vault", above: true) else { return }
        openPicker(t, "Vault")
        t.capture("C10-02-vault-menu", "Manage vault, the menu of the vaults")
        choose(t, "Family")
        t.settle(2)
        t.capture("C10-03-other-vault-locked", "The other vault is selected and locked", state: "locked")
        enter(t)
        t.settle(3)
        guard openSettings(t), open(t, "Sync and backup") else { return }
        t.captureAll("C10-04-own-server", "Sync and backup, vault on the owner's own server", pages: 4)
        t.blocked(
            "C10-05-relay-ended", "Requests: Ended",
            "Needs setQuestionsRelayEnded(true) of the preview service. No launch argument sets it.")
        t.blocked(
            "C10-06-connect-vault", "Settings of a vault of the Apassy Connect account",
            "PreviewVaultService does not conform to ConnectVaultOpening and makes no vault with sync_source connect.")
    }

    // MARK: C11, C12 Security

    func testC11LockAndClipboard() {
        let t = tour("C11", "J8", Tour.vault)
        guard openSettings(t), open(t, "Security") else { return }
        t.capture("C11-01-security", "Security without Face ID on this iPhone")
        openPicker(t, "Lock after")
        t.capture("C11-02-lock-after-menu", "Lock after, the choices")
        choose(t, "5 minutes")
        t.capture("C11-03-lock-after-set", "Lock after is 5 minutes", state: "success")
        openPicker(t, "Clear copied secrets after")
        t.capture("C11-04-clear-menu", "Clear copied secrets after, the choices")
        choose(t, "30 seconds")
        t.capture("C11-05-clear-set", "Clear copied secrets after is 30 seconds", state: "success")
        openPicker(t, "Ask for Face ID")
        t.capture("C11-06-frequency-menu", "Ask for Face ID, the choices")
        choose(t, "15 minutes")
        t.settle(2)
        t.capture("C11-07-frequency-refused", "Ask for Face ID changed without Face ID on this iPhone", state: "error")
        t.tap("Lock now")
        t.settle(2)
        t.capture("C11-08-locked", "After Lock now", state: "locked")
    }

    func testC12FaceID() {
        let t = tour("C12", "J8", Tour.vault, faceID: true)
        defer { Tour.faceID(enrolled: false) }
        guard openSettings(t), open(t, "Security") else { return }
        t.capture("C12-01-security", "Security with Face ID on this iPhone", both: true, audit: true)
        let unlock = t.app.switches["Unlock with Face ID"]
        guard t.wait(unlock, 5) else {
            return t.blocked("C12-02-ask", "Turn on Face ID", "The Simulator reported no Face ID in this run.")
        }
        for (passphrase, id, title, state) in [
            ("wrong passphrase", "C12-03-wrong-passphrase", "The passphrase is wrong", "error"),
            (PreviewVaultID.passphrase, "C12-04-turned-on", "After Turn On with the right passphrase", "success"),
        ] {
            flip(t, unlock, "Unlock with Face ID")
            t.wait(t.app.alerts.firstMatch, 5)
            if state == "error" {
                t.capture("C12-02-ask", "Turn on Face ID asks for the passphrase", state: "confirm")
            }
            t.type(passphrase, into: t.app.alerts.secureTextFields.firstMatch, "Passphrase")
            t.tap(t.app.alerts.buttons["Turn On"], "Turn On", scrolls: false)
            t.settle(2)
            t.capture(id, title, state: state)
        }
        openPicker(t, "Ask for Face ID")
        choose(t, "5 minutes")
        t.faceIDMatches()
        t.capture("C12-05-frequency-set", "Ask for Face ID after Face ID matched", state: "success")
        openPicker(t, "Ask for Face ID")
        choose(t, "Every time")
        t.faceIDMatches()
        t.tap("Lock now")
        t.settle(1)
        t.capture("C12-06-face-id-asks", "The lock screen asks Face ID", state: "locked")
        t.faceIDMatches()
        t.settle(2)
        t.capture("C12-07-unlocked", "After Face ID", state: "success")
        guard openSettings(t), open(t, "Security") else { return }
        flip(t, unlock, "Unlock with Face ID")
        t.capture("C12-08-turned-off", "Unlock with Face ID is off again")
    }

    // MARK: C13, C14 Sync

    func testC13SyncState() {
        let t = tour("C13", "J9", Tour.vault)
        guard openSettings(t) else { return }
        t.capture("C13-01-status", "The sync state on the Settings root")
        guard open(t, "Sync and backup") else { return }
        t.capture("C13-02-devices", "Sync and backup, vault in iCloud Drive")
        t.tap("Sync now")
        t.capture("C13-03-synced", "After Sync now", state: "success")
        t.tap(t.app.buttons["sync.selectFile"], "Select the iCloud file again")
        t.settle(3)
        t.capture("C13-04-file-picker", "The file picker of iOS")
        t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        t.settle(1)
        t.capture("C13-09-file-cancelled", "After Cancel of the file picker: the same page")
        t.back()
        guard open(t, "Devices and requests") else { return }
        t.tap("Open Requests")
        t.settle(1)
        t.capture("C13-05-requests", "Open Requests goes to the Requests tab")
        t.blocked(
            "C13-07-requests-switch", "The Requests switch of this iPhone: off, asking, waiting, on, removed, move",
            "PreviewVaultService does not conform to ConnectRequestsCalling, so the rows never show.")
        t.blocked(
            "C13-08-mac-on-wifi", "A Mac on Wi-Fi: connected, not reachable, Retry",
            "Needs a paired companion: a Mac that answers with the pinned certificate. Macs make no new Wi-Fi codes (ADR 0028).")
    }

    func testC13SyncProblemAboveTheLibrary() {
        let t = tour("C13", "J9", Tour.vault + ["-ApassyPreviewSync", "error"])
        t.wait(t.app.buttons["vault.selector"], 30)
        t.settle(4)
        t.capture("C13-06-problem", "A sync problem above the library, and its way into Settings", state: "error")
        guard openSettings(t) else { return }
        t.capture("C13-10-problem-root", "The same problem on the Settings root", state: "error", audit: true)
    }

    func testC14SaveToICloudDrive() {
        let t = tour("C14", "J9", Tour.design)
        t.settle(3)
        guard openSettings(t), open(t, "Sync and backup") else { return }
        t.capture("C14-01-only-here", "Sync and backup, vault that is only on this iPhone", both: true)
        t.tap(t.app.buttons["devices.saveToICloud"], "Save to iCloud Drive")
        t.settle(1)
        t.capture("C14-02-ask", "Save to iCloud Drive?", both: true, audit: true)
        t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        t.settle(1)
        t.capture("C14-07-cancelled", "After Cancel: the same page")
        t.tap(t.app.buttons["devices.saveToICloud"], "Save to iCloud Drive")
        // No Return: the field has no action of its own here.
        t.type(PreviewVaultID.passphrase, into: t.app.secureTextFields["Passphrase"].firstMatch, "Passphrase")
        t.capture("C14-03-filled", "The passphrase is typed")
        t.tap(t.app.buttons["copy.save"], "Save to iCloud Drive")
        t.settle(3)
        t.capture("C14-04-folder-picker", "The folder picker of iOS")
        let choose = t.app.buttons["Open"].firstMatch
        if t.wait(choose, 5), choose.isEnabled { t.tap(choose, "Open", scrolls: false) }
        guard t.wait(t.app.anything(containing: "Saved to the iCloud file"), 8) else {
            return t.blocked(
                "C14-05-saved", "Saved to the iCloud file",
                "The folder picker of iOS gave no folder in this run; the Simulator has no iCloud Drive.")
        }
        t.capture("C14-05-saved", "Saved to the iCloud file", state: "success")
        t.tap(t.app.buttons["Done"].firstMatch, "Done", scrolls: false)
        t.settle(1)
        t.capture("C14-06-devices-after", "Sync and backup after the save")
    }

    // MARK: C15, C16 Add device and the watch

    func testC15AddDevice() {
        let t = tour("C15", "J9", Tour.vault)
        guard openSettings(t), open(t, "Devices and requests") else { return }
        t.capture("C15-01-devices", "Devices and requests, the list with Add device")
        t.tap(t.app.buttons["devices.add"], "Add device")
        t.wait(t.app.buttons["addDevice.connect.iphone"], 5)
        t.capture("C15-02-add-device-connect", "Add device, Apassy Connect", both: true, audit: true)
        t.tap(t.app.segmentedControls.buttons["Self-hosted"], "Self-hosted", scrolls: false)
        t.capture("C15-03-add-device-self-hosted", "Add device, Self-hosted", both: true)
        if t.tap(t.app.buttons["devices.connect"], "This iPhone") {
            t.settle(1)
            t.capture("C15-04-connect-this-iphone", "Connect this iPhone (the requests tour has the rest)")
            t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        }
        t.tap(t.app.segmentedControls.buttons["Apassy Connect"], "Apassy Connect", scrolls: false)
        t.tap(t.app.buttons["addDevice.connect.iphone"], "This iPhone")
        t.settle(1)
        t.capture("C15-05-join-connect", "Join Apassy Connect, from Add device")
    }

    func testC16AppleWatch() {
        let t = tour("C16", "J9", Tour.vault)
        guard openSettings(t), open(t, "Devices and requests") else { return }
        t.settle(2)
        t.capture("C16-01-watch-row", "Devices and requests, the row of the Apple Watch")

        let page = tour("C16", "J9", Tour.vault + ["-ApassyOpen", "settings:addAppleWatch"])
        page.wait(page.app.navigationBars["Add Apple Watch"], 30)
        page.settle(1)
        page.capture("C16-02-add-apple-watch", "Add Apple Watch without a paired watch (opened by a route)", state: "error", both: true, audit: true)
        for (id, title) in [
            ("C16-03-entry", "Add device, Self-hosted, with the Apple Watch row"),
            ("C16-04-install", "Apassy is not on the watch: the install hint"),
            ("C16-05-scan", "Scan the code, sending, sent"),
        ] {
            page.blocked(id, title, "Needs a paired Apple Watch (WCSession.isPaired); the Simulator of the tour has none, and no camera.")
        }
        for (id, title) in [
            ("C16-06-switch", "The switch of the Apple Watch: off with its reason, and on with the last contact"),
            ("C16-07-between", "The watch between off and on: asking, allowed, paused, removing"),
            ("C16-08-turn-off", "Turn off requests on your Apple Watch?"),
            ("C16-09-other-watch", "Another watch that can also answer requests"),
        ] {
            page.blocked(id, title, "PreviewVaultService does not conform to WatchRequestsCalling, so RootModel.watchSwitch stays nil and only the plain row shows.")
        }
    }

    // MARK: C17, C18 Apassy Connect

    func testC17JoinConnect() {
        let t = tour("C17", "J9", Tour.vault)
        guard openSettings(t), openConnect(t) else { return }
        t.capture("C17-01-not-connected", "Apassy Connect, not joined")
        t.tap(t.app.buttons["connect.join"], "Join with a Code from Your Mac")
        t.settle(1)
        t.capture("C17-02-instructions", "Join Apassy Connect", both: true, audit: true)
        t.tap(t.app.buttons["join.scan"], "Scan the QR code")
        t.settle(1)
        t.capture("C17-03-scan", "Scan the code, without a camera", state: "error")
        t.tap(t.app.buttons["Back"].firstMatch, "Back", scrolls: false)
        t.tap("Cancel", scrolls: false)
        t.settle(2)
        t.capture("C17-04-after-cancel", "After Cancel of the join", state: "locked")
        t.blocked(
            "C17-05-not-available", "Apassy Connect: Not available, Try Again",
            "Needs connect_status to fail. PreviewVaultService.connectStatus never fails.")
    }

    func testC18ConnectAccount() {
        let t = tour("C18", "J9", Tour.vault + ["-ApassyJoinLink", Self.connectCode])
        guard openSettings(t), openConnect(t) else { return }
        t.tap(t.app.buttons["connect.join"], "Join with a Code from Your Mac")
        t.wait(t.app.staticTexts["Check the six words"], 15)
        t.capture("C18-01-words", "The six words (a fixture code goes on by itself)", state: "loading", audit: true)
        guard t.wait(t.app.anything(containing: "This iPhone is on Apassy Connect"), 30) else {
            return t.blocked("C18-02-joined", "This iPhone joined", "The join of the fixture code did not end.")
        }
        t.capture("C18-02-joined", "This iPhone is on Apassy Connect", state: "success")
        t.tap("Continue", scrolls: false)
        t.settle(2)
        t.capture("C18-03-after-join", "After Continue", state: "locked")
        // After the unlock, Apassy is back on the page where the join started.
        enter(t)
        guard t.wait(t.app.navigationBars["Apassy Connect"], 15) else { return }
        t.settle(1)
        t.capture("C18-04-account", "Apassy Connect, joined", both: true, audit: true)
        t.tap(t.app.buttons["connect.devices"], "Devices and requests")
        t.settle(1)
        t.capture("C18-05-devices", "Devices of an iPhone that is on an account")
        t.back()
        t.tap(t.app.buttons["devices.connectForget"], "Forget This iPhone…")
        t.capture("C18-06-confirm", "Confirm Forget This iPhone", state: "confirm", both: true, audit: true)
        // The change of the look for the dark picture closes the question.
        if !t.app.buttons["Forget This iPhone"].exists {
            t.tap(t.app.buttons["devices.connectForget"], "Forget This iPhone…")
        }
        t.tap(t.app.buttons["Forget This iPhone"].firstMatch, "Forget This iPhone", scrolls: false)
        t.settle(2)
        t.capture("C18-07-forgotten", "After Forget This iPhone", state: "success")
        t.blocked(
            "C18-08-plan", "The plans: active with its renewal, family, past due, ending",
            "The preview account has the plan state none (setConnectPlan is test support only).")
        t.blocked(
            "C18-09-removed", "Removed from the account, and Join the account again",
            "Needs setConnectAccount with removed or joinAgain. No launch argument sets it.")
        t.blocked(
            "C18-10-account-devices", "The verified devices, the account key, and devices that are not verified",
            "The preview account has no devices and no key fingerprint.")
        t.blocked(
            "C18-11-forget-failed", "This iPhone could not forget the account",
            "PreviewVaultService.connectForget never fails.")
    }

    // MARK: C19, C20 Help and about, and the demo

    func testC19VersionAndLicenses() {
        let t = tour("C19", "J10", Tour.vault)
        guard openSettings(t), open(t, "Help and about") else { return }
        t.capture("C19-01-version", "Help and about, with the version")
        t.tap("Licenses")
        t.wait(t.app.navigationBars["Licenses"], 6)
        t.capture("C19-02-licenses", "Licenses", audit: true)
        t.tap(t.app.row("THIRD-PARTY"), "THIRD-PARTY-NOTICES.md")
        t.settle(1)
        t.capture("C19-03-license-text", "The text of a license")
        t.blocked(
            "C19-04-web-pages", "Privacy Policy and Support",
            "The links leave Apassy for the browser and need the network: apassy.wyderka.cc/privacy and /support.")
    }

    func testC20SettingsOfTheDemo() {
        let t = tour("C20", "J10", Tour.vault)
        guard openSettings(t), open(t, "Help and about") else { return }
        t.tap(t.app.buttons["settings.tryDemo"], "Try the demo")
        guard t.wait(t.app.buttons["demo.leave"].firstMatch, 20) else {
            return t.capture("C20-01-demo", "The demo did not open", state: "error")
        }
        t.settle(1)
        t.capture("C20-01-demo", "The demo, opened from Settings")
        guard openSettings(t) else { return }
        t.capture("C20-02-root", "Settings of the demo")
        if open(t, "Security") {
            t.capture("C20-05-security", "Security of the demo")
            t.back()
        }
        if open(t, "Notifications") {
            turnOnNotifications(t)
            t.capture("C20-03-not-available", "Not available in the demo", state: "error")
            t.back()
        }
        if open(t, "Devices and requests") {
            flip(t, t.app.switches["devices.demoWatch"], "Apple Watch")
            t.captureAll("C20-06-devices", "Devices and requests of the demo, with the sample switch of the watch", pages: 3)
            t.back()
        }
        if open(t, "Manage vault") {
            t.captureAll("C20-04-general", "Manage vault of the demo", pages: 4)
            t.back()
        }
        if open(t, "Help and about") { t.capture("C20-07-advanced", "Help and about of the demo") }
        t.tap(t.top("demo.leave"), "Leave Demo", scrolls: false)
        t.settle(3)
        t.capture("C20-08-left", "After Leave Demo")
    }

    // MARK: C21 Without an open vault

    func testC21WithoutAnOpenVault() {
        let empty = tour("C21", "J10", Tour.noVault)
        empty.wait(empty.app.buttons["welcome.create"], 30)
        empty.capture("C21-01-welcome", "The first screen, without Settings", state: "empty")
        let locked = tour("C21", "J10", Tour.lockedVault)
        locked.wait(locked.app.secureTextFields["Passphrase"].firstMatch, 30)
        locked.capture("C21-02-locked", "The lock screen, without Settings", state: "locked")
        for (id, title) in [
            ("C21-03-companion", "Settings from the companion-only screen"),
            ("C21-04-general-no-vault", "Manage vault without a vault, with Add a vault"),
            ("C21-05-security-no-vault", "Security without a vault"),
        ] {
            locked.blocked(
                id, title,
                "Only a companion that is paired with a Mac on Wi-Fi opens Settings without a vault. The pairing needs a Mac that answers with the pinned certificate; no fixture pairs one.")
        }
    }
}
