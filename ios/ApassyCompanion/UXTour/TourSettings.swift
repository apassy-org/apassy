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

    /// A group of the Settings root. Its label starts with its name.
    /// - Parameter above: the root can stand below the row. A pull of a list that stands at its start closes
    ///   the sheet, so it pulls only while the row cannot be tapped.
    private func open(_ t: Tour, _ group: String, above: Bool = false) -> Bool {
        let row = t.app.row(group)
        if above {
            t.settle(1)
            for _ in 0..<4 where !t.app.canTap(row) { t.app.pullDown(by: 200) }
        }
        t.tap(row, group)
        return t.wait(t.app.navigationBars[group], 6)
    }

    private func openConnect(_ t: Tour) -> Bool {
        t.tap(t.app.buttons["settings.connect"], "Apassy Connect")
        return t.wait(t.app.navigationBars["Apassy Connect"], 6)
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
        guard openSettings(t) else { return }
        t.tap(t.app.buttons["settings.folders"], "Folders and tools")
        t.capture("C01-05-folders-and-tools", "Folders and tools, opened from Settings")
    }

    /// The pages of a vault in iCloud Drive, each from its start to its end.
    private func pages(_ t: Tour, count: Int, details: Bool) {
        guard openSettings(t) else { return t.capture("C02-01-root", "Settings did not open", state: "error") }
        t.capture("C02-01-root", "Settings, root", both: details)
        if openConnect(t) {
            t.wait(t.app.buttons["connect.join"], 5)
            t.captureAll("C02-02-connect", "Apassy Connect, not joined", both: details, audit: details, pages: count)
            t.back()
        }
        for (id, group) in [("C02-03-general", "General"), ("C02-04-security", "Security"), ("C02-05-devices", "Devices")]
        where open(t, group) {
            t.settle(1)
            t.captureAll(id, "\(group), vault in iCloud Drive", both: details, audit: details, pages: count)
            t.back()
        }
    }

    func testC02EveryPage() { pages(tour("C02", "J8", Tour.vault), count: 5, details: true) }

    func testC02EveryPageAtTheLargestText() {
        pages(tour("C02", "J8", Tour.vault, textSize: .largest), count: 8, details: false)
    }

    func testC02TheLastPagesAndTheEndOfTheRoot() {
        let t = tour("C02", "J8", Tour.vault)
        guard openSettings(t) else { return }
        if open(t, "Agent Access") {
            t.capture("C02-06-agent-access", "Agent Access, the entry only (TourRequests has the rest)")
            t.back()
        }
        if open(t, "Advanced") {
            t.captureAll("C02-07-advanced", "Advanced", both: true, audit: true, pages: 3)
            t.back()
        }
        // Last: a tap of the tour looks for a row downwards only.
        t.captureAll("C02-08-root-end", "Settings, root to its end with Status", pages: 3)
    }

    func testC15AddDeviceAtTheLargestText() {
        let t = tour("C15", "J9", Tour.vault, textSize: .largest)
        guard openSettings(t), open(t, "Devices") else { return }
        t.tap(t.app.buttons["devices.add"], "Add Device")
        t.captureAll("C15-02-add-device-connect", "Add Device, Apassy Connect", pages: 6)
    }

    // MARK: C03 to C05 General

    func testC03TurnOnNotifications() {
        let t = tour("C03", "J8", Tour.vault)
        guard openSettings(t), open(t, "General") else { return }
        t.capture("C03-01-off", "General, notifications off")
        flip(t, t.app.switches["Request Notifications"], "Request Notifications")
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
        guard openSettings(relay), open(relay, "General") else { return }
        flip(relay, relay.app.switches["Request Notifications"], "Request Notifications")
        relay.settle(4)
        relay.capture("C03-04-on-with-requests", "Notifications on, a vault sends its requests here", state: "success")
        relay.blocked(
            "C03-05-denied", "Notifications denied in iOS, with Open Settings",
            "iOS asks once for each installation, and this tour allows it. The denied state needs a second installation or the Settings app of iOS.")
        relay.blocked(
            "C03-06-registration-failed", "Registration failed, Retry Registration",
            "Needs a failure of APNs (PushRegistrar.registrationFailed). No fixture gives one.")
    }

    func testC04ExportAndDuplicates() {
        let t = tour("C04", "J10", Tour.vault)
        guard openSettings(t), open(t, "General") else { return }
        t.tap("Move to another app")
        t.wait(t.app.navigationBars["Move to another app"], 6)
        t.capture("C04-01-move", "Move to another app, export and how to import", both: true, audit: true)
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
        t.tap("Find duplicates")
        t.settle(2)
        t.capture("C04-05-duplicates", "Duplicates, the entry only (the vault tour has the merge)")
        t.blocked(
            "C04-06-export-sheet", "The sheet of iOS with the other app, and the result of an export",
            "ASCredentialExportManager needs a second app that imports credentials; the Simulator has none.")
        t.blocked(
            "C04-07-import", "Import waits, and the result of an import",
            "An import starts in another app (ASCredentialExchangeActivity with a token of iOS). Settings has no import control.")
        t.blocked(
            "C04-08-autofill-settings", "Open AutoFill settings",
            "The button leaves Apassy for the Settings app of iOS (ASSettingsHelper).")
    }

    func testC05AddAnotherVault() {
        let t = tour("C05", "J9", Tour.vault)
        guard openSettings(t), open(t, "General") else { return }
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
        guard openSettings(t), open(t, "General") else { return }
        let remove = t.app.row("Remove “Personal”")
        t.app.stepDown(to: remove, steps: 6)
        t.capture("C06-01-remove-row", "General, remove a vault that is in iCloud Drive")
        t.tap(remove, "Remove “Personal” from this iPhone")
        t.capture("C06-02-confirm", "Confirm the removal", state: "confirm", both: true, audit: true)
        closeDialog(t)
        t.capture("C06-03-cancelled", "After the confirmation was closed")
        t.tap(remove, "Remove “Personal” from this iPhone")
        t.tap(t.app.buttons["Remove"].firstMatch, "Remove", scrolls: false)
        t.settle(3)
        t.capture("C06-04-removed", "The last vault is gone", state: "success")
        t.blocked(
            "C06-05-newest-changes", "The newest changes may be missing in iCloud, Remove anyway",
            "Needs an iCloud vault with an unsent change or a failed sync. The preview sync always succeeds (PreviewVaultService.sync).")
        t.blocked(
            "C06-06-relay-silent", "The relay did not answer, Remove anyway",
            "Needs removeVault to fail with relay_unreachable. The preview never fails it.")
    }

    func testC07DeleteTheOnlyCopy() {
        let t = tour("C07", "J10", Tour.design)
        t.settle(3)
        guard openSettings(t), open(t, "General") else { return }
        let delete = t.app.row("Delete “Studio”")
        t.app.stepDown(to: delete, steps: 6)
        t.capture("C07-01-delete-row", "General, delete a vault that is only on this iPhone")
        t.tap(delete, "Delete “Studio”")
        t.capture("C07-02-confirm", "Confirm the delete of the only copy", state: "confirm", both: true, audit: true)
        // The change of the look for the dark picture closes the question.
        if !t.app.buttons["Delete the only copy"].exists { t.tap(delete, "Delete “Studio”") }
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
        guard open(t, "Devices") else { return }
        t.capture("C08-02-devices", "Devices, vault on the hosted relay", audit: true)
        t.tap("Sync now")
        t.capture("C08-03-synced", "After Sync now", state: "success")
        t.tap("Team devices")
        t.settle(1)
        t.capture("C08-04-team-devices", "Team devices", audit: true)
        t.back()
        t.captureAll("C08-05-devices-end", "Devices to its end, vault on the hosted relay", pages: 4)
        t.back()
        guard open(t, "General", above: true) else { return }
        let remove = t.app.row("Remove “Personal”")
        t.app.stepDown(to: remove, steps: 6)
        t.capture("C08-06-remove-row", "General, remove a relay vault")
        t.tap(remove, "Remove “Personal” from this iPhone")
        t.capture("C08-07-confirm", "Confirm the removal of a relay vault", state: "confirm")
        for (id, title, state) in [
            ("C08-08-new-passphrase", "The passphrase changed on a Mac", "needs_passphrase"),
            ("C08-09-stale-copy", "The relay copy differs: an older copy", "stale_copy"),
            ("C08-10-forked-copy", "The relay copy differs: without the last change", "forked_copy"),
            ("C08-11-removed", "A Mac removed this iPhone from the vault", "removed"),
            ("C08-12-offline", "The sync is offline", "offline"),
            ("C08-13-damaged", "The copy is damaged, or the sync failed", "damaged or error"),
        ] {
            t.blocked(id, title, "No fixture sets the sync state \(state); PreviewVaultService always reports ok.")
        }
        t.blocked(
            "C08-14-team-devices-error", "Team devices: the relay did not answer",
            "PreviewVaultService.devices never fails.")
    }

    func testC09VaultThroughTheMac() {
        let t = tour("C09", "J9", Tour.noVault + ["-ApassyJoinLink", Self.nodeLink])
        guard finishJoin(t) else {
            return t.blocked("C09-01-devices", "A vault through the Mac", "The join of the fixture link did not end.")
        }
        guard openSettings(t), open(t, "Devices") else { return }
        t.captureAll("C09-01-devices", "Devices, vault through the Mac over Tailscale (after a fixture join)", pages: 4)
        t.blocked(
            "C09-02-mac-silent", "Turn on Tailscale on this iPhone to reach the Mac",
            "Needs a node that does not answer (setQuestionsNode with unreachable: true). No launch argument sets it.")
        t.blocked(
            "C09-03-dial", "Reaches your Mac through Apassy Connect, Mac is offline, Not on Connect",
            "Needs the dial state of the core (setConnectDial). No launch argument sets it.")
    }

    func testC10AnotherVaultOnTheOwnServer() {
        let t = tour("C10", "J9", Tour.vault + ["-ApassyPreviewDecisions", "locked"])
        t.settle(4)
        guard openSettings(t), open(t, "Devices") else { return }
        t.captureAll("C10-01-questions-of-vaults", "Devices, the questions of several vaults", pages: 4)
        t.back()
        guard open(t, "General", above: true) else { return }
        openPicker(t, "Vault")
        t.capture("C10-02-vault-menu", "General, the menu of the vaults")
        choose(t, "Family")
        t.settle(2)
        t.capture("C10-03-other-vault-locked", "The other vault is selected and locked", state: "locked")
        enter(t)
        t.settle(3)
        guard openSettings(t), open(t, "Devices") else { return }
        t.captureAll("C10-04-own-server", "Devices, vault on the owner's own server", pages: 4)
        t.blocked(
            "C10-05-relay-ended", "Questions: Ended",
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
        t.app.stepDown(to: t.app.anything(containing: "Questions"), steps: 3)
        t.capture("C13-01-status", "The sync state on the Settings root")
        guard open(t, "Devices") else { return }
        t.capture("C13-02-devices", "Devices, vault in iCloud Drive")
        t.tap("Sync now")
        t.capture("C13-03-synced", "After Sync now", state: "success")
        t.tap("Select the iCloud file again")
        t.settle(3)
        t.capture("C13-04-file-picker", "The file picker of iOS")
        t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        t.tap("Open Requests")
        t.settle(1)
        t.capture("C13-05-requests", "Open Requests goes to the Requests tab")
        t.blocked(
            "C13-06-problem", "A sync problem above the library, and its way into Settings",
            "The row shows for offline, needs_passphrase, removed, damaged, stale_copy, forked_copy and error. No fixture sets one.")
        t.blocked(
            "C13-07-requests-switch", "The Requests switch of this iPhone: off, asking, waiting, on, removed, move",
            "PreviewVaultService does not conform to ConnectRequestsCalling, so the rows never show.")
        t.blocked(
            "C13-08-mac-on-wifi", "A Mac on Wi-Fi: connected, not reachable, Retry",
            "Needs a paired companion: a Mac that answers with the pinned certificate. Macs make no new Wi-Fi codes (ADR 0028).")
    }

    func testC14SaveToICloudDrive() {
        let t = tour("C14", "J9", Tour.design)
        t.settle(3)
        guard openSettings(t), open(t, "Devices") else { return }
        t.capture("C14-01-only-here", "Devices, vault that is only on this iPhone", both: true)
        t.tap(t.app.buttons["devices.saveToICloud"], "Save to iCloud Drive")
        t.settle(1)
        t.capture("C14-02-ask", "Save to iCloud Drive?", both: true, audit: true)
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
        t.capture("C14-06-devices-after", "Devices after the save")
    }

    // MARK: C15, C16 Add Device and the watch

    func testC15AddDevice() {
        let t = tour("C15", "J9", Tour.vault)
        guard openSettings(t), open(t, "Devices") else { return }
        t.capture("C15-01-devices", "Devices, the list with Add Device")
        t.tap(t.app.buttons["devices.add"], "Add Device")
        t.wait(t.app.buttons["addDevice.connect.iphone"], 5)
        t.capture("C15-02-add-device-connect", "Add Device, Apassy Connect", both: true, audit: true)
        t.tap(t.app.segmentedControls.buttons["Self-hosted"], "Self-hosted", scrolls: false)
        t.capture("C15-03-add-device-self-hosted", "Add Device, Self-hosted", both: true)
        if t.tap(t.app.buttons["devices.connect"], "This iPhone") {
            t.settle(1)
            t.capture("C15-04-connect-this-iphone", "Connect this iPhone (the requests tour has the rest)")
            t.tap(t.app.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        }
        t.tap(t.app.segmentedControls.buttons["Apassy Connect"], "Apassy Connect", scrolls: false)
        t.tap(t.app.buttons["addDevice.connect.iphone"], "This iPhone")
        t.settle(1)
        t.capture("C15-05-join-connect", "Join Apassy Connect, from Add Device")
    }

    func testC16AppleWatch() {
        let t = tour("C16", "J9", Tour.vault)
        guard openSettings(t), open(t, "Devices") else { return }
        t.settle(2)
        t.capture("C16-01-watch-row", "Devices, the row of the Apple Watch")

        let page = tour("C16", "J9", Tour.vault + ["-ApassyOpen", "settings:addAppleWatch"])
        page.wait(page.app.navigationBars["Add Apple Watch"], 30)
        page.settle(1)
        page.capture("C16-02-add-apple-watch", "Add Apple Watch without a paired watch (opened by a route)", state: "error", both: true, audit: true)
        for (id, title) in [
            ("C16-03-entry", "Add Device, Self-hosted, with the Apple Watch row"),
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
        enter(t)
        t.settle(2)
        guard openSettings(t), openConnect(t) else { return }
        t.settle(1)
        t.capture("C18-04-account", "Apassy Connect, joined", both: true, audit: true)
        t.tap(t.app.buttons["connect.devices"], "Devices")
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

    // MARK: C19, C20 Advanced and the demo

    func testC19VersionAndLicenses() {
        let t = tour("C19", "J10", Tour.vault)
        guard openSettings(t), open(t, "Advanced") else { return }
        t.capture("C19-01-version", "Advanced, with the version")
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
        guard openSettings(t), open(t, "Advanced") else { return }
        t.tap(t.app.buttons["settings.tryDemo"], "Try the Demo")
        guard t.wait(t.app.buttons["demo.leave"].firstMatch, 20) else {
            return t.capture("C20-01-demo", "The demo did not open", state: "error")
        }
        t.settle(1)
        t.capture("C20-01-demo", "The demo, opened from Settings")
        guard openSettings(t) else { return }
        t.capture("C20-02-root", "Settings of the demo")
        if open(t, "General") {
            flip(t, t.app.switches["Request Notifications"], "Request Notifications")
            t.capture("C20-03-not-available", "Not available in the demo", state: "error")
            t.captureAll("C20-04-general", "General of the demo", pages: 4)
            t.back()
        }
        if open(t, "Security") {
            t.capture("C20-05-security", "Security of the demo")
            t.back()
        }
        if open(t, "Devices") {
            flip(t, t.app.switches["devices.demoWatch"], "Apple Watch")
            t.captureAll("C20-06-devices", "Devices of the demo, with the sample switch of the watch", pages: 3)
            t.back()
        }
        if open(t, "Advanced") { t.capture("C20-07-advanced", "Advanced of the demo") }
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
            ("C21-04-general-no-vault", "General without a vault, with Add a vault"),
            ("C21-05-security-no-vault", "Security without a vault"),
        ] {
            locked.blocked(
                id, title,
                "Only a companion that is paired with a Mac on Wi-Fi opens Settings without a vault. The pairing needs a Mac that answers with the pinned certificate; no fixture pairs one.")
        }
    }
}
