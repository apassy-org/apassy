import XCTest

/// What the two suites of the flows V share: `TourVault` has the library, the vault picker, folders, and
/// Search (V01 to V17), and `TourVaultItems` the screen of each type of item (V18 to V34). Two suites,
/// because one job of the runner has no time for all of them.
///
/// A hold, a swipe, and a pull count as a tap (`Tour.gesture`). Face ID is off in the Simulator unless a
/// flow turns it on: without it the app asks for the passphrase.
@MainActor
class TourVaultSteps: XCTestCase {
    static let twoVaults = Tour.vault + ["-ApassyPreviewDecisions", "locked"]

    override func setUp() async throws { Tour.faceID(enrolled: false) }
    override func tearDown() async throws { Tour.faceID(enrolled: false) }

    static let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    func start(
        _ flow: String, _ arguments: [String] = Tour.vault, job: String = "J2", faceID: Bool = false,
        size: Tour.TextSize = .standard
    ) -> Tour {
        if faceID { Tour.faceID(enrolled: true) }
        let t = Tour(self, flow: flow, job: job, arguments, textSize: size)
        t.wait(t.app.buttons["vault.selector"], 30)
        t.settle()
        return t
    }

    /// Studio and Personal open, Family locked. The second vault opens just after the launch, and the
    /// rows read their short values at their end after they show.
    func startDesign(_ flow: String, job: String = "J2", size: Tour.TextSize = .standard) -> Tour {
        let t = start(flow, Tour.design, job: job, size: size)
        t.wait(t.app.navigationBars["All unlocked"], 20)
        t.settle(1.5)
        return t
    }

    /// Open an item from a row that is on the screen, or a few steps down.
    func open(_ t: Tour, _ row: XCUIElement, _ name: String) -> Bool {
        guard t.tap(row, name), t.wait(t.app.navigationBars["Item details"], 10) else { return false }
        t.settle()
        return true
    }

    /// Open an item of the design data, wherever its row is in the list.
    func openItem(_ t: Tour, _ title: String) -> Bool {
        return open(t, t.app.row(title), title)
    }

    func openPicker(_ t: Tour) {
        t.tap(t.app.buttons["vault.selector"], "Vault name", scrolls: false)
        t.wait(t.app.navigationBars["Vaults"], 5)
        t.settle(0.5)
    }

    /// The Simulator can lose the end of a touch, so a second tap is in the count when it was needed.
    func searchTab(_ t: Tour) -> Bool {
        let field = t.app.librarySearchField
        for _ in 0..<2 {
            t.tap(t.app.tabBars.buttons["Search"], "Search", scrolls: false)
            if t.wait(field, 5) {
                t.settle(0.5)
                return true
            }
        }
        return false
    }

    /// A toggle row can hold the control as a switch of its own; only that one takes the tap.
    func tapSwitch(_ t: Tour, _ name: String) {
        let row = t.app.switches[name].firstMatch
        t.wait(row, 5)
        let control = row.switches.firstMatch
        t.tap(control.exists ? control : row, name)
    }

    /// The first Face ID of an app asks iOS for permission, once for each Simulator.
    func allowFaceID(_ t: Tour, flow: String) {
        let alert = Self.springboard.alerts.firstMatch
        guard alert.waitForExistence(timeout: 1.5) else { return }
        t.capture("\(flow)-90-face-id-permission", "iOS asks once for the use of Face ID", state: "confirm")
        for name in ["Allow", "OK", "Continue"] where alert.buttons[name].exists {
            alert.buttons[name].tap()
            return
        }
    }

    /// Face ID, then the picture at once: the note "Copied" shows for under two seconds. Without Face ID
    /// in the Simulator the passphrase prompt comes; a second picture then takes the place of the first.
    func confirm(_ t: Tour, _ id: String, _ title: String, flow: String) {
        allowFaceID(t, flow: flow)
        t.faceIDMatches()
        t.capture(id, title, state: "success")
        if t.app.secureTextFields["Passphrase"].exists {
            typePassphrase(t)
            t.capture(id, title, state: "success")
        }
    }

    func typePassphrase(_ t: Tour) {
        t.type(PreviewVaultID.passphrase + "\n", into: t.app.secureTextFields["Passphrase"], "Passphrase")
        t.settle(0.5)
    }

    /// Hold an element until its menu shows.
    func hold(_ t: Tour, _ element: XCUIElement, shows item: XCUIElement) -> Bool {
        reach(t, element)
        for _ in 0..<2 where t.app.canTap(element) {
            element.press(forDuration: 1.2)
            if t.wait(item, 4) {
                t.gesture("Hold")
                return true
            }
        }
        // No menu: record the miss with a picture, and tap nothing that comes late.
        return t.tap(t.app.otherElements["tour.menu"], "the menu after a hold", wait: 0.5, scrolls: false)
    }

    /// A slow swipe over a part of a row. A longer one runs the first action at once.
    func swipe(_ t: Tour, _ row: XCUIElement, from start: CGFloat? = nil, by distance: CGFloat) {
        guard t.wait(row, 5), t.app.canTap(row) else { return }
        let from = row.coordinate(withNormalizedOffset: CGVector(dx: start ?? (distance > 0 ? 0.2 : 0.8), dy: 0.5))
        from.press(
            forDuration: 0.05, thenDragTo: from.withOffset(CGVector(dx: distance, dy: 0)), withVelocity: .slow,
            thenHoldForDuration: 0.1)
        t.gesture("Swipe")
    }

    /// A tap at the left edge, below the bar, closes a menu and nothing else.
    func dismissMenu(_ t: Tour) {
        t.app.coordinate(withNormalizedOffset: CGVector(dx: 0.02, dy: 0.13)).tap()
        t.settle(1)
    }

    /// Scroll down until an element is clear of the tab bar. A row below the glass of the bar counts as
    /// hittable, but the bar takes its tap.
    func reach(_ t: Tour, _ element: XCUIElement) {
        let app = t.app
        let from = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.7))
        let to = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.4))
        var last = CGRect.null
        for _ in 0..<8 {
            if element.exists {
                let place = element.frame
                if place == last || (app.canTap(element) && place.midY < app.frame.height * 0.82) { return }
                last = place
            }
            from.press(forDuration: 0.05, thenDragTo: to, withVelocity: .default, thenHoldForDuration: 0.1)
        }
    }

    /// Scroll back up after the pictures of a long screen.
    func back(to element: XCUIElement, in t: Tour) {
        for _ in 0..<6 where !t.app.canTap(element) { t.app.swipeDown() }
        t.settle(0.5)
    }
}

@MainActor
final class TourVault: TourVaultSteps {
    // MARK: - The library

    func testV01Library() {
        let t = start("V01")
        let app = t.app
        t.capture("V01-01-library", "Library after the unlock", both: true, audit: true)
        t.tap(app.buttons["library.type"], "Type")
        t.capture("V01-02-type-menu", "Type filter, open")
        t.tap(app.buttons["Logins"], "Logins", scrolls: false)
        t.capture("V01-03-logins", "Library with logins only")
        t.tap(app.buttons["library.type"], "Type")
        t.tap(app.buttons["Notes"], "Notes", scrolls: false)
        t.capture("V01-04-no-match", "No item of this type", state: "empty", audit: true)
        t.tap("Show all items", scrolls: false)
        if t.tap(app.buttons["library.tag"], "Tag", scrolls: false) {
            t.capture("V01-05-tag-menu", "Tag filter, open")
            t.tap(app.buttons["work"], "work", scrolls: false)
            t.capture("V01-06-tag-work", "Library with one tag")
            t.tap(app.buttons["library.type"], "Type")
            t.tap(app.buttons["Logins"], "Logins", scrolls: false)
            t.tap(app.buttons["library.type"], "Type")
            t.tap(app.buttons["All types"], "All types", scrolls: false)
            t.capture("V01-07-tag-stays", "All types chosen while a tag narrows the list")
            t.tap(app.buttons["library.tag"], "Tag", scrolls: false)
            t.tap(app.buttons["All tags"], "All tags", scrolls: false)
        }
        t.tap(app.buttons["library.sort"], "Sort by")
        t.capture("V01-08-sort-menu", "Order, open")
        t.tap(app.buttons["Name"], "Name", scrolls: false)
        t.captureAll("V01-09-by-name", "Library by name, the whole list", pages: 3)
    }

    func testV01LibraryLargestText() {
        let t = start("V01", size: .largest)
        t.captureAll("V01-01-library", "Library after the unlock", audit: true, pages: 4)
    }

    func testV02ViewOptions() {
        let t = start("V02")
        let app = t.app
        t.tap(app.buttons["library.options"], "View options")
        t.wait(app.navigationBars["View options"], 5)
        t.capture("V02-01-options", "View options", both: true, audit: true)
        tapSwitch(t, "Show folders")
        t.capture("V02-02-folders-off", "View options without folders")
        t.tap("Done", scrolls: false)
        t.captureAll("V02-03-no-folders", "Library without folder rows", pages: 2)
        t.tap(app.buttons["library.options"], "View options")
        tapSwitch(t, "Show folders")
        t.tap(app.row("Expand in list"), "Expand in list")
        t.capture("V02-04-expand-chosen", "View options, folders expand in the list")
        t.tap("Done", scrolls: false)
        t.wait(app.row("Acme, Folder"), 5)
        t.capture("V02-05-collapsed", "Folders collapsed in the list")
        t.tap(app.row("Acme, Folder"), "Acme")
        t.capture("V02-06-expanded", "A folder expanded in the list")
        if hold(t, app.row("Acme, Folder"), shows: app.buttons["Open Folder"]) {
            t.capture("V02-07-expanded-menu", "Hold on a folder that expands: its menu")
            t.tap(app.buttons["Open Folder"], "Open Folder", scrolls: false)
            t.capture("V02-08-opened", "The folder, opened from its menu")
        }
    }

    // MARK: - Key paths

    /// Row, Copy, Face ID.
    func testV03CopyPasswordFromLibrary() {
        let t = start("V03", faceID: true)
        let app = t.app
        t.capture("V03-01-library", "Unlocked launch, before the first tap")
        guard open(t, app.row("GitHub, "), "GitHub") else { return }
        t.capture("V03-02-item", "The login, secrets hidden")
        guard t.tap(app.buttons["Copy the password"], "Copy the password") else { return }
        confirm(t, "V03-03-copied", "Password copied after Face ID", flow: "V03")
    }

    func testV04CopyCodeFromLibrary() {
        let t = start("V04", faceID: true)
        let app = t.app
        t.capture("V04-01-library", "Unlocked launch, before the first tap")
        guard open(t, app.row("GitHub, "), "GitHub") else { return }
        guard t.tap(app.buttons["Copy the one-time password"], "Copy the one-time password") else { return }
        confirm(t, "V04-02-copied", "One-time code copied after Face ID", flow: "V04")
        guard t.tap(app.buttons["Show the one-time password"], "Show the one-time password") else { return }
        confirm(t, "V04-03-shown", "One-time code shown with its countdown", flow: "V04")
    }

    /// The path by typing: the tab, the field, the result, Copy, Face ID.
    func testV05CopyPasswordFromSearch() {
        let t = start("V05", faceID: true)
        let app = t.app
        guard searchTab(t) else { return }
        t.capture("V05-01-search", "Search, before a word")
        guard t.type("git", into: app.librarySearchField, "Search field") else { return }
        t.wait(app.row("GitHub, "), 5)
        t.capture("V05-02-results", "Results for three letters, with the keyboard")
        guard open(t, app.row("GitHub, "), "GitHub") else { return }
        guard t.tap(app.buttons["Copy the password"], "Copy the password") else { return }
        confirm(t, "V05-03-copied", "Password copied from a search", flow: "V05")
        t.back()
        t.capture("V05-04-back", "Back in Search: the words stay")
    }

    /// Without typing: a recent item, then its code.
    func testV06CopyCodeFromSearch() {
        let t = start("V06", faceID: true)
        let app = t.app
        guard searchTab(t) else { return }
        guard open(t, app.row("GitHub, "), "GitHub, recently used") else { return }
        t.capture("V06-01-item", "A recently used login, opened from Search")
        guard t.tap(app.buttons["Copy the one-time password"], "Copy the one-time password") else { return }
        confirm(t, "V06-02-copied", "One-time code copied from a recent item", flow: "V06")
    }

    // MARK: - Actions on the rows

    func testV07RowActionsOfALogin() {
        let t = start("V07", faceID: true)
        let app = t.app
        let row = app.row("GitHub, ")
        if hold(t, row, shows: app.buttons["Copy password"]) {
            t.capture("V07-01-menu", "Hold on a login: its menu")
            if t.tap(app.buttons["Copy password"], "Copy password", scrolls: false) {
                confirm(t, "V07-02-menu-copied", "Password copied from the menu (one hold, one tap)", flow: "V07")
            }
        }
        swipe(t, row, by: 170)
        t.capture("V07-03-swipe-right", "Swipe right on a login: two copies")
        t.tap(app.buttons["Copy username"], "Copy username", scrolls: false)
        t.capture("V07-04-username-copied", "Username copied after a swipe", state: "success")
        swipe(t, row, from: 0.08, by: app.frame.width * 0.85)
        confirm(t, "V07-05-full-swipe", "Full swipe right: the password, no tap", flow: "V07")
        swipe(t, row, by: -170)
        t.capture("V07-06-swipe-left", "Swipe left on a login: Archive and Favorite")
        if t.tap(app.buttons["Favorite"], "Favorite", scrolls: false) {
            t.capture("V07-07-favorite", "A favorite in the list", state: "success")
            if hold(t, row, shows: app.buttons["Remove from favorites"]) {
                t.capture("V07-08-favorite-menu", "Hold on a favorite: its menu")
                // The favorites stay on the Simulator between launches.
                t.tap(app.buttons["Remove from favorites"], "Remove from favorites", scrolls: false)
            }
        }
        swipe(t, row, by: -170)
        if t.tap(app.buttons["Archive"], "Archive", scrolls: false) {
            t.capture("V07-09-archived", "The list after Archive, with its message", state: "success")
        }
    }

    func testV08RowMenusOfOtherTypes() {
        let t = start("V08")
        let app = t.app
        let menus: [(id: String, row: String, title: String, proof: String)] = [
            ("V08-01-menu-folder", "Acme, Folder", "a folder", "Delete Folder"),
            ("V08-02-menu-ssh", "Deploy key", "an SSH key", "Copy private key"),
            ("V08-03-menu-api-key", "OpenAI", "an API key", "Copy token"),
            ("V08-04-menu-database", "Production Postgres", "a database", "Copy password"),
            ("V08-05-menu-custom", "Wi-Fi at home", "a custom item", "Copy secret"),
        ]
        for menu in menus where hold(t, app.row(menu.row), shows: app.buttons[menu.proof]) {
            t.capture(menu.id, "Hold on \(menu.title): its menu")
            dismissMenu(t)
        }
        let folder = app.row("Acme, Folder")
        back(to: folder, in: t)
        swipe(t, folder, by: -170)
        t.capture("V08-06-swipe-folder", "Swipe left on a folder: Delete and Rename")
    }

    func testV09LibraryOfTwoVaults() {
        let t = startDesign("V09")
        let app = t.app
        t.captureAll("V09-01-library", "Library of two vaults with every type", both: true, audit: true, pages: 4)
        back(to: app.row("Travel card"), in: t)
        if hold(t, app.row("Travel card"), shows: app.buttons["Copy secret"]) {
            t.capture("V09-02-menu-card", "Hold on a payment card: its menu")
            dismissMenu(t)
        }
        if hold(t, app.row("Travel insurance"), shows: app.buttons["Who has access"]) {
            t.capture("V09-03-menu-file", "Hold on a file: no copy")
            dismissMenu(t)
        }
    }

    // MARK: - Search and refresh in the list

    func testV10SearchInTheList() {
        let t = start("V10")
        let app = t.app
        app.pullDown(by: 110)
        t.gesture("Pull")
        t.capture("V10-01-field", "A short pull shows the search field")
        guard t.type("stripe", into: app.librarySearchField, "Search field") else { return }
        t.capture("V10-02-results", "Search in the list", audit: true)
        t.tap(app.buttons["library.search.clear"], "Clear search", scrolls: false)
        app.librarySearchField.typeText("zzzz")
        t.settle()
        t.capture("V10-03-no-result", "Nothing has these words", state: "empty")
        t.tap(app.buttons["library.search.done"], "Done", scrolls: false)
        t.capture("V10-04-done", "Done ends the search")
        t.tap(app.navigationBars.buttons["Refresh"], "Refresh", scrolls: false)
        t.capture("V10-05-refreshed", "After Refresh in the bar")
    }

    /// The design data holds the refresh for 75 seconds, and XCTest waits for most of them.
    func testV11PullToRefresh() {
        let t = startDesign("V11")
        t.app.pullDown(by: 420)
        t.gesture("Pull")
        t.capture("V11-01-refreshing", "A long pull refreshes", state: "loading")
    }

    // MARK: - The vaults

    func testV12VaultPicker() {
        let t = start("V12", Self.twoVaults)
        let app = t.app
        let family = PreviewVaultID.family
        openPicker(t)
        t.wait(app.buttons["vault.unlock.\(family)"], 10)
        t.capture("V12-01-picker", "Vaults: one open, one locked", both: true, audit: true)
        guard t.tap(app.buttons["vault.unlock.\(family)"], "Unlock Family") else { return }
        let field = app.secureTextFields["Passphrase"]
        t.wait(field, 5)
        t.capture("V12-02-passphrase", "The passphrase of one more vault", state: "locked")
        t.type("wrong passphrase\n", into: field, "Passphrase")
        t.wait(app.anything(containing: "The passphrase does not open this vault."), 8)
        t.capture("V12-03-wrong", "A wrong passphrase", state: "error")
        guard t.type(PreviewVaultID.passphrase + "\n", into: field, "Passphrase") else { return }
        t.wait(app.buttons["vault.lock.\(family)"], 10)
        t.settle()
        t.capture("V12-04-both-open", "Vaults: both open", state: "success")
        t.tap(app.buttons["vault.select.\(family)"], "Family")
        t.wait(app.navigationBars["Family"], 5)
        t.capture("V12-05-family", "Library filtered to one vault")
        openPicker(t)
        t.capture("V12-06-picker-filtered", "Vaults with one chosen")
        if t.tap(app.buttons["vault.access"], "Who has access") {
            t.wait(app.navigationBars["Who has access"], 5)
            t.capture("V12-10-who-has-access", "Who has access, from the vaults", audit: true)
            t.tap(app.navigationBars["Who has access"].buttons["Close"], "Close", scrolls: false)
        }
        t.tap(app.buttons["vault.select.all"], "All unlocked")
        t.wait(app.navigationBars["All unlocked"], 5)
        t.capture("V12-07-all", "Library of all unlocked vaults")
        openPicker(t)
        if t.tap(app.buttons["vault.access"], "Who has access") {
            t.capture("V12-11-access-choice", "Who has access with several vaults: choice of the vault")
            t.tap(app.navigationBars["Who has access"].buttons["Cancel"], "Cancel", scrolls: false)
        }
        t.tap(app.buttons["vault.lock.\(family)"], "Lock Family")
        t.wait(app.buttons["vault.unlock.\(family)"], 10)
        t.capture("V12-08-family-locked", "Family locked again, no question asked", state: "success")
        t.tap(app.buttons["vault.lockAll"], "Lock now")
        t.wait(field, 10)
        t.capture("V12-09-locked", "Everything locked", state: "locked")
    }

    func testV12VaultPickerLargestText() {
        let t = start("V12", Self.twoVaults, size: .largest)
        openPicker(t)
        t.wait(t.app.buttons["vault.select.\(PreviewVaultID.family)"], 10)
        t.captureAll("V12-01-picker", "Vaults: one open, one locked", pages: 3)
    }

    /// A new vault has no item. The way there is the first run of the app.
    func testV13EmptyVault() {
        let t = Tour(self, flow: "V13", job: "J2", Tour.noVault)
        let app = t.app
        guard t.tap("Create a vault", wait: 30) else { return }
        let first = app.secureTextFields["Passphrase, at least 12 characters"]
        t.tap(first, "Passphrase")
        t.closeStrongPasswordOffer(over: app.secureTextFields["Passphrase again"])
        guard t.type(PreviewVaultID.passphrase, into: first, "Passphrase"),
            t.type(PreviewVaultID.passphrase + "\n", into: app.secureTextFields["Passphrase again"], "Passphrase again")
        else { return }
        let selector = app.buttons["vault.selector"]
        for _ in 0..<5 where !selector.waitForExistence(timeout: 3) {
            for name in ["Not now", "Later"] where app.buttons[name].exists {
                t.tap(app.buttons[name], name, scrolls: false)
                break
            }
        }
        t.capture("V13-01-empty", "Library of a new vault", state: "empty", audit: true)
        guard searchTab(t) else { return }
        t.capture("V13-02-search-empty", "Search in a vault without items", state: "empty")
    }

    // MARK: - Folders and places

    func testV14Folder() {
        let t = start("V14", job: "J4")
        let app = t.app
        guard t.tap(app.row("Acme, Folder"), "Acme") else { return }
        t.wait(app.navigationBars["Acme"], 5)
        t.capture("V14-01-folder", "A folder: its subfolder and its items", both: true, audit: true)
        t.tap(app.navigationBars.buttons["More"], "More", scrolls: false)
        t.capture("V14-02-folder-menu", "The menu of the folder")
        dismissMenu(t)
        if hold(t, app.row("Deploy key"), shows: app.buttons["Remove from This Folder"]) {
            t.capture("V14-03-item-menu", "Hold on an item in a folder: its menu")
            dismissMenu(t)
        }
        app.pullDown(by: 110)
        t.gesture("Pull")
        if t.type("stripe", into: app.librarySearchField, "Search field") {
            t.capture("V14-04-search", "Search in a folder finds what is in its subfolder")
            t.tap(app.buttons["library.search.done"], "Done", scrolls: false)
        }
        t.tap(app.row("Billing"), "Billing")
        t.wait(app.navigationBars["Billing"], 5)
        t.capture("V14-05-subfolder", "A subfolder with production items")
    }

    func testV14FolderLargestText() {
        let t = start("V14", job: "J4", size: .largest)
        guard t.tap(t.app.row("Acme, Folder"), "Acme") else { return }
        t.wait(t.app.navigationBars["Acme"], 5)
        t.captureAll("V14-01-folder", "A folder: its subfolder and its items", pages: 3)
    }

    func testV14EmptyFolder() {
        let t = startDesign("V14", job: "J4")
        let research = t.app.button(containing: "Research", "Folder")
        guard t.tap(research, "Research") else { return }
        t.wait(t.app.navigationBars["Research"], 5)
        t.capture("V14-06-empty-folder", "A folder without items", state: "empty", audit: true)
        if t.tap(t.app.buttons["library.addItem"], "Add item") {
            t.capture("V14-07-add-item", "New Credential for the empty folder")
        }
    }

    func testV15FoldersAndTools() {
        let t = start("V15", job: "J4")
        let app = t.app
        guard t.tap(app.buttons["vault.tools"], "Folders and tools") else { return }
        t.wait(app.navigationBars["Folders and tools"], 5)
        t.captureAll("V15-01-tools", "Folders and tools", both: true, audit: true, pages: 2)
        back(to: app.row("All credentials"), in: t)
        t.tap(app.row("All credentials"), "All credentials")
        t.wait(app.navigationBars["All credentials"], 5)
        t.capture("V15-02-all", "All credentials")
        t.back()
        t.tap(app.row("Favorites"), "Favorites")
        t.capture("V15-03-no-favorites", "No favorites", state: "empty")
        t.back()
        t.tap(app.row("Archive"), "Archive")
        t.wait(app.row("Old Heroku"), 5)
        t.capture("V15-04-archive", "The archive")
        if hold(t, app.row("Old Heroku"), shows: app.buttons["Restore"]) {
            t.capture("V15-05-archive-menu", "Hold on an archived item: its menu")
            t.tap(app.buttons["Restore"], "Restore", scrolls: false)
            t.capture("V15-06-archive-empty", "The archive after Restore", state: "empty")
        }
    }

    func testV15FoldersAndToolsLargestText() {
        let t = start("V15", job: "J4", size: .largest)
        guard t.tap(t.app.buttons["vault.tools"], "Folders and tools") else { return }
        t.wait(t.app.navigationBars["Folders and tools"], 5)
        t.captureAll("V15-01-tools", "Folders and tools", audit: true, pages: 4)
    }

    // MARK: - The Search tab

    func testV16Search() {
        let t = start("V16")
        let app = t.app
        guard searchTab(t) else { return }
        t.captureAll("V16-01-landing", "Search before a word: added and used last", both: true, audit: true, pages: 2)
        let field = app.librarySearchField
        guard t.type("github", into: field, "Search field") else { return }
        t.capture("V16-02-results", "Results with their number", audit: true)
        t.tap(app.buttons["library.type"], "Type")
        t.tap(app.buttons["API keys"], "API keys", scrolls: false)
        t.capture("V16-03-hidden-by-type", "The type hides every result", state: "empty")
        t.tap("Show all items", scrolls: false)
        t.tap(app.buttons["library.search.clear"], "Clear search", scrolls: false)
        field.typeText("billing")
        t.settle()
        t.capture("V16-04-folder-result", "A word that finds a folder, its items, and a tag")
        t.tap(app.buttons["library.search.clear"], "Clear search", scrolls: false)
        field.typeText("heroku")
        t.settle()
        t.capture("V16-05-archived-result", "A result in the archive")
        t.tap(app.buttons["library.search.clear"], "Clear search", scrolls: false)
        field.typeText("zzzz")
        t.settle()
        t.capture("V16-06-no-result", "Nothing has these words", state: "empty")
        t.tap(app.buttons["library.search.done"], "Done", scrolls: false)
        t.capture("V16-07-done", "Done goes back to the start of Search")
    }

    func testV16SearchLargestText() {
        let t = start("V16", size: .largest)
        guard searchTab(t) else { return }
        t.captureAll("V16-01-landing", "Search before a word: added and used last", pages: 4)
        back(to: t.app.librarySearchField, in: t)
        guard t.type("github", into: t.app.librarySearchField, "Search field") else { return }
        t.capture("V16-02-results", "Results with their number")
    }

    /// The filter of the Vault tab does not reach Search.
    func testV17SearchScope() {
        let t = start("V17", Self.twoVaults)
        let app = t.app
        openPicker(t)
        guard t.tap(app.buttons["vault.unlock.\(PreviewVaultID.family)"], "Unlock Family", wait: 10),
            t.type(PreviewVaultID.passphrase + "\n", into: app.secureTextFields["Passphrase"], "Passphrase")
        else { return }
        t.wait(app.buttons["vault.lock.\(PreviewVaultID.family)"], 10)
        t.tap(app.buttons["vault.select.\(PreviewVaultID.personal)"], "Personal")
        t.capture("V17-01-filtered", "The Vault tab lists Personal only")
        guard searchTab(t), t.type("github", into: app.librarySearchField, "Search field") else { return }
        t.wait(app.row("GitHub, Family"), 5)
        t.capture("V17-02-both", "Search finds the same name in both vaults")
    }
}

/// The screen of each type of item.
@MainActor
final class TourVaultItems: TourVaultSteps {
    func testV18Login() {
        let t = start("V18", faceID: true)
        let app = t.app
        guard open(t, app.row("GitHub, "), "GitHub") else { return }
        t.captureAll("V18-01-login", "A login with a code, secrets hidden", both: true, audit: true, pages: 3)
        back(to: app.buttons["Show the password"], in: t)
        if t.tap(app.buttons["Show the password"], "Show the password") {
            confirm(t, "V18-02-revealed", "The password, shown", flow: "V18")
        }
        if hold(t, app.staticTexts["Password"], shows: app.buttons["Large type"]) {
            t.capture("V18-03-secret-menu", "Hold on the password: its menu")
            if t.tap(app.buttons["Large type"], "Large type", scrolls: false) {
                confirm(t, "V18-04-large-type", "The password in large type", flow: "V18")
                t.tap("Close", scrolls: false)
            }
        }
        if t.tap(app.buttons["Show the one-time password"], "Show the one-time password") {
            confirm(t, "V18-05-code", "The one-time code, shown", flow: "V18")
        }
        if hold(t, app.staticTexts["One-time password"], shows: app.buttons["Copy code"]) {
            t.capture("V18-06-code-menu", "Hold on the code: its menu")
            dismissMenu(t)
        }
        if t.tap(app.row("Username"), "Username") {
            t.capture("V18-07-username-copied", "A tap on the username copies it", state: "success")
        }
        if hold(t, app.row("Website"), shows: app.buttons["Open"]) {
            t.capture("V18-08-website-menu", "Hold on the website: its menu")
            dismissMenu(t)
        }
        t.blocked("V18-09-website-open", "The website in Safari", "It opens github.com in Safari: the tour uses no network.")
    }

    func testV18LoginLargestText() {
        let t = start("V18", size: .largest)
        guard open(t, t.app.row("GitHub, "), "GitHub") else { return }
        t.captureAll("V18-01-login", "A login with a code, secrets hidden", audit: true, pages: 6)
    }

    func testV19ItemMenusAndAgentAccess() {
        let t = start("V19")
        let app = t.app
        guard open(t, app.row("GitHub, "), "GitHub") else { return }
        if t.tap(app.row("Folders"), "Folders") {
            t.capture("V19-01-folders-menu", "Folders of the item: its menu")
            dismissMenu(t)
        }
        if t.tap(app.row("Agent access"), "Agent access") {
            reach(t, app.row("All agents"))
            t.capture("V19-02-agent-access", "Agent access, open", audit: true)
            if t.tap(app.row("Environment"), "Environment") {
                t.capture("V19-03-environment", "The environments to choose from")
                dismissMenu(t)
            }
            tapSwitch(t, "Always ask me")
            t.settle()
            t.capture("V19-04-always-ask-on", "“Always ask me” turned on", state: "success")
            tapSwitch(t, "Always ask me")
            t.capture("V19-09-always-ask-off-question", "Turning it off says what it changes", state: "confirm")
            t.tap(app.alerts.buttons["Turn off"], "Turn off", scrolls: false)
            t.wait(app.secureTextFields["Passphrase"], 6)
            t.capture("V19-05-always-ask-off", "Turning it off asks the owner first", state: "confirm")
            t.tap("Cancel", scrolls: false)
        }
        if t.tap(app.row("History"), "History") {
            t.captureAll("V19-06-history", "History, open", pages: 3)
        }
        t.tap(app.navigationBars.buttons["More"], "More", scrolls: false)
        t.capture("V19-07-more", "The other actions, behind More")
        if t.tap(app.buttons["Delete"], "Delete", scrolls: false) {
            t.capture("V19-08-delete", "Delete asks first", state: "confirm")
        }
    }

    /// No Face ID on this iPhone: each reveal and each copy asks for the passphrase.
    func testV20PassphraseInsteadOfFaceID() {
        let t = start("V20")
        let app = t.app
        guard open(t, app.row("GitHub, "), "GitHub"),
            t.tap(app.buttons["Show the password"], "Show the password")
        else { return }
        let field = app.secureTextFields["Passphrase"]
        t.wait(field, 6)
        t.capture("V20-01-prompt", "The passphrase before a reveal", state: "confirm", both: true, audit: true)
        t.type("wrong\n", into: field, "Passphrase")
        t.capture("V20-02-wrong", "A wrong passphrase", state: "error")
        t.type(PreviewVaultID.passphrase + "\n", into: field, "Passphrase")
        t.capture("V20-03-revealed", "The password, shown", state: "success")
        t.tap(app.buttons["Hide the password"], "Hide the password")
        t.tap(app.buttons["Copy the password"], "Copy the password")
        t.wait(field, 6)
        t.tap("Cancel", scrolls: false)
        t.capture("V20-04-cancelled", "After Cancel: nothing copied, nothing said")
    }

    func testV20FaceIDFails() {
        let t = start("V20", faceID: true)
        let app = t.app
        guard open(t, app.row("GitHub, "), "GitHub"),
            t.tap(app.buttons["Show the password"], "Show the password")
        else { return }
        allowFaceID(t, flow: "V20")
        t.capture("V20-05-face-id", "Face ID asks", state: "confirm")
        t.faceIDMatches(false)
        t.capture("V20-06-face-id-failed", "Face ID did not match", state: "error")
        let cancel = Self.springboard.buttons["Cancel"].firstMatch
        if cancel.waitForExistence(timeout: 4) {
            cancel.tap()
        } else {
            t.faceIDMatches(false)
        }
        t.wait(app.secureTextFields["Passphrase"], 6)
        t.capture("V20-07-fallback", "The passphrase after Face ID failed", state: "confirm")
    }

    func testV21APIKey() {
        let t = start("V21")
        let row = t.app.row("Stripe live key")
        guard open(t, row, "Stripe live key") else { return }
        t.captureAll("V21-01-api-key", "A production API key", both: true, audit: true, pages: 3)
        back(to: t.app.buttons["Show the token"], in: t)
        if t.tap(t.app.buttons["Show the token"], "Show the token") {
            typePassphrase(t)
            t.capture("V21-02-revealed", "The token, shown", state: "success")
        }
        if hold(t, t.app.staticTexts["Token"], shows: t.app.buttons["Copy variable"]) {
            t.capture("V21-03-token-menu", "Hold on the token: its menu with the variable")
        }
    }

    func testV22Database() {
        let t = start("V22")
        let row = t.app.row("Production Postgres")
        guard open(t, row, "Production Postgres") else { return }
        t.captureAll("V22-01-database", "A database with host and username", audit: true, pages: 3)
    }

    func testV22DatabaseWithSeveralSecrets() {
        let t = startDesign("V22")
        guard openItem(t, "Supabase · Analytics") else { return }
        t.captureAll("V22-02-several-secrets", "A database with three secrets", pages: 3)
    }

    func testV23SSHKey() {
        let t = startDesign("V23")
        let app = t.app
        guard openItem(t, "GitHub · Deploy bot") else { return }
        t.captureAll("V23-01-ssh-key", "An SSH key with its fingerprint", both: true, audit: true, pages: 2)
        back(to: app.buttons["Copy public key"], in: t)
        if t.tap(app.buttons["Copy public key"], "Copy public key") {
            t.capture("V23-02-public-copied", "Public key copied, no check", state: "success")
        }
        if t.tap(app.buttons["Show the private key"], "Show the private key") {
            typePassphrase(t)
            t.capture("V23-03-private-shown", "The private key, shown", state: "success")
        }
    }

    func testV23SSHKeyInSeveralLines() {
        let t = start("V23")
        let app = t.app
        guard open(t, app.row("Deploy key"), "Deploy key") else { return }
        t.capture("V23-04-unknown-type", "An SSH key whose public key has no known type")
        if t.tap(app.buttons["Show the private key"], "Show the private key") {
            typePassphrase(t)
            t.capture("V23-05-key-block", "A private key in several lines", state: "success")
        }
    }

    func testV24PaymentCard() {
        let t = startDesign("V24")
        let app = t.app
        guard openItem(t, "Travel card") else { return }
        t.captureAll("V24-01-card", "A payment card", both: true, audit: true, pages: 2)
        back(to: app.buttons["Show the card number"], in: t)
        if t.tap(app.buttons["Show the card number"], "Show the card number") {
            typePassphrase(t)
            t.capture("V24-02-number-shown", "The card number, shown", state: "success")
        }
        if t.tap(app.buttons["Show the security code"], "Show the security code") {
            typePassphrase(t)
            t.capture("V24-03-code-shown", "The security code needs a check of its own", state: "success")
        }
        if t.tap(app.buttons["Copy the expiry"], "Copy the expiry") {
            t.capture("V24-04-expiry-copied", "The expiry, copied without a check", state: "success")
        }
    }

    func testV24PaymentCardLargestText() {
        let t = startDesign("V24", size: .largest)
        guard openItem(t, "Travel card") else { return }
        t.captureAll("V24-01-card", "A payment card", pages: 5)
    }

    func testV25IdentityDocument() {
        let t = startDesign("V25")
        guard openItem(t, "Passport") else { return }
        t.captureAll("V25-01-passport", "A passport", both: true, audit: true, pages: 2)
        back(to: t.app.buttons["Show the passport number"], in: t)
        if t.tap(t.app.buttons["Show the passport number"], "Show the passport number") {
            typePassphrase(t)
            t.capture("V25-02-number-shown", "The passport number, shown", state: "success")
        }
    }

    func testV26SecureNote() {
        let t = startDesign("V26")
        let app = t.app
        guard openItem(t, "Home handover") else { return }
        t.capture("V26-01-note", "A secure note, hidden", both: true, audit: true)
        if t.tap(app.buttons["Show note"], "Show note") {
            typePassphrase(t)
            t.capture("V26-02-note-shown", "The note, shown", state: "success")
        }
        if t.tap(app.buttons["Copy note"], "Copy note") {
            t.wait(app.secureTextFields["Passphrase"], 6)
            t.capture("V26-03-copy-asks", "Copy asks again after the reveal", state: "confirm")
        }
    }

    func testV27File() {
        let t = startDesign("V27")
        let app = t.app
        guard openItem(t, "Travel insurance") else { return }
        t.captureAll("V27-01-file", "A stored PDF", both: true, audit: true, pages: 2)
        back(to: app.buttons["Preview the file"], in: t)
        if t.tap(app.buttons["Preview the file"], "Preview the file") {
            typePassphrase(t)
            t.capture("V27-02-unreadable", "The stored contents cannot be read", state: "error")
        }
        if t.tap(app.buttons["Export the file"], "Export the file") {
            t.settle(3)
            t.capture("V27-03-export", "Export: the choice of a folder")
        }
        let reason = "The File of the design data holds plain text, not Base64, so the app cannot decode it."
        t.blocked("V27-04-preview", "The preview of a PDF, a picture, or a text", reason)
        t.blocked("V27-05-exported", "A file exported to a folder", reason)
        t.blocked("V27-06-no-preview", "A file of a format without a preview", "No fixture has a file of another format than PDF.")
    }

    func testV28BankAccount() {
        let t = startDesign("V28")
        guard openItem(t, "Everyday account") else { return }
        t.capture("V28-01-bank", "A bank account", audit: true)
    }

    func testV28WiFi() {
        let t = startDesign("V28")
        guard openItem(t, "Guest network") else { return }
        t.capture("V28-02-wifi", "A Wi-Fi network")
    }

    func testV29CustomItem() {
        let t = start("V29")
        let row = t.app.row("Wi-Fi at home")
        guard open(t, row, "Wi-Fi at home") else { return }
        t.captureAll("V29-01-custom", "A custom item with notes and a tag", audit: true, pages: 2)
    }

    func testV30ArchivedItem() {
        let t = start("V30", job: "J4")
        let app = t.app
        guard t.tap(app.buttons["vault.tools"], "Folders and tools"), t.tap(app.row("Archive"), "Archive"),
            open(t, app.row("Old Heroku"), "Old Heroku")
        else { return }
        t.capture("V30-01-archived", "An archived API key", audit: true)
        t.tap(app.navigationBars.buttons["More"], "More", scrolls: false)
        t.capture("V30-02-more", "The actions on an archived item")
        dismissMenu(t)
        t.tap(app.buttons["item.restore"], "Restore", scrolls: false)
        t.capture("V30-03-restored", "The same screen after Restore", state: "success")
    }

    func testV31ConflictCopy() {
        let t = start("V31", job: "J4")
        let app = t.app
        guard open(t, app.row("GitHub (conflict copy"), "GitHub (conflict copy)") else { return }
        t.wait(app.buttons["item.compare"], 5)
        t.capture("V31-01-conflict", "A conflict copy and its banner", both: true, audit: true)
        if t.tap(app.buttons["item.compare"], "Compare in Duplicates") {
            t.capture("V31-03-compare", "The two versions in Duplicates")
            t.back()
        }
        if t.tap(app.row("Open “GitHub”"), "Open “GitHub”") {
            t.capture("V31-02-original", "The original, opened from the copy")
        }
    }

    /// Only the demo has a passkey.
    func testV32Passkey() {
        let t = start("V32", Tour.demo)
        let app = t.app
        guard open(t, app.row("Demo passkey"), "Demo passkey") else { return }
        t.captureAll("V32-01-passkey", "A login with a passkey and no password (demo)", audit: true, pages: 3)
        back(to: app.buttons["Delete login"], in: t)
        if t.tap(app.buttons["Delete login"], "Delete login") {
            t.capture("V32-02-delete", "The passkey cannot go alone", state: "confirm")
        }
        t.blocked(
            "V32-03-remove", "“Remove passkey” of a login that keeps its password",
            "No fixture has a login with a password and a passkey.")
    }

    func testV33ItemThatIsGone() {
        let t = Tour(self, flow: "V33", job: "J2", Tour.vault + ["-ApassyOpen", "item:999"])
        t.wait(t.app.staticTexts["This item is not in the vault"], 30)
        t.capture("V33-01-gone", "An item deleted elsewhere (opened by a launch route)", state: "error")
    }

    /// States of this area that no fixture gives.
    func testV34StatesWithoutAFixture() {
        let t = start("V34")
        let sync = "The preview vault always syncs with the state “ok”; no launch argument gives another state."
        t.blocked("V34-01-sync-offline", "Sync problem above the list: offline", sync)
        t.blocked("V34-02-sync-passphrase", "Sync problem above the list: a new passphrase", sync)
        t.blocked("V34-03-sync-critical", "Sync problem above the list: damaged, removed or an older copy", sync)
        t.blocked(
            "V34-04-moved-not-synced", "“Moved item not synced”",
            "It needs a move between vaults whose sync fails. The preview moves nothing.")
        t.blocked(
            "V34-05-item-error", "“Apassy cannot open this item”",
            "The preview never fails to read an item, except for one that is gone or a locked vault.")
        t.blocked(
            "V34-06-folder-gone", "“This folder is gone”",
            "It needs a second device. The app also takes the folder off the stack when its list changes.")
        t.blocked(
            "V34-07-vault-locked", "“This vault is locked” in place of an item",
            "The app takes the screens of a vault off the stack when the vault locks.")
        t.blocked(
            "V34-08-expiry", "“Expires soon” and “Expired” on a card or a document",
            "The card of the design data ends 09/2028, and the passport in June 2031.")
        t.blocked(
            "V34-09-alert", "The alert “Apassy could not finish”",
            "No action of this area fails in the preview without a second device that changes the item.")
    }
}
