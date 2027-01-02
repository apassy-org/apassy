import XCTest

/// The tour of saving, editing, generating, ordering, moving, and sharing items (J3, J4, J7). Reading
/// and using an item is in `TourVault`. Each method launches the app and stands alone.
@MainActor
final class TourItems: XCTestCase {
    private static let home = "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c"
    private static let second = "5a6b7c8d9e0f1a2b3c4d5e6f70819203"

    // MARK: I01–I09 New Credential

    func testI01NewLogin() {
        let t = Tour(self, flow: "I01", job: "J3", Tour.vault)
        guard t.newCredential() else { return t.capture("I01-01-type-choice", "New Credential did not open", state: "error") }
        t.capture("I01-01-type-choice", "New Credential: choice of the type", both: true, audit: true)
        t.pick("Login")
        t.capture("I01-02-login-empty", "New login, empty", both: true, audit: true)
        t.fill("Synthetic shop", "Name (required)")
        t.fill("owner@example.invalid", "Username")
        if t.press(t.app.buttons["Generate a password"].firstMatch, "Generate a password") {
            t.capture("I01-03-generator", "Password generator from the password field")
            t.tap("Use this password")
        }
        t.fill("https://shop.example.invalid", "https://example.com")
        t.capture("I01-04-login-filled", "New login, filled")
        t.press(t.anything("Optional details"), "Optional details")
        t.captureAll("I01-05-login-optional", "New login, optional details", pages: 3)
        t.tap("Save")
        t.capture("I01-06-saved", "The saved login with its toast", state: "success", both: true)
    }

    func testI02ValidationAndDiscard() {
        let t = Tour(self, flow: "I02", job: "J3", Tour.vault)
        guard t.newCredential() else { return }
        t.pick("Login")
        t.tap("Save")
        t.capture("I02-01-save-incomplete", "Save of an empty login", state: "error")
        t.fill("Synthetic draft", "Name (required)")
        t.tap("Cancel")
        t.capture("I02-02-discard-question", "Discard changes?", state: "confirm", audit: true)
        t.answer("Discard changes?", "Keep Editing")
        t.capture("I02-03-draft-kept", "The draft after Keep Editing")
        t.tap("Cancel")
        t.answer("Discard changes?", "Discard Changes")
        t.capture("I02-04-draft-discarded", "The library after Discard Changes")
    }

    func testI03PasteOneKey() {
        let t = Tour(self, flow: "I03", job: "J3", Tour.vault + ["-ApassyPasteDemo", "stripe"])
        guard t.newCredential() else { return }
        t.tap("Paste")
        t.settle(1)
        t.captureAll("I03-01-key-found", "Paste Credentials: one key found", both: true, audit: true, pages: 2)
        t.press(t.addButton, "Add")
        t.capture("I03-02-key-saved", "The pasted key after Add", state: "success")
    }

    func testI04PasteEnvFile() {
        let t = Tour(self, flow: "I04", job: "J3", Tour.vault + ["-ApassyPasteDemo", "env"])
        guard t.newCredential() else { return }
        t.tap("Paste")
        t.settle(1)
        t.captureAll("I04-01-env-found", "Paste Credentials: three credentials found", pages: 3)
        t.press(t.anything("Add GitHub token"), "Add GitHub token (off)")
        t.capture("I04-02-env-one-off", "One of three credentials is not chosen")
        t.tap("Cancel")
        t.capture("I04-03-env-discard-question", "Discard of the paste", state: "confirm")
        t.answer("Discard changes?", "Keep Editing")
        t.press(t.addButton, "Add 2")
        t.capture("I04-04-env-saved", "The library after Add of two credentials", state: "success")
    }

    func testI05PasteByHandAndScan() {
        let t = Tour(self, flow: "I05", job: "J3", Tour.vault)
        guard t.newCredential() else { return }
        t.tap("Paste")
        t.captureAll("I05-01-paste-empty", "Paste Credentials, empty", state: "empty", audit: true, pages: 2)
        t.press(t.app.buttons["Scan QR code"].firstMatch, "Scan QR code")
        t.settle(1)
        t.capture("I05-02-scanner", "Scanner for a QR code without a camera", state: "error")
        let scanner = t.app.navigationBars["Scan a QR code"]
        if scanner.exists { t.tap(scanner.buttons.firstMatch, "Close") }
        t.fill("synthetic-token-000000000000", "Paste a credential")
        t.settle(1.5)
        t.capture("I05-03-text-found", "Typed text with its found credential")
        t.blocked(
            "I05-04-camera", "Camera for a QR code", "The Simulator has no camera: VisionKit's scanner is not available.")
        t.blocked(
            "I05-05-nothing-found", "Nothing recognised in the paste",
            "The preview vault returns one credential for every non-empty text, so the text of NewCredentialModel.nothingFound does not show.")
    }

    func testI06CardAndBank() {
        let t = Tour(self, flow: "I06", job: "J3", Tour.vault)
        guard t.newCredential(), t.pick("Payment card") else { return }
        t.capture("I06-01-card-empty", "New payment card, empty", audit: true)
        t.fill("Synthetic card", "Name (required)")
        t.fill("123", "Card number")
        t.fill("1399", "Expiry (MM/YY)", or: "Expiry")
        t.fill("Synthetic Owner", "Cardholder")
        t.capture("I06-02-card-errors", "Payment card with values that are not valid", state: "error")
        t.tap("Save")
        t.capture("I06-03-card-save-refused", "Save of a card that is not valid", state: "error")
        t.cancelDraft()
        guard t.newCredential(), t.pick("Bank account") else { return }
        t.fill("Synthetic bank", "Name (required)")
        t.fill("GB00SYNTHETIC0000000000", "Account number or IBAN")
        t.fill("Example Bank", "Bank")
        t.fill("EUR", "Currency")
        t.fill("Synthetic Owner", "Account holder")
        t.captureAll("I06-04-bank-filled", "New bank account, filled", pages: 3)
        t.tap("Save")
        t.capture("I06-05-bank-saved", "The saved bank account", state: "success")
    }

    func testI07NoteFileAndIdentity() {
        let t = Tour(self, flow: "I07", job: "J3", Tour.vault)
        guard t.newCredential(), t.pick("Secure note") else { return }
        t.fill("Synthetic note", "Name (required)")
        t.fill("Synthetic protected text", "Note")
        t.capture("I07-01-note-filled", "New secure note, filled")
        t.tap("Save")
        t.capture("I07-02-note-saved", "The saved note", state: "success")
        t.back()
        guard t.newCredential(), t.pick("File") else { return }
        t.capture("I07-03-file-empty", "New file, no file chosen", state: "empty")
        t.press(t.app.buttons["Choose a file"].firstMatch, "Choose a file")
        t.settle(3)
        t.capture("I07-04-file-picker", "Files of iOS")
        t.blocked(
            "I07-05-file-chosen", "New file with a chosen file, and the 2 MB error",
            "The Simulator has no file in Files, and no launch argument gives the form a file.")
    }

    func testI08IdentityAndWiFi() {
        let t = Tour(self, flow: "I08", job: "J3", Tour.vault)
        guard t.newCredential(), t.pick("Identity document") else { return }
        t.capture("I08-01-identity-empty", "New identity document, empty")
        t.fill("Synthetic passport", "Name (required)")
        if t.press(t.app.button(containing: "Document type"), "Document type") {
            t.capture("I08-02-identity-types", "Choice of the document type")
            t.tap(t.app.buttons["Passport"].firstMatch, "Passport", scrolls: false)
        }
        t.fill("X0000000", "Passport number", or: "Document number")
        t.fill("2031", "Date of birth (YYYY-MM-DD)", or: "Date of birth")
        t.fill("Exampleland", "Issuing country")
        t.captureAll("I08-03-identity-filled", "Identity document with a date that is not valid", state: "error", pages: 3)
        t.cancelDraft()
        guard t.newCredential(), t.pick("Wi-Fi") else { return }
        t.fill("Synthetic guest network", "Name (required)")
        t.fill("Synthetic-guest", "Network name")
        t.fill("synthetic password", "Password")
        t.captureAll("I08-04-wifi-filled", "New Wi-Fi network, filled", pages: 2)
        t.tap("Save")
        t.capture("I08-05-wifi-saved", "The saved Wi-Fi network", state: "success")
    }

    func testI09DeveloperTypes() {
        let t = Tour(self, flow: "I09", job: "J3", Tour.vault)
        for (number, type, name) in [
            ("01", "API key", "api-key"), ("02", "SSH key", "ssh-key"), ("03", "Database", "database"),
        ] {
            guard t.newCredential() else { return }
            if t.pick(type) { t.captureAll("I09-\(number)-\(name)-empty", "New \(type), empty", pages: 2) }
            t.cancelDraft()
        }
        guard t.newCredential(), t.pick("Other") else { return }
        t.fill("Synthetic setting", "Name (required)")
        t.fill("synthetic_value", "Field name (required), such as wifi_password", or: "Field name")
        t.fill("synthetic secret", "Secret value (required)", or: "Secret value")
        t.capture("I09-04-other-filled", "New item of the type Other, filled")
        t.tap("Save")
        t.capture("I09-05-other-saved", "The saved item of the type Other", state: "success")
    }

    func testI10VaultAndFolderOfANewItem() {
        let t = Tour(self, flow: "I10", job: "J3", Tour.design)
        guard t.newCredential() else { return }
        t.capture("I10-01-vault-choice", "New Credential with several vaults: choice of the vault", both: true, audit: true)
        t.tap(t.app.buttons["vault.destination.\(Self.home)"], "Studio")
        t.capture("I10-02-type-choice", "New Credential in Studio")
        if t.press(t.app.row("Folder,"), "Folder") {
            t.capture("I10-03-folder-menu", "Folder of the new item")
            t.tap(t.app.button(containing: "Infrastructure"), "Infrastructure", scrolls: false)
        }
        t.pick("API key")
        t.fill("Synthetic deploy token", "Name (required)")
        t.fill("synthetic-token-0000", "Token")
        t.fill("example.invalid", "Service")
        t.capture("I10-04-filled", "New API key for Studio / Infrastructure")
        t.tap("Save")
        t.capture("I10-05-saved", "The saved API key with its place in the toast", state: "success")
    }

    // MARK: I11–I13 Edit and generate

    func testI11EditLogin() {
        let t = Tour(self, flow: "I11", job: "J3", Tour.vault)
        guard t.open(t.original("GitHub"), "GitHub") else { return }
        t.menu("More")
        t.capture("I11-01-more-menu", "Menu of the item")
        t.dismissMenu()
        t.tap(t.app.buttons["Edit"].firstMatch, "Edit", scrolls: false)
        t.captureAll("I11-02-edit", "Edit of a saved login", both: true, audit: true, pages: 4)
        if t.fill("work", "Add a tag") {
            t.press(t.app.buttons["Add"].firstMatch, "Add")
            t.capture("I11-03-tag-twice", "A tag that the item has", state: "error")
        }
        if t.press(t.app.buttons["Remove one-time password"].firstMatch, "Remove one-time password") {
            t.capture("I11-04-code-removed", "One-time password removed on save")
        }
        t.tap("Cancel")
        t.capture("I11-05-discard-question", "Discard of the changes of a saved login", state: "confirm")
        t.answer("Discard changes?", "Keep Editing")
        t.tap("Save")
        t.capture("I11-06-saved", "The login after the edit", state: "success")
        t.blocked(
            "I11-07-conflict", "The item changed on another device during the edit",
            "The preview vault has one writer, so the revision never changes under an open editor.")
    }

    func testI12EditNote() {
        let t = Tour(self, flow: "I12", job: "J3", Tour.design)
        guard t.open(t.app.row("Home handover"), "Home handover") else { return }
        t.tap(t.app.buttons["Edit"].firstMatch, "Edit", scrolls: false)
        t.capture("I12-01-note-hidden", "Edit of a secure note: the text is hidden")
        t.press(t.app.buttons["Show the note to edit it"].firstMatch, "Show the note to edit it")
        t.owner("I12-02-owner-check", "Owner check before the note shows")
        t.capture("I12-03-note-shown", "The note in the editor")
    }

    func testI13Passkey() {
        let t = Tour(self, flow: "I13", job: "J3", Tour.demo + ["-ApassyOpen", "vault"])
        guard t.open(t.app.row("Demo passkey"), "Demo passkey") else { return }
        t.menu("More")
        t.capture("I13-01-more-menu", "Menu of a login with a passkey and no password")
        t.tap(t.app.buttons["Delete login"].firstMatch, "Delete login", scrolls: false)
        t.capture("I13-02-delete-login", "Removal of a passkey that deletes the login", state: "confirm", audit: true)
        t.blocked(
            "I13-03-remove-passkey", "Removal of the passkey of a login that keeps its password",
            "No fixture has a login with a passkey and a password.")
    }

    func testI14Generator() {
        let t = Tour(self, flow: "I14", job: "J3", Tour.vault)
        guard t.tools(), t.press(t.app.buttons["Password generator"].firstMatch, "Password generator") else { return }
        t.capture("I14-01-random", "Password generator: Random", both: true, audit: true)
        t.tap("Memorable")
        t.capture("I14-02-memorable", "Password generator: Memorable")
        t.tap("PIN")
        t.capture("I14-03-pin", "Password generator: PIN")
        t.tap("Copy")
        t.capture("I14-04-copied", "The generated value is copied", state: "success")
    }

    // MARK: I15–I19 Folders and moves

    func testI15Folders() {
        let t = Tour(self, flow: "I15", job: "J4", Tour.vault)
        guard t.tools() else { return }
        t.capture("I15-01-tools", "Folders and tools", both: true, audit: true)
        t.press(t.app.buttons["New folder"].firstMatch, "New folder")
        t.capture("I15-02-new-folder", "Name of a new folder", state: "confirm")
        t.name("Synthetic team", "Create")
        t.capture("I15-03-created", "Folders and tools with the new folder", state: "success")
        t.press(t.app.buttons["New folder"].firstMatch, "New folder")
        t.name("Acme", "Create")
        t.capture("I15-04-name-taken", "A folder name that is there already", state: "error")
        t.tap(t.app.alerts.buttons.firstMatch, "Close the message", scrolls: false)
        guard t.press(t.app.row("Synthetic team"), "Synthetic team") else { return }
        t.capture("I15-05-empty-folder", "A folder without credentials", state: "empty", both: true)
        t.menu("More")
        t.capture("I15-06-folder-menu", "Menu of a folder")
        t.tap(t.app.buttons["Rename"].firstMatch, "Rename", scrolls: false)
        t.capture("I15-07-rename", "Rename of a folder", state: "confirm")
        t.name(" two", "Rename")
        t.capture("I15-08-renamed", "The folder after the rename", state: "success")
        t.menu("More")
        t.tap(t.app.buttons["Delete Folder"].firstMatch, "Delete Folder", scrolls: false)
        t.capture("I15-09-delete", "Delete of a folder", state: "confirm")
        t.tap(t.app.alerts.buttons["Delete"].firstMatch, "Delete", scrolls: false)
        t.capture("I15-10-deleted", "After the delete of the folder", state: "success")
    }

    func testI16OrderInFolders() {
        let t = Tour(self, flow: "I16", job: "J4", Tour.vault)
        guard t.tools(), t.press(t.app.row("Acme"), "Acme") else { return }
        t.capture("I16-01-folder", "A folder with a subfolder and items", both: true, audit: true)
        if t.hold(t.app.row("Deploy key")) {
            t.capture("I16-02-item-actions", "Long press on an item in a folder")
            t.tap(t.app.buttons["Add to Folder…"].firstMatch, "Add to Folder…", scrolls: false)
            t.capture("I16-03-add-to-folder", "Add to Folder", audit: true)
            t.tap(t.app.buttons["Personal"].firstMatch, "Personal", scrolls: false)
            t.capture("I16-04-added", "The item is in two folders", state: "success")
            t.tap("Done")
        }
        if t.press(t.app.row("Billing"), "Billing") {
            t.menu("More")
            t.tap(t.app.buttons["Move…"].firstMatch, "Move…", scrolls: false)
            t.capture("I16-05-move-folder", "New place of a folder")
            t.tap(t.app.buttons["Top level"].firstMatch, "Top level", scrolls: false)
            t.capture("I16-06-folder-moved", "The folder after the move", state: "success")
        }
    }

    func testI17MoveInAVault() {
        let t = Tour(self, flow: "I17", job: "J4", Tour.design)
        guard t.openProduction() else { return }
        t.tap(t.app.buttons["Move…"].firstMatch, "Move…")
        t.captureAll("I17-01-move", "Move item: source, vault, and folder", both: true, audit: true, pages: 2)
        t.press(t.app.buttons["Research"].firstMatch, "Research", above: t.app.buttons["Review move"])
        t.capture("I17-02-chosen", "Move item with a chosen folder")
        // This item is in two folders, so the source needs a choice too.
        if !t.app.buttons["Review move"].isEnabled {
            if !t.app.canTap(t.app.row("Move from")) { t.app.pullDown(by: 120) }
            t.tap(t.app.row("Move from"), "Move from", scrolls: false)
            t.capture("I17-05-source-menu", "Move item: the folder to move from")
            t.tap(t.app.buttons["Atlas / Billing"].firstMatch, "Atlas / Billing", scrolls: false)
        }
        t.tap(t.app.buttons["Review move"], "Review move", scrolls: false)
        t.wait(t.app.buttons["Move item"], 10)
        t.captureAll("I17-03-review", "Review of a move in the vault", state: "confirm", both: true, audit: true, pages: 3)
        t.tap(t.app.buttons["Move item"], "Move item", scrolls: false)
        t.capture("I17-04-moved", "The item after the move", state: "success")
    }

    func testI18MoveBetweenVaults() {
        let t = Tour(self, flow: "I18", job: "J4", Tour.design)
        guard t.openProduction() else { return }
        t.tap(t.app.buttons["Move…"].firstMatch, "Move…")
        t.press(t.app.buttons["transfer.vault.\(Self.second)"], "Personal")
        t.capture("I18-01-destination", "Move item to another vault")
        t.press(t.app.buttons["Billing"].firstMatch, "Billing", above: t.app.buttons["transfer.review"])
        t.tap(t.app.buttons["transfer.review"], "Review move", scrolls: false)
        t.wait(t.app.buttons["transfer.confirm"], 10)
        t.captureAll("I18-02-review", "Review of a move between vaults", state: "confirm", both: true, audit: true, pages: 4)
        t.tap(t.app.buttons["transfer.confirm"], "Move entire item", scrolls: false)
        t.owner("I18-03-owner-check", "Owner check of a move between vaults")
        t.settle(1)
        t.capture("I18-04-not-moved", "The move between vaults failed", state: "error", audit: true)
        for (id, title) in [
            ("I18-05-moved", "The item is in the other vault"),
            ("I18-06-not-complete", "The move is not complete"),
            ("I18-07-not-synced", "Moved item not synced, on the Vault tab"),
            ("I18-08-warnings", "Warnings of the review"),
        ] {
            t.blocked(
                id, title,
                "The preview transfer refuses every commit (\"The preview moves nothing.\") and its review has no warnings.")
        }
    }

    // MARK: I19–I24 Keep the vault in order

    func testI19ArchiveRestoreDelete() {
        let t = Tour(self, flow: "I19", job: "J4", Tour.vault)
        let row = t.app.row("Netflix")
        t.wait(row, 30)
        t.reach(row)
        if row.exists, t.app.canTap(row) {
            row.swipeLeft()
            t.gesture("Swipe left")
            t.capture("I19-01-swipe", "Swipe on an item: Archive and Favorite")
            t.tap(t.app.buttons["Archive"].firstMatch, "Archive", scrolls: false)
            t.capture("I19-02-archived", "The library after Archive")
        }
        guard t.tools(), t.press(t.app.row("Archive"), "Archive") else { return }
        t.capture("I19-03-archive", "Archive", audit: true)
        guard t.open(row, "Netflix") else { return }
        t.capture("I19-04-archived-item", "An archived item")
        t.menu("More")
        t.capture("I19-05-archived-menu", "Menu of an archived item")
        t.dismissMenu()
        t.tap(t.app.buttons["item.restore"], "Restore", scrolls: false)
        t.capture("I19-06-restored", "The item after Restore", state: "success")
        t.menu("More")
        t.tap(t.app.buttons["Delete"].firstMatch, "Delete", scrolls: false)
        t.capture("I19-07-delete", "Delete of an item", state: "confirm", audit: true)
        t.answer("Delete “Netflix”?", "Delete")
        t.capture("I19-08-deleted", "After the delete of the item", state: "success")
    }

    func testI20FavoritesAndEmptyLists() {
        let t = Tour(self, flow: "I20", job: "J4", Tour.vault)
        guard t.tools(), t.press(t.app.row("Favorites"), "Favorites") else { return }
        t.capture("I20-01-no-favorites", "Favorites, empty", state: "empty")
        t.back()
        t.press(t.app.row("All credentials"), "All credentials")
        guard t.open(t.app.row("OpenAI"), "OpenAI") else { return }
        t.menu("More")
        t.tap(t.app.buttons["Favorite"].firstMatch, "Favorite", scrolls: false)
        t.back()
        t.back()
        t.press(t.app.row("Favorites"), "Favorites")
        t.capture("I20-02-favorites", "Favorites with one item")
    }

    func testI21AgentOptions() {
        let t = Tour(self, flow: "I21", job: "J4", Tour.vault)
        guard t.open(t.app.row("Stripe live key"), "Stripe live key") else { return }
        t.press(t.app.row("Agent access"), "Agent access")
        t.reach(t.app.switches["Always ask me"].firstMatch)
        t.capture("I21-01-options", "Agent access of an item", both: true, audit: true)
        t.toggle("Always ask me")
        t.owner("I21-02-owner-check-1", "Owner check, if the first tap turns Always ask me off")
        t.capture("I21-03-always-ask", "Always ask me after the first tap", state: "success")
        t.toggle("Always ask me")
        t.capture("I21-09-always-ask-off-question", "Always ask me off: what it changes", state: "confirm", both: true)
        t.answer("Turn off “Always ask me”", "Turn off")
        t.owner("I21-04-owner-check-2", "Owner check, if the second tap turns Always ask me off")
        t.capture("I21-05-always-ask-back", "Always ask me after the second tap")
        if t.press(t.app.button(containing: "Environment"), "Environment") {
            t.capture("I21-06-environments", "Choice of the environment")
            t.tap(t.app.buttons["Development"].firstMatch, "Development", scrolls: false)
            t.capture("I21-10-environment-question", "A weaker environment: what it changes", state: "confirm", both: true)
            t.answer("Mark “Stripe live key”", "Mark as development")
            t.owner("I21-07-owner-check-3", "Owner check of a less careful environment")
            t.capture("I21-08-environment-set", "The item with its new environment", state: "success")
        }
    }

    func testI22ConflictCopy() {
        let t = Tour(self, flow: "I22", job: "J4", Tour.vault)
        guard t.open(t.app.row("GitHub (conflict copy"), "GitHub (conflict copy)") else { return }
        t.captureAll("I22-01-conflict-copy", "A conflict copy", both: true, audit: true, pages: 2)
        t.app.swipeDown()
        t.press(t.app.button(containing: "Open “GitHub”"), "Open “GitHub”")
        t.capture("I22-02-original", "The original of the conflict copy")
    }

    func testI23Duplicates() {
        let t = Tour(self, flow: "I23", job: "J4", Tour.vault)
        guard t.tools(), t.press(t.app.row("Duplicates"), "Duplicates") else { return }
        t.settle(1)
        t.capture("I23-01-group", "Duplicates: one group that differs", both: true, audit: true)
        if t.press(t.app.button(containing: "Keep"), "Keep") {
            t.capture("I23-02-keep", "Choice of the item to keep")
            t.tap(t.original("GitHub"), "GitHub", scrolls: false)
        }
        t.press(t.app.buttons["Merge"].firstMatch, "Merge")
        t.capture("I23-03-merge-question", "Merge of a group", state: "confirm")
        t.answer("Merge 2 items into", "Merge")
        t.owner("I23-04-owner-check", "Owner check of a merge")
        t.capture("I23-05-merged", "Duplicates after the merge: none left", state: "empty")
    }

    func testI24IdenticalDuplicates() {
        let t = Tour(self, flow: "I24", job: "J4", Tour.design)
        guard t.tools(), t.press(t.app.row("Duplicates"), "Duplicates") else { return }
        t.settle(1)
        t.capture("I24-01-identical", "Duplicates with the same values")
        if t.press(t.app.buttons["Merge all identical"].firstMatch, "Merge all identical") {
            t.capture("I24-02-merge-all-question", "Merge of all identical groups", state: "confirm")
            t.answer("Merge 1 group", "Merge")
            t.owner("I24-03-owner-check", "Owner check of Merge all identical")
            t.capture("I24-04-merged-all", "After Merge all identical", state: "success")
        }
        t.blocked(
            "I24-05-failed", "Apassy could not look for duplicates",
            "The preview vault never fails this read, and no launch argument makes it fail.")
    }

    func testI25Watchtower() {
        let t = Tour(self, flow: "I25", job: "J4", Tour.vault)
        guard t.tools(), t.press(t.app.row("Weak and reused passwords"), "Weak and reused passwords") else { return }
        t.settle(1)
        t.captureAll("I25-01-issues", "Watchtower with issues", both: true, audit: true, pages: 3)
    }

    func testI36WatchtowerAllClear() {
        let t = Tour(self, flow: "I36", job: "J4", Tour.design)
        guard t.tools(), t.press(t.app.button(containing: "Watchtower · Personal"), "Watchtower · Personal") else { return }
        t.settle(1)
        t.capture("I36-01-all-clear", "Watchtower, no password to check", state: "empty")
    }

    /// The two other things that "+" makes.
    func testI37AddFolderAndPassword() {
        let t = Tour(self, flow: "I37", job: "J4", Tour.vault)
        guard t.newCredential() else { return }
        let folder = t.app.buttons["new.folder"]
        t.reach(folder)
        t.capture("I37-01-folder-and-generator", "New folder and Password generator, after the types", audit: true)
        if t.press(t.app.buttons["new.generator"], "Password generator") {
            t.capture("I37-02-generator", "Password generator, opened from “+”")
            t.tap("Close", scrolls: false)
        }
        guard t.newCredential(), t.press(folder, "New folder") else { return }
        t.capture("I37-03-folder-name", "Name of a new folder, asked from “+”", state: "confirm")
        t.name("Synthetic trips", "Create")
        t.capture("I37-04-folder-made", "The library with the new folder and its message", state: "success")
    }

    // MARK: I26–I28 Sharing

    func testI26ShareItem() {
        let t = Tour(self, flow: "I26", job: "J7", Tour.design)
        guard t.openProduction() else { return }
        t.press(t.app.button(containing: "Who has access"), "Who has access")
        t.wait(t.app.button(containing: "Ola Nowak"), 10)
        t.captureAll("I26-01-people", "Who has access to an item: people", both: true, audit: true, pages: 2)
        if t.press(t.app.button(containing: "Ola Nowak"), "Ola Nowak") {
            t.capture("I26-02-person", "A person with access")
            t.back()
        }
        let links = t.app.buttons.matching(NSPredicate(format: "label == %@ OR label BEGINSWITH %@", "Link", "Links ("))
        t.tap(links.firstMatch, "Link")
        t.capture("I26-03-no-links", "Who has access to an item: no public links", state: "empty", both: true)
        for (id, title) in [
            ("I26-04-links", "Public links of an item"), ("I26-05-link", "A public link"),
            ("I26-06-revoke", "Revoke of a public link"), ("I26-07-offline", "Sharing without an answer of Connect"),
        ] {
            t.blocked(
                id, title,
                "No launch argument seeds links or a Connect state; R9SharingSamples is used only by the previews in Xcode.")
        }
    }

    func testI27ShareFolderAndVault() {
        let t = Tour(self, flow: "I27", job: "J7", Tour.design)
        let atlas = t.app.button(containing: "Atlas", "Folder")
        t.wait(atlas, 30)
        if t.hold(atlas) {
            t.capture("I27-01-folder-actions", "Long press on a folder")
            t.tap(t.app.buttons["Who has access"].firstMatch, "Who has access", scrolls: false)
            t.wait(t.app.button(containing: "Jan Lis"), 10)
            t.capture("I27-02-folder", "Who has access to a folder", audit: true)
            t.tap("Done")
        }
        guard t.tools(), t.press(t.app.button(containing: "Who has access", "Studio"), "Who has access, Studio") else { return }
        t.wait(t.app.button(containing: "Ola Nowak"), 10)
        t.capture("I27-03-vault", "Who has access to a vault", both: true, audit: true)
    }

    func testI28SharingWithoutConnect() {
        let t = Tour(self, flow: "I28", job: "J7", Tour.vault)
        guard t.tools(), t.press(t.app.row("Who has access"), "Who has access") else { return }
        t.settle(1)
        t.capture("I28-01-not-on-connect", "Who has access to a vault, without Apassy Connect", state: "empty", audit: true)
    }

    // MARK: I29–I30 Another app

    func testI29Export() {
        let t = Tour(self, flow: "I29", job: "J4", Tour.vault)
        guard t.settings("export", "Export to another app") else { return }
        t.capture("I29-01-export", "Export to another app", both: true, audit: true)
        t.press(t.app.buttons["Export to another app"].firstMatch, "Export to another app")
        t.owner("I29-02-owner-check", "Owner check of the export")
        t.settle(3)
        t.capture("I29-03-system", "After the owner check: iOS or its error", state: "loading")
        t.blocked(
            "I29-04-finished", "Export finished, and export paused",
            "They need a second app that receives Apple's credential exchange; the Simulator has none.")
    }

    func testI30Import() {
        let t = Tour(self, flow: "I30", job: "J4", Tour.vault)
        for (id, title) in [
            ("I30-01-import", "Import from another app"), ("I30-02-imported", "Import finished, with Review duplicates"),
        ] {
            t.blocked(
                id, title,
                "Import opens only from the ASCredentialExchangeActivity of another app; the Simulator has no such app.")
        }
    }

    // MARK: I31–I35 The largest text

    func testI31LargestTypeChoiceAndLogin() {
        let t = Tour(self, flow: "I31", job: "J3", Tour.vault, textSize: .largest)
        guard t.newCredential() else { return }
        t.capture("I31-01-type-choice", "New Credential, largest text")
        t.pick("Login")
        t.captureAll("I31-02-login", "New login, largest text", pages: 3)
    }

    func testI32LargestPaste() {
        let t = Tour(self, flow: "I32", job: "J3", Tour.vault + ["-ApassyPasteDemo", "env"], textSize: .largest)
        guard t.newCredential() else { return }
        t.tap("Paste")
        t.settle(1)
        t.captureAll("I32-01-env-found", "Paste Credentials, largest text", pages: 4)
    }

    func testI33LargestMoveReview() {
        let t = Tour(self, flow: "I33", job: "J4", Tour.design, textSize: .largest)
        guard t.openProduction() else { return }
        t.tap(t.app.buttons["Move…"].firstMatch, "Move…")
        t.captureAll("I33-01-move", "Move item, largest text", pages: 3)
        t.press(t.app.buttons["Research"].firstMatch, "Research", above: t.app.buttons["Review move"])
        t.tap(t.app.buttons["Review move"], "Review move", scrolls: false)
        t.wait(t.app.buttons["Move item"], 10)
        t.captureAll("I33-02-review", "Review of a move, largest text", state: "confirm", pages: 4)
    }

    func testI34LargestSharing() {
        let t = Tour(self, flow: "I34", job: "J7", Tour.design, textSize: .largest)
        guard t.tools(), t.press(t.app.button(containing: "Who has access", "Studio"), "Who has access, Studio") else { return }
        t.wait(t.app.button(containing: "Ola Nowak"), 10)
        t.captureAll("I34-01-vault", "Who has access to a vault, largest text", pages: 3)
    }

    func testI35LargestDuplicates() {
        let t = Tour(self, flow: "I35", job: "J4", Tour.vault, textSize: .largest)
        guard t.tools(), t.press(t.app.row("Duplicates"), "Duplicates") else { return }
        t.settle(1)
        t.captureAll("I35-01-group", "Duplicates, largest text", pages: 3)
    }
}

/// The steps that the flows above share.
@MainActor
private extension Tour {
    /// "Add", or "Add 3": the button that saves a paste. The rows have labels such as "Add GitHub token".
    var addButton: XCUIElement {
        app.buttons.matching(NSPredicate(format: "label MATCHES %@", "Add( [0-9]+)?")).firstMatch
    }

    /// An element with exactly this label: a checkbox or a disclosure has no sure type.
    func anything(_ label: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", label)).firstMatch
    }

    /// The row of an item, not that of its conflict copy.
    func original(_ name: String) -> XCUIElement {
        app.buttons.matching(
            NSPredicate(format: "label BEGINSWITH %@ AND NOT label CONTAINS %@", name, "conflict copy")
        ).firstMatch
    }

    /// Scroll until the element that `find` gives can be tapped: to its side when it is in the tree,
    /// else first down, then back up. Only in the upper half: the keyboard covers the lower one, and a
    /// drag on it would type. `bar`: a button at the bottom whose bar takes the taps of the rows under it.
    @discardableResult
    func seek(above bar: XCUIElement? = nil, _ find: () -> XCUIElement?) -> XCUIElement? {
        let low = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5))
        let high = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.24))
        for step in 0..<11 {
            var down = step < 6
            if let element = find(), element.exists {
                let covered = bar.map { $0.exists && element.frame.maxY > $0.frame.minY } ?? false
                if !covered, app.canTap(element) { return element }
                down = element.frame.midY >= app.frame.height * 0.3
            }
            (down ? low : high).press(
                forDuration: 0.05, thenDragTo: down ? high : low, withVelocity: .default, thenHoldForDuration: 0.1)
        }
        return find()
    }

    func reach(_ element: XCUIElement, above bar: XCUIElement? = nil) { seek(above: bar) { element } }

    /// Scroll to an element, then tap it.
    @discardableResult
    func press(_ element: XCUIElement, _ name: String, above bar: XCUIElement? = nil) -> Bool {
        wait(element, 4)
        reach(element, above: bar)
        return tap(element, name, wait: 1, scrolls: false)
    }

    /// A long press, counted as one action.
    func hold(_ element: XCUIElement) -> Bool {
        wait(element, 6)
        reach(element)
        guard app.canTap(element) else { return tap(element, "Long press", wait: 1, scrolls: false) }
        element.press(forDuration: 1.2)
        gesture("Long press")
        return true
    }

    /// The field with this label or placeholder, hidden or not, with one line or several.
    func field(_ names: [String]) -> XCUIElement? {
        for name in names {
            let exact = NSPredicate(format: "label == %@ OR placeholderValue == %@", name, name)
            for query in [app.textFields, app.secureTextFields, app.textViews] {
                let found = query.matching(exact).firstMatch
                if found.exists { return found }
            }
        }
        return nil
    }

    @discardableResult
    func fill(_ text: String, _ name: String, or other: String? = nil) -> Bool {
        let names = [name] + [other].compactMap { $0 }
        // `type` scrolls with a drag that starts on the keyboard, so it gets only a field it can tap.
        guard let found = seek({ field(names) }), app.canTap(found) else {
            return tap(app.textFields[name].firstMatch, name, wait: 1, scrolls: false)
        }
        return type(text, into: found, name)
    }

    /// Answer a question at the bottom or in the middle of the screen.
    @discardableResult
    func answer(_ question: String, _ button: String) -> Bool {
        let titled = NSPredicate(format: "label BEGINSWITH %@", question)
        for query in [app.sheets, app.alerts] {
            let choice = query.matching(titled).firstMatch.buttons[button].firstMatch
            if choice.waitForExistence(timeout: 2) { return tap(choice, button, scrolls: false) }
        }
        // Another container: the button of the question comes after that of the screen.
        let choices = app.buttons.matching(NSPredicate(format: "label == %@", button)).allElementsBoundByIndex
        return tap(choices.last ?? app.buttons[button].firstMatch, button, wait: 1, scrolls: false)
    }

    /// Keep the owner check as evidence, then pass it. Nothing when the app does not ask.
    func owner(_ id: String, _ title: String) {
        let passphrase = app.secureTextFields["Passphrase"].firstMatch
        guard wait(passphrase, 5) else { return blocked(id, title, "The app asked for no owner check at this step.") }
        capture(id, title, state: "confirm")
        type("preview passphrase\n", into: passphrase, "Passphrase")
        settle()
    }

    func newCredential() -> Bool {
        tap(app.buttons["New Credential"].firstMatch, "New Credential", wait: 30, scrolls: false)
    }

    /// A type in New Credential.
    @discardableResult
    func pick(_ type: String) -> Bool { press(app.buttons[type].firstMatch, type) }

    func cancelDraft() {
        tap("Cancel", scrolls: false)
        if app.sheets.firstMatch.waitForExistence(timeout: 2) { answer("Discard changes?", "Discard Changes") }
        // A form without changes goes back at once, and can leave the choice of the type open.
        if app.navigationBars["New Credential"].exists { tap("Cancel", scrolls: false) }
    }

    /// The name of a folder in the alert, then its button.
    func name(_ text: String, _ button: String) {
        let field = app.alerts.textFields.firstMatch
        guard wait(field, 4) else { return }
        type(text, into: field, "Name")
        tap(app.alerts.buttons[button].firstMatch, button, scrolls: false)
    }

    func menu(_ name: String) {
        tap(app.navigationBars.buttons[name].firstMatch, name, scrolls: false)
    }

    /// The knob of a switch: a tap on the middle of its row does nothing.
    func toggle(_ name: String) {
        let row = app.switches[name].firstMatch
        reach(row)
        let knob = row.switches.firstMatch
        tap(knob.exists ? knob : row, name, scrolls: false)
    }

    func open(_ row: XCUIElement, _ name: String) -> Bool {
        wait(row, 30)
        guard press(row, name) else { return false }
        return wait(app.navigationBars["Item details"], 10)
    }

    func openProduction() -> Bool {
        open(app.button(containing: "Stripe · Payments", "Production"), "Stripe · Payments")
    }

    /// A tap at the left edge, below the bar, closes a menu and nothing else.
    func dismissMenu() {
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.02, dy: 0.13)).tap()
        settle(1)
    }

    /// Vault › Folders and tools.
    func tools() -> Bool {
        wait(app.buttons["vault.tools"], 30)
        guard press(app.buttons["vault.tools"], "Folders and tools") else { return false }
        return wait(app.navigationBars["Folders and tools"], 8)
    }

    /// A page of Settings, by the identifier and the name of its row.
    func settings(_ page: String, _ name: String) -> Bool {
        tap(app.buttons["Settings"].firstMatch, "Settings", wait: 30, scrolls: false)
        return press(app.buttons["settings.\(page)"], name) && wait(app.navigationBars[name], 6)
    }
}
