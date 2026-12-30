import XCTest

/// The scenes of the agreed design (R9) in the real app, each as a dark and a light picture with the
/// number and the name of the design, such as `21-ios-list-dark`. CI uploads the pictures
/// (`scripts/ci-ios-app.sh scenes`); a person compares them with the design. A test checks only that
/// the scene is open. The data is synthetic (`-ApassyPreviewScenes design`).
@MainActor
final class DesignScenesUITests: XCTestCase {
    private func launch(_ route: String = "vault") -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments =
            ["-ApassyPreviewVault", "-ApassyPreviewUnlocked", "-ApassyPreviewScenes", "design", "-ApassyOpen", route]
            + XCUIApplication.libraryDefaults + ["-AppleLanguages", "(en)", "-AppleLocale", "en_GB"]
        app.launch()
        return app
    }

    /// The scene as it is now, dark and light. The next scene starts dark again. A routine CI run makes
    /// no pictures, so it does not change the appearance or wait for it.
    private func capture(_ app: XCUIApplication, _ scene: String, line: UInt = #line) {
        guard ReviewPictures.areOn else { return }
        for name in ["dark", "light"] {
            XCTAssertTrue(app.setAppearance(dark: name == "dark"), "\(scene) is not \(name)", line: line)
            // The glass of the buttons and the status bar change their look after the surface.
            _ = app.otherElements["appearance.never"].waitForExistence(timeout: 0.7)
            // As PNG: the exact pixels, under the name of the design.
            let picture = XCTAttachment(data: app.screenshot().pngRepresentation, uniformTypeIdentifier: "public.png")
            picture.name = "\(scene)-\(name)"
            picture.lifetime = .keepAlways
            add(picture)
        }
        XCTAssertTrue(app.setAppearance(dark: true), "\(scene) stays light", line: line)
    }

    private func library() -> XCUIApplication {
        let app = launch()
        XCTAssertTrue(app.navigationBars["All unlocked"].waitForExistence(timeout: 20))
        XCTAssertTrue(app.button(containing: "Atlas", "Folder", "6 items").waitForExistence(timeout: 5))
        // The rows read their short values at their end after they show.
        XCTAssertTrue(app.button(containing: "Travel card", "09/28").waitForExistence(timeout: 10))
        return app
    }

    private func open(_ app: XCUIApplication, _ row: XCUIElement, _ title: String, line: UInt = #line) {
        app.scroll(to: row)
        XCTAssertTrue(row.isHittable, title, line: line)
        row.tap()
        XCTAssertTrue(app.navigationBars["Item details"].waitForExistence(timeout: 10), title, line: line)
        XCTAssertTrue(app.itemHeader(title).waitForExistence(timeout: 5), title, line: line)
    }

    private func production(_ app: XCUIApplication) -> XCUIElement {
        app.button(containing: "Stripe · Payments", "Production")
    }

    /// 21 the list, 22 the short pull, 23 the refresh, 25 the start of Search, 24 its results, and 01
    /// the view options.
    func testLibraryScenes() {
        let app = library()
        XCTAssertFalse(app.showsSearchField)
        XCTAssertEqual(
            app.buttons["vault.selector"].frame.midX, app.frame.midX, accuracy: 10, "The title is in the middle of the bar")
        XCTAssertTrue(app.tabBars.buttons["Vault"].isSelected)
        capture(app, "21-ios-list")

        app.buttons["library.options"].tap()
        XCTAssertTrue(app.navigationBars["View options"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.switches["Show folders"].waitForExistence(timeout: 5))
        capture(app, "01-ios-options")
        app.buttons["Done"].tap()
        XCTAssertTrue(app.navigationBars["View options"].waitForNonExistence(timeout: 5))

        app.pullDown(by: 110)
        let field = app.librarySearchField
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertEqual(app.keyboards.count, 0)
        capture(app, "22-ios-pull")

        app.pullDown(by: 420)
        let refreshing = app.buttons.matching(NSPredicate(format: "label == %@ AND value == %@", "Refresh", "Refreshing"))
        XCTAssertTrue(refreshing.firstMatch.waitForExistence(timeout: 5))
        capture(app, "23-ios-refresh")
        XCTAssertTrue(refreshing.firstMatch.waitForNonExistence(timeout: 20))

        // The Vault tab has its own field after the pull, so the field alone does not prove the change.
        let vaultTab = app.tabBars.buttons["Vault"]
        app.tabBars.buttons["Search"].tap()
        if !vaultTab.wait(for: \.isSelected, toEqual: false, timeout: 5) {
            // The Simulator can lose the end of a touch. iOS then cancels the tap, and no tab opens.
            XCTContext.runActivity(named: "The first tap on Search had no effect: tap once more") { _ in
                app.tabBars.buttons["Search"].tap()
            }
        }
        XCTAssertTrue(
            vaultTab.wait(for: \.isSelected, toEqual: false, timeout: 5),
            "Two taps on Search did not leave the Vault tab")
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["Recently added"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["Recently used"].exists)
        XCTAssertTrue(app.row("Vercel · Preview builds").exists)
        capture(app, "25-ios-search-recents")
        field.tap()
        // Return closes the keyboard, and the search stays.
        field.typeText("Billing\n")
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.button(containing: "Everyday account").waitForExistence(timeout: 5))
        XCTAssertTrue(app.button(containing: "Stripe · Payments", "Staging").waitForExistence(timeout: 10))
        XCTAssertFalse(app.row("Passport").exists)
        XCTAssertTrue(app.buttons["library.search.done"].exists)
        capture(app, "24-ios-search")
    }

    /// 09 an API key, 05 and 06 its move in the vault, 07 its move to another vault, and 10 its people.
    func testItemMoveAndShareScenes() {
        let app = library()
        open(app, production(app), "Stripe · Payments")
        let people = app.button(containing: "Shared with", "3 people")
        XCTAssertTrue(people.waitForExistence(timeout: 10))
        capture(app, "09-ios-stripe")

        app.buttons["Move…"].firstMatch.tap()
        XCTAssertTrue(app.navigationBars["Move item"].waitForExistence(timeout: 5))
        app.button(containing: "Move from").tap()
        let source = app.buttons["Atlas / Billing"]
        XCTAssertTrue(source.waitForExistence(timeout: 5))
        source.tap()
        XCTAssertTrue(app.button(containing: "Move from, Atlas / Billing").waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["Family, Locked"].exists)
        capture(app, "05-ios-move")

        let research = app.buttons["Research"]
        let review = app.buttons["Review move"]
        // A row below the bar with the button counts as hittable, but the bar takes its tap.
        for _ in 0..<2 where research.frame.maxY > review.frame.minY { app.swipeUp() }
        research.tap()
        XCTAssertTrue(review.isEnabled, "The folder is not chosen")
        review.tap()
        XCTAssertTrue(app.navigationBars["Review move"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.anything(containing: "Jan Lis").waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["Move item"].exists)
        capture(app, "06-ios-folder")

        app.buttons["Back"].tap()
        let personal = app.buttons["transfer.vault.5a6b7c8d9e0f1a2b3c4d5e6f70819203"]
        XCTAssertTrue(personal.waitForExistence(timeout: 5))
        personal.tap()
        let billing = app.buttons["Billing"]
        XCTAssertTrue(billing.waitForExistence(timeout: 5))
        billing.tap()
        app.buttons["transfer.review"].tap()
        XCTAssertTrue(app.navigationBars["Move between vaults"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.anything(containing: "Ewa Park").waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["transfer.confirm"].exists)
        capture(app, "07-ios-vault")
        app.buttons["Close"].tap()

        XCTAssertTrue(people.waitForExistence(timeout: 5))
        people.tap()
        XCTAssertTrue(app.navigationBars["Share item"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.button(containing: "Ola Nowak", "Can edit").waitForExistence(timeout: 10))
        capture(app, "10-ios-share")
    }

    /// 11 a card, 12 a passport, 13 a file, 14 a database, 17 an SSH key, and 18 a note.
    func testItemTypeScenes() {
        let app = library()
        let scenes: [(scene: String, title: String, proof: String)] = [
            ("17-ios-ssh", "GitHub · Deploy bot", "Copy public key"),
            ("11-ios-card", "Travel card", "Copy the card number"),
            ("18-ios-note", "Home handover", "Show note"),
            ("12-ios-passport", "Passport", "Copy the passport number"),
            ("13-ios-file", "Travel insurance", "Export the file"),
            ("14-ios-keys", "Supabase · Analytics", "Copy the JWT secret"),
        ]
        for (scene, title, proof) in scenes {
            open(app, app.row(title), title)
            let element = app.buttons.matching(NSPredicate(format: "label ==[c] %@", proof)).firstMatch
            XCTAssertTrue(element.waitForExistence(timeout: 5), "\(scene): \(proof)")
            capture(app, scene)
            app.goBack()
            XCTAssertTrue(app.navigationBars["All unlocked"].waitForExistence(timeout: 5))
        }
    }

    /// 19 the people of a folder, and 20 those of a vault.
    func testSharingScenes() {
        let app = library()
        app.button(containing: "Atlas", "Folder", "6 items").press(forDuration: 1.2)
        let sharing = app.buttons["Sharing…"]
        XCTAssertTrue(sharing.waitForExistence(timeout: 5))
        sharing.tap()
        XCTAssertTrue(app.navigationBars["Share folder"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.button(containing: "Jan Lis", "Can edit").waitForExistence(timeout: 10))
        capture(app, "19-ios-folderaccess")
        app.buttons["Done"].tap()
        XCTAssertTrue(app.navigationBars["Share folder"].waitForNonExistence(timeout: 5))

        app.buttons["Settings"].tap()
        let tools = app.buttons["Folders and tools"]
        XCTAssertTrue(tools.waitForExistence(timeout: 5))
        tools.tap()
        let vault = app.button(containing: "Sharing · Studio")
        XCTAssertTrue(vault.waitForExistence(timeout: 5))
        vault.tap()
        XCTAssertTrue(app.navigationBars["Share vault"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.button(containing: "Ola Nowak", "Can edit").waitForExistence(timeout: 10))
        capture(app, "20-ios-vaultaccess")
    }

    /// 15 a request, and 16 a request with a risk.
    func testRequestScenes() {
        let app = launch("decisions")
        for (scene, project, effect, why) in [
            ("15-ios-request", "Atlas", "Change live data", "First time in this project."),
            ("16-ios-risk", "Mercury", "Delete live data", "This key belongs to another project."),
        ] {
            let row = app.button(containing: "Stripe · Payments API key", "payments work in \(project)")
            XCTAssertTrue(row.waitForExistence(timeout: 20), scene)
            app.scroll(to: row, swipes: 3)
            row.tap()
            XCTAssertTrue(app.staticTexts[effect].waitForExistence(timeout: 5), scene)
            XCTAssertTrue(app.staticTexts[why].exists, scene)
            XCTAssertTrue(app.button(containing: "Allow once with").waitForExistence(timeout: 5), scene)
            XCTAssertTrue(app.buttons["Deny"].exists, scene)
            XCTAssertTrue(app.buttons["Deny with comment"].exists, scene)
            // Who gets which key for which place, without a tap: the purpose is only what the agent says.
            XCTAssertTrue(app.anything(containing: "Codex", "in \(project)").exists, scene)
            XCTAssertTrue(app.anything(containing: "Stripe · Payments API key", "production key").exists, scene)
            XCTAssertTrue(app.anything(containing: "api.stripe.com", "destination").exists, scene)
            XCTAssertTrue(app.staticTexts["Codex says"].exists, scene)
            capture(app, scene)
            app.goBack()
            let options = app.buttons["Request options"]
            let back = app.navigationBars.buttons["BackButton"]
            // The Simulator can lose the end of a touch, as in `testLibraryScenes`. Tap once more only
            // when this same request is still open.
            if scene == "16-ios-risk", !options.waitForExistence(timeout: 5),
                app.anything(containing: "Allow Codex to use Stripe?").exists,
                app.anything(containing: "Mercury is asking for a key from Atlas.").exists,
                app.anything(containing: "Project", project).exists,
                app.canTap(back), !options.exists
            {
                XCTContext.runActivity(named: "The first tap on Back had no effect: tap once more") { _ in
                    back.tap()
                }
            }
            XCTAssertTrue(options.waitForExistence(timeout: 5), scene)
        }
    }
}
