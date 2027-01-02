import XCTest

/// The requests of agents and the agents themselves (jobs J5 and J6): the Requests tab with every kind
/// of request that a fixture has, then the Agents tab and Settings > Agent Access. Flow letter R.
///
/// In the preview vault a software key signs: an access or a declaration request waits five seconds in
/// place of Face ID, and a question signs at once. Only the demo (R15) asks the Simulator for Face ID.
@MainActor
final class TourRequests: XCTestCase {
    private static func decisions(_ mode: String) -> [String] { Tour.vault + ["-ApassyPreviewDecisions", mode] }
    private static func agents(_ mode: String) -> [String] { Tour.vault + ["-ApassyPreviewAgents", mode] }

    // MARK: The list

    /// R01: what waits and the history, in one list.
    func testR01WaitingAndHistory() {
        let t = Tour(self, flow: "R01", job: "J5", Self.decisions("list"))
        t.wait(t.app.tabBars.buttons["Requests"], 20)
        t.settle(1.5)
        t.capture("R01-01-vault-with-badge", "Vault tab, two requests wait")
        openRequests(t)
        t.wait(t.app.buttons["Allow OpenAI API"])
        t.captureAll("R01-02-waiting-and-history", "Requests: waiting, then history", both: true, audit: true, pages: 5)
        t.blocked(
            "R01-03-loading", "Requests: loading",
            "The preview service answers in memory at once, so “Loading requests…” never stays. It needs a slow fixture.")
        t.blocked(
            "R01-04-locked", "Requests: the vault is locked",
            "The tabs show only while the selected vault is open; a lock replaces them with the lock screen.")
    }

    /// R02: a production question, answered on its page, until its row in the history.
    func testR02AllowAProductionRead() {
        let t = Tour(self, flow: "R02", job: "J5", Self.decisions("list"))
        openRequests(t)
        guard openStripe(t) else { return }
        let app = t.app
        t.capture("R02-01-question", "Run question: read with a production key", both: true, audit: true)
        press(t, app.buttons["Details"], "Details", above: allowOnce(app))
        t.captureAll("R02-02-question-details", "Run question: Details open", pages: 3)
        t.tap(allowOnce(app), "Allow once with Face ID", scrolls: false)
        t.wait(text(app, "to confirm"))
        t.capture("R02-03-sent", "Answer sent, the Mac did not confirm yet", state: "success")
        t.tap(app.buttons["Check Again"], "Check Again", scrolls: false)
        t.capture("R02-04-checked-again", "Checked again, still not confirmed", state: "success")
        t.back()
        reveal(t, app.buttons["Done"])
        t.capture("R02-05-receipt-on-card", "The receipt on the card", state: "success")
        press(t, app.buttons["Done"].firstMatch, "Done")
        t.capture("R02-06-after-done", "The list after Done")
        if press(t, button(app, "Stripe live", "Not confirmed"), "History row") {
            t.capture("R02-07-history-detail", "History: the answer was sent, not confirmed")
        }
        t.blocked(
            "R02-08-confirmed", "The Mac confirmed: Allowed on <device>",
            "No launch argument settles a preview question (`settleQuestion` is for the model tests). It needs a real Mac and relay.")
        t.blocked(
            "R02-09-answer-not-confirmed", "Answer not confirmed: the answer failed",
            "`failNextAnswer` is for the model tests only. It needs a relay that refuses or does not answer.")
        t.blocked(
            "R02-10-environment-not-confirmed", "Question with Allow as dev and Allow as prod",
            "No launch argument gives an unconfirmed credential; `sampleQuestion` has one but only Xcode previews use it.")
        t.blocked(
            "R02-11-question-not-readable", "This question could not be read",
            "No fixture has a question with `problem` and no card. It needs a card sealed with another question key.")
    }

    /// R03: both answers on the cards, without the page.
    func testR03AnswerOnTheCard() {
        let t = Tour(self, flow: "R03", job: "J5", Self.decisions("list"))
        openRequests(t)
        let app = t.app
        t.wait(app.buttons["Allow OpenAI API"])
        press(t, app.buttons["Allow OpenAI API"], "Allow once")
        t.wait(text(app, "to confirm"))
        t.capture("R03-01-allowed-on-card", "Allow once on the card: receipt", state: "success", audit: true)
        press(t, app.buttons["Dismiss Stripe live"], "Deny")
        t.settle(1)
        t.capture("R03-02-denied-on-card", "Deny on the card: receipt", state: "success")
        press(t, app.buttons["Done"].firstMatch, "Done")
        press(t, app.buttons["Done"].firstMatch, "Done")
        t.wait(app.staticTexts["No requests waiting"], 3)
        t.capture("R03-03-nothing-waits", "Nothing waits after both answers", state: "empty")
    }

    /// R04: a denial with a comment, from the card and from the page.
    func testR04DenyWithComment() {
        let t = Tour(self, flow: "R04", job: "J5", Self.decisions("list"))
        openRequests(t)
        let app = t.app
        t.wait(app.buttons["Allow OpenAI API"])
        if press(t, app.buttons["Deny with comment, OpenAI API"], "Deny with comment") {
            t.wait(app.navigationBars["Deny with comment"])
            t.capture("R04-01-comment-empty", "Comment to the agent, empty", audit: true)
            t.type("Use the test key for this task.", into: commentField(app), "Comment")
            t.capture("R04-02-comment-filled", "Comment to the agent, filled")
            t.tap(app.navigationBars["Deny with comment"].buttons["Cancel"], "Cancel", scrolls: false)
            t.capture("R04-03-after-cancel", "The list after Cancel: the draft is gone")
        }
        guard openStripe(t) else { return }
        t.tap(app.buttons["Deny with comment"], "Deny with comment", scrolls: false)
        t.wait(app.navigationBars["Deny with comment"])
        t.type("Ask me again after the release.", into: commentField(app), "Comment")
        if let deny = onTop(app, "Deny") {
            t.tap(deny, "Deny", scrolls: false)
        } else {
            missed(t, "Deny in the sheet")
        }
        t.wait(text(app, "to confirm"))
        t.capture("R04-04-denied-with-comment", "Denied with a comment: sent", state: "success")
    }

    /// R05: what time does to a question. About five minutes: the fixture has the real lifetimes.
    func testR05TimeRunsOut() {
        let t = Tour(self, flow: "R05", job: "J5", Self.decisions("list"))
        openRequests(t)
        let app = t.app
        t.wait(app.buttons["Allow OpenAI API"])
        press(t, app.buttons["Allow Stripe live"], "Allow once")
        t.wait(text(app, "to confirm"))
        t.wait(text(app, "Not confirmed. You chose"), 75)
        t.capture("R05-01-not-confirmed", "No confirmation of the Mac after one minute", state: "error")
        guard press(t, button(app, "OpenAI API", "git status"), "OpenAI API card") else { return }
        t.wait(app.buttons["Deny with comment"])
        t.capture("R05-02-no-clock-yet", "Run question: routine read, more than a minute left")
        t.wait(starting(app, "Expires at"), 150)
        t.capture("R05-03-last-minute", "Run question: the clock of the last minute")
        t.wait(app.staticTexts["Expired"], 150)
        t.capture("R05-04-expired", "Run question: expired", state: "error")
        t.back()
        t.capture("R05-05-expired-in-list", "The list after the question expired")
    }

    /// R06: a change of live data, and a delete with the key of another project.
    func testR06RiskRequests() {
        let t = Tour(self, flow: "R06", job: "J5", Tour.design)
        openRequests(t)
        let app = t.app
        t.wait(button(app, "Stripe · Payments API key", "payments work in Mercury"), 20)
        t.captureAll("R06-01-risk-cards", "Requests: two requests with a risk", both: true, pages: 2)
        for (id, project, title) in [
            ("R06-02-change-live-data", "Atlas", "Run question: change live data"),
            ("R06-03-another-projects-key", "Mercury", "Run question: delete with a key of another project"),
        ] {
            guard press(t, button(app, "Stripe · Payments API key", "payments work in \(project)"), "\(project) card")
            else { continue }
            t.wait(app.buttons["Deny with comment"])
            t.capture(id, title, both: true, audit: true)
            press(t, app.buttons["Details"], "Details", above: allowOnce(app))
            t.capture("\(id)-details", "\(title), Details open")
            t.back()
        }
        t.blocked(
            "R06-04-several-credentials", "Run question with several credentials or hosts",
            "Each fixture question has one credential and at most one host.")
    }

    // MARK: Access requests

    /// R07: an access request: cancel the check, then allow once.
    func testR07AllowAccessOnce() {
        let t = Tour(self, flow: "R07", job: "J5", Self.decisions("access"))
        openRequests(t)
        let app = t.app
        guard openAccess(t, capturing: "R07-01-access-card") else { return }
        let allow = app.buttons["access.allow-once"]
        t.capture("R07-02-access-request", "Access request: read, development, three hosts", both: true, audit: true)
        press(t, app.buttons["Details"], "Details", above: allow)
        t.captureAll("R07-03-access-details", "Access request: Details open", pages: 4)
        reveal(t, app.staticTexts["Read data"], above: allow)
        t.tap(allow, "Allow once with Face ID", scrolls: false)
        t.tap(app.buttons["Cancel Face ID"], "Cancel Face ID", wait: 3, scrolls: false)
        t.capture("R07-04-check-cancelled", "Access request: the check was cancelled", state: "error")
        t.tap(allow, "Allow once with Face ID", scrolls: false)
        t.capture("R07-05-check-waits", "Access request: the check waits (a key of the Simulator signs)", state: "loading")
        t.wait(app.staticTexts["Answered on Synthetic iPhone"], 15)
        t.capture("R07-06-allowed-once", "Access request: allowed once", state: "success")
        t.back()
        let saved = button(app, "Synthetic API key", "Allowed once")
        reveal(t, saved)
        t.capture("R07-07-allowed-in-list", "The allowed access in the history")
        for (id, title, reason) in [
            ("R07-10-durations", "Access request: More durations",
                "`duration_choices` comes from the Rust core only; no fixture sets it."),
            ("R07-11-duration-granted", "Access request: a longer grant as the outcome",
                "The fixture settles every approval as `allowed_once`, and no fixture offers a duration."),
            ("R07-12-more-than-four-hosts", "Access request with more than four hosts",
                "The fixture has three hosts, the demo has one."),
            ("R07-16-review-on-mac", "Access request that only the Mac can review",
                "No fixture sets `local_review_reason` or the answers without Allow once."),
            ("R07-17-not-confirmed", "Access request: sent, the Mac does not confirm",
                "The fixture settles each answer at once; `failNextAccessAnswer` is for the model tests only."),
            ("R07-18-unavailable", "Access requests cannot be read",
                "`AccessRequestsModel.unavailable` needs a failed read of the core; no fixture fails it."),
        ] { t.blocked(id, title, reason) }
    }

    /// R07, the risks: a delete with a production key that the command gets.
    func testR07AccessWithRisks() {
        let t = Tour(self, flow: "R07", job: "J5", Self.decisions("access-risk"))
        openRequests(t)
        let app = t.app
        let card = button(app, "Synthetic API key", "Delete live data")
        t.wait(card, 12)
        reveal(t, card)
        t.capture("R07-14-delete", "Access request for a delete: the card", both: true)
        guard press(t, card, "Access request card") else { return }
        t.wait(app.buttons["access.deny"])
        t.capture("R07-13-production", "Access request with a production credential", both: true, audit: true)
        press(t, app.buttons["Details"], "Details", above: app.buttons["access.allow-once"])
        t.captureAll("R07-15-real-value", "Access request where the command gets the key: Details open", pages: 4)
    }

    /// R01, the number on the tab: one access request through the relay, and nothing else.
    func testR01BadgeOfOneAccessRequest() {
        let t = Tour(self, flow: "R01", job: "J5", Self.decisions("access-only"))
        openRequests(t)
        t.wait(t.app.staticTexts["Waiting · 1"])
        t.capture("R01-05-one-access-request", "One access request: the list and the tab say 1")
        openOptions(t)
        t.tap(t.app.buttons["Denied"], "Denied", scrolls: false)
        t.wait(t.app.buttons["Remove filter Denied"])
        t.capture("R01-06-filtered", "A filter hides it, and the tab still says 1")
        t.tap(t.app.buttons["Show All"], "Show All", scrolls: false)
        guard openAccess(t) else { return }
        t.tap(t.app.buttons["access.deny"], "Deny", scrolls: false)
        t.wait(t.app.staticTexts["Answered on Synthetic iPhone"])
        t.back()
        t.capture("R01-07-no-badge", "After the answer: the tab has no number", state: "empty")
    }

    /// R08: an access request denied, and its page in the history.
    func testR08DenyAccess() {
        let t = Tour(self, flow: "R08", job: "J5", Self.decisions("access"))
        openRequests(t)
        let app = t.app
        guard openAccess(t) else { return }
        t.tap(app.buttons["access.deny"], "Deny", scrolls: false)
        t.wait(app.staticTexts["Answered on Synthetic iPhone"])
        t.capture("R08-01-access-denied", "Access request: denied", state: "success")
        t.back()
        let saved = button(app, "Synthetic API key", "Denied")
        reveal(t, saved)
        t.capture("R08-02-denied-in-list", "The denied access in the history")
        if press(t, saved, "History row") {
            t.wait(app.navigationBars["Access consent history"])
            t.captureAll("R08-03-access-history-detail", "History: an access request", audit: true, pages: 2)
        }
    }

    /// R09: an access request that ends on the screen. It starts at the page: the fixture lives 5 s.
    func testR09AccessExpires() {
        let t = Tour(self, flow: "R09", job: "J5", Self.decisions("access-expiry") + ["-ApassyOpen", "access:81"])
        let app = t.app
        t.wait(app.buttons["access.deny"], 15)
        t.capture("R09-01-last-seconds", "Access request in its last seconds (starts at the page)")
        t.wait(app.staticTexts["Access expired"], 15)
        t.capture("R09-02-access-expired", "Access request: expired on its page", state: "error", audit: true)
        t.back()
        let card = button(app, "Synthetic API key", "Access expired")
        reveal(t, card)
        t.capture("R09-03-expired-card", "Access request: the expired card", state: "error")
    }

    // MARK: Declarations, and the kinds without a fixture

    /// R11: an agent asks to change the declaration of a credential: cancel, approve, and deny.
    func testR11DeclarationRequest() {
        var t = Tour(self, flow: "R11", job: "J5", Self.decisions("declaration"))
        openRequests(t)
        guard openDeclaration(t, capturing: "R11-01-declaration-card") else { return }
        var app = t.app
        let approve = app.buttons["declaration.approve"]
        t.captureAll("R11-02-declaration", "Declaration request: before and after", both: true, audit: true, pages: 3)
        reveal(t, text(app, "to change how Apassy protects"), above: approve)
        t.tap(approve, "Approve Change", scrolls: false)
        t.tap(app.buttons["Cancel Face ID"], "Cancel Face ID", wait: 3, scrolls: false)
        t.capture("R11-03-check-cancelled", "Declaration request: the check was cancelled", state: "error")
        t.tap(approve, "Approve Change", scrolls: false)
        t.capture("R11-04-check-waits", "Declaration request: the check waits (a key of the Simulator signs)", state: "loading")
        t.wait(text(app, "Approved on Synthetic iPhone"), 15)
        t.capture("R11-05-approved", "Declaration request: approved", state: "success")
        t.back()
        reveal(t, button(app, "Synthetic API token", "Approved on"))
        t.capture("R11-06-approved-card", "The approved declaration in the list")

        t = Tour(self, flow: "R11", job: "J5", Self.decisions("declaration"))
        openRequests(t)
        guard openDeclaration(t) else { return }
        app = t.app
        t.tap(app.buttons["declaration.deny"], "Deny", scrolls: false)
        t.wait(text(app, "Denied on Synthetic iPhone"))
        t.capture("R11-07-denied", "Declaration request: denied", state: "success")
        t.blocked(
            "R11-09-declaration-expired", "Declaration request: expired",
            "The fixture lives 300 s and no launch argument makes it shorter.")

        t = Tour(self, flow: "R11", job: "J5", Self.decisions("declaration-new"))
        openRequests(t)
        guard openDeclaration(t) else { return }
        t.captureAll(
            "R11-08-no-declaration-before", "Declaration request: the credential had no declaration", audit: true, pages: 3)
    }

    /// R12: an agent asks for a credential: too short, saved, and dismissed.
    func testR12CredentialRequest() {
        var t = Tour(self, flow: "R12", job: "J5", Self.decisions("credential"))
        openRequests(t)
        guard openCredential(t, capturing: "R12-01-credential-card") else { return }
        var app = t.app
        t.captureAll("R12-02-credential-form", "Credential request: the empty fields", both: true, audit: true, pages: 2)
        t.type("synthetic-client\n", into: app.textFields["Client ID"], "Client ID")
        t.type("abc\n", into: app.secureTextFields["Client secret"], "Client secret")
        t.capture("R12-06-credential-too-short", "Credential request: a secret that is too short", state: "error")
        t.type("defgh\n", into: app.secureTextFields["Client secret"], "Client secret")
        t.capture("R12-03-credential-filled", "Credential request: the filled fields")
        press(t, app.buttons["credential.save"], "Save")
        t.wait(text(app, "Saved on Synthetic iPhone"), 15)
        t.capture("R12-04-credential-saved", "Credential request: saved", state: "success")

        t = Tour(self, flow: "R12", job: "J5", Self.decisions("credential"))
        openRequests(t)
        guard openCredential(t) else { return }
        app = t.app
        t.tap(app.buttons["credential.dismiss"], "Dismiss", scrolls: false)
        t.wait(text(app, "Dismissed on Synthetic iPhone"))
        t.capture("R12-05-credential-dismissed", "Credential request: dismissed", state: "success")
    }

    /// R13: a program asks to connect to the Mac.
    func testR13ConnectRequest() {
        let t = Tour(self, flow: "R13", job: "J5", Self.decisions("connect"))
        openRequests(t)
        let card = button(t.app, "Grok Bot wants to connect")
        t.wait(card, 12)
        reveal(t, card)
        t.capture("R13-01-connect-card", "Connect request: the card with its code", both: true, audit: true)
        guard press(t, card, "Connect request card") else { return }
        t.wait(text(t.app, "Compare the code"))
        t.capture("R13-02-connect-page", "Connect request: the page with its code", both: true, audit: true)
    }

    /// R14 and R20: kinds of requests and states that no launch argument reaches.
    func testR14KindsWithoutAFixture() {
        var t = Tour(self, flow: "R14", job: "J5", Self.decisions("list"))
        let companion =
            "It needs a Mac paired on Wi-Fi with a live listener. `SessionModel.preview` has the data for Xcode previews only."
        t.blocked("R14-01-companion-run-card", "Run of the Mac on Wi-Fi: the card with Deny and Review", companion)
        t.blocked("R14-02-companion-run-page", "Run of the Mac on Wi-Fi: the page", companion)
        t.blocked("R14-03-companion-run-changed", "Run of the Mac on Wi-Fi: the Mac changed this run", companion)
        t.blocked("R14-04-companion-access-card", "Access request of the Mac on Wi-Fi: Deny only", companion)
        t.blocked("R14-05-companion-sheet", "Mac on Wi-Fi: Inbox, Activity, Mac", companion)

        t = Tour(self, flow: "R20", job: "J5", Self.decisions("list"))
        t.blocked(
            "R20-01-could-not-refresh", "Requests: could not refresh",
            "No launch argument makes `questionsList` fail. It needs a real relay that does not answer.")
        t.blocked(
            "R20-02-mac-not-reached", "Requests: the Mac of the vault does not answer",
            "`setQuestionsNode(unreachable:)` is for the model tests only. It needs a real node that is off.")
        t.blocked(
            "R20-03-vault-unavailable", "Requests: one of several vaults is unavailable",
            "No launch argument gives a vault an `error`.")
        t.blocked(
            "R20-04-relay-ended", "Requests through this relay have ended",
            "`setQuestionsRelayEnded` is for the model tests only. The notice is in Settings > Devices, not in Requests.")
        t.blocked(
            "R20-05-removed", "This iPhone was removed from the requests",
            "No launch argument sets `removed`. It needs a removal on a real Mac.")
        t.blocked(
            "R20-06-history-not-read", "History could not be read",
            "No fixture fails `requestHistory` or gives a history without its key.")
        t.blocked(
            "R20-07-notification", "A notification of a request, and the list that it opens",
            "It needs APNs, or a push from outside the test. `-ApassyPreviewDecisions detail` opens the same list.")
    }

    // MARK: The demo, with Face ID

    /// R15: the demo asks the Simulator for Face ID, as a real iPhone does.
    func testR15DemoWithFaceID() {
        Tour.faceID(enrolled: false)
        defer { Tour.faceID(enrolled: false) }
        var t = Tour(self, flow: "R15", job: "J5", Tour.demo)
        openRequests(t)
        t.wait(t.app.buttons["Allow Stripe live key"])
        t.captureAll("R15-01-demo-requests", "Demo: Requests", pages: 3)
        if press(t, button(t.app, "OpenAI", "Summarize the newsletter"), "OpenAI card") {
            t.wait(t.app.buttons["access.deny"])
            t.capture("R15-02-no-face-id", "Access request on an iPhone without Face ID", state: "error", audit: true)
        }

        Tour.faceID(enrolled: true)
        t = Tour(self, flow: "R15", job: "J5", Tour.demo)
        let app = t.app
        openRequests(t)
        t.wait(app.buttons["Allow Stripe live key"])
        guard press(t, button(app, "OpenAI", "Summarize the newsletter"), "OpenAI card") else { return }
        let allow = app.buttons["access.allow-once"]
        t.wait(allow)
        t.capture("R15-03-demo-access", "Demo: access request with Face ID")
        t.tap(allow, "Allow once with Face ID", scrolls: false)
        let system = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        // iOS asks once whether the app may use Face ID.
        if system.alerts.firstMatch.waitForExistence(timeout: 3) {
            t.capture("R15-04-face-id-permission", "iOS asks whether Apassy may use Face ID", state: "confirm")
            for name in ["OK", "Allow"] where system.alerts.buttons[name].exists {
                system.alerts.buttons[name].tap()
                break
            }
            t.settle(1)
        }
        t.capture("R15-05-face-id-prompt", "The Face ID prompt of Allow once", state: "confirm")
        t.faceIDMatches(false)
        t.capture("R15-06-face-not-recognized", "Face ID did not match", state: "error")
        let cancel = system.buttons["Cancel"].firstMatch
        if cancel.waitForExistence(timeout: 2) {
            cancel.tap()
            t.settle(1)
            t.capture("R15-07-after-failed-check", "Access request after the failed check", state: "error")
            t.tap(allow, "Allow once with Face ID", scrolls: false)
        } else {
            t.blocked("R15-07-after-failed-check", "Access request after the failed check",
                "The system prompt showed no Cancel button to the test.")
        }
        t.faceIDMatches()
        t.wait(text(app, "Answered on"))
        t.capture("R15-08-demo-allowed", "Demo: access allowed once with Face ID", state: "success")
        t.back()
        if press(t, app.buttons["Allow Stripe live key"], "Allow once") {
            t.faceIDMatches()
            t.wait(text(app, "to confirm"))
            t.capture("R15-09-demo-question-sent", "Demo: the run question, answered with Face ID", state: "success")
        }
    }

    // MARK: Options, vaults, and empty states

    /// R16: the options menu, a filter, the search, and the history cleared.
    func testR16FilterSearchAndClear() {
        let t = Tour(self, flow: "R16", job: "J5", Self.decisions("list"))
        openRequests(t)
        let app = t.app
        t.wait(app.buttons["Allow OpenAI API"])
        openOptions(t)
        t.capture("R16-01-options", "The options menu of Requests", both: true, audit: true)
        t.tap(app.buttons["Denied"], "Denied", scrolls: false)
        t.wait(app.buttons["Remove filter Denied"])
        t.capture("R16-02-filter-denied", "Filter: Denied", audit: true)
        openOptions(t)
        t.tap(app.buttons["Search Requests"], "Search Requests", scrolls: false)
        t.type("Mailgun\n", into: app.librarySearchField, "Search field")
        t.capture("R16-03-search", "Search together with a filter")
        t.tap(app.buttons["Show All"], "Show All", scrolls: false)
        t.capture("R16-04-show-all", "Show All cleared the filter and the search")
        openOptions(t)
        t.tap(app.buttons["Search Requests"], "Search Requests", scrolls: false)
        t.type("zzz\n", into: app.librarySearchField, "Search field")
        t.capture("R16-05-no-match", "Search without a match", state: "empty")
        t.tap(app.buttons["library.search.done"], "Done", scrolls: false)
        openOptions(t)
        t.tap(app.buttons["Clear Personal History"], "Clear Personal History", scrolls: false)
        t.wait(app.buttons["Clear History"])
        t.capture("R16-06-clear-confirm", "Clear the history of a vault: question", state: "confirm")
        t.tap(app.buttons["Clear History"].firstMatch, "Clear History", scrolls: false)
        t.settle(1)
        t.captureAll("R16-07-history-cleared", "The list without its history", state: "success", pages: 2)
    }

    /// R17: requests of several vaults, a vault filter, and a locked vault.
    func testR17SeveralVaults() {
        var t = Tour(self, flow: "R17", job: "J5", Self.decisions("vaults"))
        openRequests(t)
        var app = t.app
        t.wait(app.buttons["Allow Cloudflare API"])
        t.captureAll("R17-01-two-vaults", "Requests of two vaults", pages: 3)
        openOptions(t)
        t.settle(1)
        // The Vault tab has the same first word as the submenu.
        let tabs = app.tabBars.firstMatch.frame
        let submenu = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Vault")).allElementsBoundByIndex
            .first { app.canTap($0) && !$0.frame.intersects(tabs) }
        if let submenu {
            t.tap(submenu, "Vault", scrolls: false)
            t.capture("R17-02-vault-menu", "The vault filter in the menu")
            t.tap(app.buttons["Work"], "Work", scrolls: false)
            t.wait(app.buttons["Remove filter Work"])
            t.capture("R17-03-filter-work", "Filter: the vault Work")
        } else {
            missed(t, "Vault filter")
        }

        t = Tour(self, flow: "R17", job: "J5", Self.decisions("locked"))
        openRequests(t)
        app = t.app
        t.wait(app.buttons["Allow Cloudflare API"])
        let unlock = app.buttons["Unlock Family"]
        reveal(t, unlock)
        t.capture("R17-04-locked-vault", "One of three vaults is locked", state: "locked")
        guard press(t, unlock, "Unlock Family") else { return }
        let field = app.secureTextFields["Passphrase"]
        t.wait(field)
        t.capture("R17-05-unlock-sheet", "Unlock the requests of a vault", state: "locked", audit: true)
        t.type("not the passphrase\n", into: field, "Passphrase")
        t.wait(text(app, "does not open this vault"))
        t.capture("R17-06-wrong-passphrase", "Wrong passphrase", state: "error")
        t.type(PreviewVaultID.passphrase + "\n", into: field, "Passphrase")
        _ = field.waitForNonExistence(timeout: 10)
        reveal(t, button(app, "Home router", "ansible-playbook"))
        t.capture("R17-07-family-open", "The requests of the unlocked vault", state: "success")
        t.blocked(
            "R17-08-locked-face-id", "Locked vaults that one Face ID opens",
            "No fixture stores the passphrase of Family behind Face ID.")
    }

    /// R18: nothing waits, nothing at all, and an iPhone that no Mac sends requests to.
    func testR18EmptyAndNotConnected() {
        var t = Tour(self, flow: "R18", job: "J5", Self.decisions("history"))
        openRequests(t)
        var app = t.app
        t.wait(app.staticTexts["No requests waiting"])
        t.capture("R18-01-nothing-waits", "Nothing waits, with a history", state: "empty", both: true, audit: true)
        openOptions(t)
        t.tap(app.buttons["Clear Personal History"], "Clear Personal History", scrolls: false)
        t.tap(app.buttons["Clear History"].firstMatch, "Clear History", scrolls: false)
        t.settle(1)
        t.capture("R18-02-empty", "Connected, without any request", state: "empty")

        t = Tour(self, flow: "R18", job: "J9", Tour.vault)
        openRequests(t)
        app = t.app
        let connect = app.buttons["Connect this iPhone"]
        t.wait(connect)
        t.capture("R18-03-not-connected", "Requests without a connected Mac", state: "empty", both: true, audit: true)
        openOptions(t)
        t.capture("R18-04-options-not-connected", "The options menu without a connected Mac")
        // The page below the open menu has the same button.
        guard let entry = onTop(app, "Connect this iPhone") else {
            missed(t, "Connect this iPhone")
            return
        }
        t.tap(entry, "Connect this iPhone", scrolls: false)
        t.wait(app.textFields["Name of this iPhone"])
        t.capture("R18-05-connect", "Connect this iPhone, from Requests")
    }

    /// R22: the three ends of a question in the history.
    func testR22HistoryDetails() {
        let t = Tour(self, flow: "R22", job: "J5", Self.decisions("history"))
        openRequests(t)
        let app = t.app
        for (id, title, credential) in [
            ("R22-01-history-allowed", "History: allowed once", "GitHub read token"),
            ("R22-02-history-not-confirmed", "History: not confirmed, production", "Deploy token"),
            ("R22-03-history-denied", "History: denied", "Mailgun key"),
        ] {
            guard press(t, button(app, credential), credential) else { continue }
            t.wait(app.navigationBars["Request history"])
            t.captureAll(id, title, audit: id.hasPrefix("R22-01"), pages: 2)
            t.back()
        }
    }

    // MARK: Agents

    /// R30: from the Agents tab to the report of a Mac, and to an agent.
    func testR30AgentsReportAndAgent() {
        let t = Tour(self, flow: "R30", job: "J6", Self.agents("list"))
        openAgents(t)
        t.wait(mac(t.app, "Mac mini"), 15)
        t.captureAll("R30-01-agents", "Agents: the agents of each Mac, by vault", both: true, audit: true, pages: 2)
        guard press(t, mac(t.app, "Mac mini"), "Mac mini") else { return }
        t.wait(t.app.navigationBars["Mac mini"])
        t.captureAll("R30-02-mac-report", "The report of a Mac", both: true, audit: true, pages: 4)
        guard press(t, t.app.row("Claude Code, Mac mini"), "Claude Code") else { return }
        t.wait(t.app.navigationBars["Claude Code"])
        t.captureAll("R30-03-agent", "An agent: access, rules, activity, runs", both: true, audit: true, pages: 6)
    }

    /// R31: remove an exception that limits an agent.
    func testR31RemoveANeverException() {
        let t = Tour(self, flow: "R31", job: "J6", Self.agents("list"))
        openAgents(t)
        let app = t.app
        guard press(t, app.row("Codex, Mac mini"), "Codex") else { return }
        t.wait(app.navigationBars["Codex"])
        let remove = app.buttons["Lift block: Stripe live key"]
        reveal(t, remove)
        t.capture("R31-01-agent-with-never", "An agent with a Never exception")
        press(t, remove, "Lift block")
        t.wait(app.alerts.firstMatch)
        t.capture("R31-02-remove-confirm", "Remove a Never exception: question", state: "confirm", both: true)
        t.tap(app.alerts.buttons["Cancel"], "Cancel", scrolls: false)
        press(t, remove, "Lift block")
        t.tap(app.alerts.buttons["Lift block"], "Lift block", scrolls: false)
        t.wait(app.staticTexts["Block lifted on Mac mini."])
        t.capture("R31-03-removed", "The exception is removed (a key of the Simulator signs)", state: "success")
    }

    /// R32: Settings > Agent Access, an agent with "only these items", and a disconnected agent.
    func testR32AgentAccessInSettings() {
        let t = Tour(self, flow: "R32", job: "J6", Self.agents("list"))
        let app = t.app
        t.tap(app.buttons["Settings"].firstMatch, "Settings", wait: 20, scrolls: false)
        press(t, app.row("Agent Access"), "Agent Access")
        t.wait(app.navigationBars["Agent Access"])
        t.wait(mac(app, "MacBook Pro"), 15)
        t.capture("R32-01-agent-access", "Settings > Agent Access")
        guard press(t, mac(app, "MacBook Pro"), "MacBook Pro of Work") else { return }
        t.wait(app.navigationBars["MacBook Pro"])
        t.captureAll("R32-02-shortened-report", "A report that was shortened", pages: 3)
        if press(t, app.row("Release bot, MacBook Pro"), "Release bot") {
            t.wait(app.navigationBars["Release bot"])
            t.captureAll("R32-03-disconnected-agent", "A disconnected agent", pages: 2)
            t.back()
        }
        guard press(t, app.row("Claude Code, MacBook Pro"), "Claude Code") else { return }
        t.wait(app.navigationBars["Claude Code"])
        t.captureAll("R32-04-only-these-items", "An agent that sees only these items", audit: true, pages: 4)
        guard press(t, app.buttons["Remove access: Deploy key"], "Remove access") else { return }
        t.wait(app.alerts.firstMatch)
        t.capture("R32-05-remove-only-confirm", "Remove an Only item: question", state: "confirm")
        t.tap(app.alerts.buttons["Remove access"], "Remove access", scrolls: false)
        t.wait(app.staticTexts["Access removed on MacBook Pro."])
        t.capture("R32-06-only-removed", "The Only item is removed", state: "success")
    }

    /// R33: a Mac that has not reported for three days.
    func testR33OutdatedReport() {
        let t = Tour(self, flow: "R33", job: "J6", Self.agents("list"))
        openAgents(t)
        let app = t.app
        guard press(t, button(app, "MacBook Pro", "Outdated"), "MacBook Pro, Outdated") else { return }
        t.wait(app.navigationBars["MacBook Pro"])
        t.captureAll("R33-01-outdated-report", "A report over 24 hours old", state: "offline", audit: true, pages: 3)
        guard press(t, app.row("CI on GitHub, MacBook Pro"), "CI on GitHub") else { return }
        t.wait(app.navigationBars["CI on GitHub"])
        t.captureAll("R33-02-outdated-agent", "An agent of an outdated report", state: "offline", pages: 4)
    }

    /// R34: a removal that the iPhone cannot verify, and one on a vault that is not selected. The
    /// fixtures open the agent when the Agents tab opens.
    func testR34RemovalThatIsNotCertain() {
        var t = Tour(self, flow: "R34", job: "J6", Self.agents("unverified"))
        openAgents(t)
        t.wait(t.app.navigationBars["Claude Code"], 15)
        let line = text(t.app, "Not applied, or unknown.")
        t.wait(line)
        reveal(t, line)
        t.capture("R34-01-removal-unverified", "Removal: not applied, or unknown (opens at the agent)", state: "error")

        t = Tour(self, flow: "R34", job: "J6", Self.agents("othervault"))
        openAgents(t)
        t.wait(t.app.navigationBars["Claude Code"], 15)
        press(t, t.app.buttons["Remove access: Deploy key"], "Remove access")
        t.wait(t.app.alerts.firstMatch)
        t.capture("R34-02-other-vault-confirm", "Removal in a vault that is not selected (opens at the agent)", state: "confirm")
        t.tap(t.app.alerts.buttons["Remove access"], "Remove access", scrolls: false)
        t.wait(t.app.staticTexts["Access removed on MacBook Pro."])
        t.capture("R34-03-other-vault-removed", "Removed in a vault that is not selected", state: "success")
        t.blocked(
            "R34-04-select-vault-first", "The exception of a vault that must be selected first",
            "The `othervault` fixture lets the preview read the keys, so the line “Select Work on this iPhone…” never shows.")
    }

    /// R35: the Agents tab while no Mac publishes its agents to this iPhone.
    func testR35AgentsWithoutAReport() {
        var t = Tour(self, flow: "R35", job: "J6", Tour.vault)
        openAgents(t)
        t.wait(t.app.buttons["Connect this iPhone"])
        t.capture("R35-01-agents-not-connected", "Agents without a connected Mac", state: "empty", both: true, audit: true)

        t = Tour(self, flow: "R35", job: "J6", Self.decisions("list"))
        openAgents(t)
        let open = t.app.buttons["Open Requests"]
        t.wait(open)
        t.capture("R35-02-agents-no-report", "Agents: requests arrive, but no report", state: "empty")
        t.tap(open, "Open Requests", scrolls: false)
        t.capture("R35-03-open-requests", "Open Requests leads to the Requests tab")
        for (id, title, reason) in [
            ("R35-04-agents-failed", "Apassy cannot read the agents", "`failNextFeedList` is for the model tests only."),
            ("R35-05-no-report-of-a-mac", "A Mac without a report, or with one that does not open",
                "Each Mac of `sampleFeed` has a report."),
            ("R35-06-vault-problem", "The reports of a vault cannot be refreshed",
                "`sampleFeed` sets no `error` and no `relayEnded`."),
            ("R35-07-update-the-mac", "A Mac too old for a removal from the iPhone",
                "Each Mac of `sampleFeed` has `checksNames`."),
            ("R35-08-removal-refused", "The Mac refused the removal, or did not answer",
                "The fixtures script only an applied and an unverified outcome."),
        ] { t.blocked(id, title, reason) }
    }

    // MARK: The largest text

    /// The same evidence IDs as at the standard size; the file names end with AX5.
    func testR40LargestTextRequests() {
        var t = Tour(self, flow: "R01", job: "J5", Self.decisions("list"), textSize: .largest)
        openRequests(t)
        t.wait(t.app.staticTexts["Waiting · 2"])
        t.captureAll("R01-02-waiting-and-history", "Requests: waiting, then history", audit: true, pages: 5)

        t = Tour(self, flow: "R06", job: "J5", Tour.design, textSize: .largest)
        openRequests(t)
        let risk = button(t.app, "Stripe · Payments API key", "payments work in Mercury")
        t.wait(risk, 20)
        if press(t, risk, "Mercury card", steps: 32) {
            t.captureAll(
                "R06-03-another-projects-key", "Run question: delete with a key of another project", audit: true, pages: 6)
        }

        t = Tour(self, flow: "R07", job: "J5", Self.decisions("access"), textSize: .largest)
        openRequests(t)
        if openAccess(t, steps: 32) {
            t.captureAll("R07-02-access-request", "Access request: read, development, three hosts", audit: true, pages: 6)
        }
    }

    func testR41LargestTextDeclarationAndAgents() {
        var t = Tour(self, flow: "R11", job: "J5", Self.decisions("declaration"), textSize: .largest)
        openRequests(t)
        if openDeclaration(t, steps: 32) {
            t.captureAll("R11-02-declaration", "Declaration request: before and after", audit: true, pages: 7)
        }

        t = Tour(self, flow: "R30", job: "J6", Self.agents("list"), textSize: .largest)
        openAgents(t)
        t.wait(mac(t.app, "Mac mini"), 15)
        t.captureAll("R30-01-agents", "Agents: the agents of each Mac, by vault", audit: true, pages: 3)
        guard press(t, mac(t.app, "Mac mini"), "Mac mini", steps: 32) else { return }
        guard press(t, t.app.row("Claude Code, Mac mini"), "Claude Code", steps: 32) else { return }
        t.wait(t.app.navigationBars["Claude Code"])
        t.captureAll("R30-03-agent", "An agent: access, rules, activity, runs", audit: true, pages: 6)
    }

    // MARK: Notifications

    /// R19: notifications are off. The last method by its name: the Simulator keeps the answer, and
    /// the row of every other method would change with it.
    func testR99NotificationsAreOff() {
        let t = Tour(self, flow: "R19", job: "J5", Self.decisions("list"))
        openRequests(t)
        let app = t.app
        let row = app.buttons["requests.notificationsOff"]
        t.wait(row)
        t.capture("R19-01-notifications-off", "Requests: notifications are off")
        guard t.tap(row, "Notifications are off, Turn On", scrolls: false) else { return }
        let system = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        if system.alerts.firstMatch.waitForExistence(timeout: 6) {
            t.capture("R19-02-ios-permission", "iOS asks for the permission", state: "confirm")
            let refuse = system.alerts.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Don")).firstMatch
            if refuse.exists { refuse.tap() }
        } else {
            t.blocked("R19-02-ios-permission", "iOS asks for the permission", "iOS showed no permission alert in this run.")
        }
        t.wait(text(app, "Open Settings"))
        t.capture("R19-03-permission-refused", "Requests after the refusal: Open Settings", state: "error")
        t.captureAll("R19-04-refused-notice", "The notice after the refusal", state: "error", pages: 3)
        t.blocked(
            "R19-05-alerts-pending", "Alerts are off, a locked vault keeps its registration",
            "It needs a push token, which the Simulator gets only from APNs.")
    }

    // MARK: Ways

    private func openRequests(_ t: Tour) {
        t.tap(t.app.tabBars.buttons["Requests"], "Requests tab", wait: 20, scrolls: false)
        t.wait(t.app.buttons["Request options"])
        // The fixtures arrive after the tabs.
        t.settle(1.5)
    }

    private func openAgents(_ t: Tour) {
        t.tap(t.app.tabBars.buttons["Agents"], "Agents tab", wait: 20, scrolls: false)
        t.settle(1)
    }

    private func openOptions(_ t: Tour) {
        t.tap(t.app.buttons["Request options"], "Request options", scrolls: false)
    }

    private func openStripe(_ t: Tour) -> Bool {
        guard press(t, button(t.app, "Stripe live", "List the last payouts"), "Stripe live card") else { return false }
        return t.wait(t.app.buttons["Deny with comment"])
    }

    private func openAccess(_ t: Tour, capturing id: String? = nil, steps: Int = 14) -> Bool {
        let card = button(t.app, "Synthetic API key", "Read data")
        t.wait(card, 12)
        if let id {
            reveal(t, card, steps: steps)
            t.capture(id, "Access request: the card")
        }
        guard press(t, card, "Access request card", steps: steps) else { return false }
        return t.wait(t.app.navigationBars["Access request"])
    }

    private func openDeclaration(_ t: Tour, capturing id: String? = nil, steps: Int = 14) -> Bool {
        let card = button(t.app, "Synthetic API token", "to Development")
        t.wait(card, 12)
        if let id {
            reveal(t, card, steps: steps)
            t.capture(id, "Declaration request: the card")
        }
        guard press(t, card, "Declaration request card", steps: steps) else { return false }
        return t.wait(t.app.navigationBars["Declaration request"])
    }

    private func openCredential(_ t: Tour, capturing id: String? = nil) -> Bool {
        let card = button(t.app, "Synthetic OAuth client", "Asks you for this credential")
        t.wait(card, 12)
        if let id {
            reveal(t, card)
            t.capture(id, "Credential request: the card")
        }
        guard press(t, card, "Credential request card") else { return false }
        return t.wait(t.app.buttons["credential.save"])
    }

    // MARK: Elements

    /// The first button whose label has every one of `parts`. A card or a row is one button.
    private func button(_ app: XCUIApplication, _ parts: String...) -> XCUIElement {
        let all = parts.map { NSPredicate(format: "label CONTAINS %@", $0) }
        return app.buttons.matching(NSCompoundPredicate(andPredicateWithSubpredicates: all)).firstMatch
    }

    private func text(_ app: XCUIApplication, _ part: String) -> XCUIElement { app.anything(containing: part) }

    private func starting(_ app: XCUIApplication, _ start: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", start)).firstMatch
    }

    /// The main answer on the page of a question.
    private func allowOnce(_ app: XCUIApplication) -> XCUIElement { app.button(containing: "Allow once with") }

    /// A Mac with a current report. Of the two Macs named "MacBook Pro" only one has one.
    private func mac(_ app: XCUIApplication, _ name: String) -> XCUIElement {
        app.buttons.matching(
            NSPredicate(
                format: "label CONTAINS %@ AND label CONTAINS %@ AND NOT (label CONTAINS %@)", name, "automatic", "Outdated")
        ).firstMatch
    }

    /// A field of several lines is a text view for XCTest, or a text field.
    private func commentField(_ app: XCUIApplication) -> XCUIElement {
        let field = app.textFields["Comment to the agent"]
        return field.waitForExistence(timeout: 2) ? field : app.textViews.firstMatch
    }

    /// The button named `label` that a tap reaches: the page below a sheet can have the same one.
    private func onTop(_ app: XCUIApplication, _ label: String) -> XCUIElement? {
        app.buttons.matching(NSPredicate(format: "label == %@", label)).allElementsBoundByIndex.last { app.canTap($0) }
    }

    // MARK: Movement

    /// Move the list in short steps until the middle of `element` is free: below the top bar, and above
    /// the tab bar, or above `bar`, the fixed answers of a page. XCTest calls a row under such a bar
    /// hittable, but the bar takes the tap, and here that tap could answer a request.
    @discardableResult
    private func reveal(_ t: Tour, _ element: XCUIElement, above bar: XCUIElement? = nil, steps: Int = 14) -> Bool {
        let app = t.app
        for step in 0...steps {
            var goesUp = false
            if element.exists {
                let place = element.frame
                var limit = app.frame.height * 0.82
                if let bar, bar.exists { limit = min(limit, bar.frame.minY - place.height / 2) }
                if place.midY > 120, place.midY < limit { return true }
                goesUp = place.midY <= 120
            }
            if step == steps { break }
            let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: goesUp ? 0.35 : 0.65))
            let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: goesUp ? 0.6 : 0.4))
            start.press(forDuration: 0.05, thenDragTo: end, withVelocity: .default, thenHoldForDuration: 0.1)
        }
        return false
    }

    /// Scroll to an element, then tap it. A missed one is recorded, and nothing else is tapped.
    @discardableResult
    private func press(
        _ t: Tour, _ element: XCUIElement, _ name: String, above bar: XCUIElement? = nil, steps: Int = 14
    ) -> Bool {
        _ = element.waitForExistence(timeout: 4)
        guard reveal(t, element, above: bar, steps: steps) else { return missed(t, name) }
        return t.tap(element, name, scrolls: false)
    }

    @discardableResult
    private func missed(_ t: Tour, _ name: String) -> Bool {
        t.tap(t.app.buttons["tour.missing"], name, wait: 0.1, scrolls: false)
    }
}
