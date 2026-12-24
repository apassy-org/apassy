import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
@Suite struct ConnectTests {
    private static let fixturesURL = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/connect.json")

    private func testCore(_ fixture: String) async throws -> FakeConnect {
        let fake = try FakeConnect(fixtures: Data(contentsOf: Self.fixturesURL), initial: fixture)
        await fake.install()
        return fake
    }

    private func load(_ model: ConnectModel, fixture: String, from fake: FakeConnect) async {
        await fake.select(fixture)
        await model.reload()
    }

    private func eventually(_ condition: () -> Bool) async throws {
        for _ in 0..<100 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(condition())
    }

    private func check(_ attempt: UInt64 = 1, subject: String = "account") -> OwnerCheck {
        OwnerCheck(
            checkID: "test-check-\(attempt)", attempt: attempt, question: nil, method: .touchID,
            title: "Confirm the account action", reason: "Confirm the account action.",
            fresh: true, allowPassphrase: true, error: nil, subject: subject
        )
    }

    @Test(arguments: [
        ("account_none", nil), ("account_loading", nil), ("account_locked", AccountAction.unlock),
        ("account_signed_out", .signIn), ("account_unreachable", .refresh), ("account_removed", .forget),
        ("account_other_vault", .forgetOtherVault),
        ("account_old", .forgetOld), ("account_open", nil), ("account_unsupported", nil),
        ("account_future_state", nil), ("plan_none", .choosePlan), ("plan_pending", .checkAgain),
        ("plan_active", .manageBilling), ("plan_trialing", .manageBilling), ("plan_past_due", .manageBilling),
        ("plan_read_only", .choosePlan), ("plan_suspended", .manageBilling),
        ("recovery_unseen", .newCode), ("recovery_changed", .acknowledgeCode)
    ] as [(String, AccountAction?)])
    func fixtureHasExpectedSingleNoticeAction(_ fixture: String, _ action: AccountAction?) async throws {
        let fake = try await testCore(fixture)
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.reload()
        let snapshot = try #require(model.snapshot)
        let notice = snapshot.stateNotice ?? snapshot.recoveryNotice ?? snapshot.plan?.notice
        #expect(notice?.action == action)
        if fixture == "account_future_state" {
            #expect(notice?.text == snapshot.text)
        }
    }

    /// The codes of `connect.md`, Errors, that the account sheets can show.
    static let contractCodes = [
        "busy", "locked", "not_found", "changed", "invalid_input", "unavailable", "cancelled", "expired",
        "wrong_passphrase", "owner_check_failed", "network", "limit", "removed", "signed_out", "plan_needed",
        "not_ready", "exists", "io",
    ]
    static let sheets: [AccountSheet] = [.create, .join, .recover, .plans, .portal, .signOut, .newCode, .delete, .forget]

    @Test func everyContractCodeHasItsOwnSentence() {
        let generic = AccountFailure.text(sheet: .create, code: "internal", text: nil)
        for sheet in Self.sheets {
            for code in Self.contractCodes {
                let text = AccountFailure.text(sheet: sheet, code: code, text: "Core text.")
                #expect(text != generic, "\(sheet) \(code)")
                #expect(text != "Core text.", "\(sheet) \(code)")
            }
        }
    }

    @Test(arguments: [AccountSheet.create, .recover, .signOut, .newCode, .delete, .forget])
    func anExpiredOwnerCheckSaysTheTimeRanOut(_ sheet: AccountSheet) {
        #expect(AccountFailure.text(sheet: sheet, code: "expired", text: nil) == "The time to confirm ran out. Try again.")
        #expect(AccountFailure.text(sheet: sheet, code: "cancelled", text: nil) != "The time to confirm ran out. Try again.")
    }

    @Test func anUnknownCodeShowsItsTextAsOneLine() {
        #expect(AccountFailure.text(sheet: .create, code: "future_code", text: "New\nreason.") == "New reason.")
        #expect(AccountFailure.text(sheet: .create, code: "future_code", text: "  ")
                == "Apassy could not finish this action. Try again.")
        #expect(AccountFailure.isFinal(sheet: .forget, code: "removed"))
        #expect(!AccountFailure.isFinal(sheet: .forget, code: "expired"))
    }

    @Test func aFailedFlowKeepsTheCoreTextForAnUnknownCode() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.newCode)
        // The fixture's `account_new_code` returns attempt 1.
        await fake.transport.register(op: "account") { _, _ in
            """
            {"ok":true,"result":{"state":"open","devices":[],"recovery":"ok","shared_vaults":0,"synced_vaults":0,
            "only_device":false,"can_recover":false,"flow":{"attempt":1,"kind":"new_code","step":"failed",
            "error":{"code":"expired","text":"Core text."}}}}
            """
        }
        await model.newCode()
        await model.reload()
        #expect(model.errorCode == "expired")
        #expect(model.errorText == "Core text.")
        model.retrySheet()
        #expect(model.errorText == nil)
    }

    @Test func theAccountContractShapeOfPR2Decodes() throws {
        let json = """
            {"attempt":1,"kind":"link","step":"compare","words":["one"],"join":{"id":"42","device":"Other Mac"},
            "url":null,"expires_at":1764875000,"plans":null,"deleted_copies":null,"has_remote_vaults":null,
            "waiting_change_vault":"Work","waiting_change_count":2,"error":null}
            """
        let flow = try JSONDecoder().decode(AccountFlow.self, from: Data(json.utf8))
        #expect(flow.join?.id == "42")
        #expect(flow.waitingChangeCount == 2)
        #expect(flow.waitingChangeWarning == "The latest changes of “Work” and 1 other vault are only on this Mac.")
    }

    @Test(arguments: [
        ("", "The latest changes of “Work” are only on this Mac."),
        (#","waiting_change_count":2"#, "The latest changes of “Work” and 1 other vault are only on this Mac."),
        (#","waiting_change_count":3"#, "The latest changes of “Work” and 2 other vaults are only on this Mac.")
    ])
    func signOutListsVaultsWithWaitingChanges(_ count: String, _ expected: String) throws {
        let json = """
            {"attempt":1,"kind":"sign_out","step":"working","waiting_change_vault":"Work"\(count)}
            """
        let flow = try JSONDecoder().decode(AccountFlow.self, from: Data(json.utf8))
        #expect(flow.waitingChangeWarning == expected)
    }

    @Test func codeInputUsesAnErasableRequestAndKeepsAllLines() throws {
        let fixture = "first line\nsecond \"line\" \\ test\u{0000} Ł"
        let request = try AccountRequest(op: "account_recover", account_id: "example-account")
            .bytes(code: AccountCodeInput(fixture))
        struct Input: Decodable, Sendable {
            let code: String
        }
        let decoded = try request.consume { bytes in
            try JSONDecoder().decode(Input.self, from: Data(bytes.dropLast()))
        }
        #expect(decoded.code == fixture)
        #expect(throws: CoreError.self) { try request.consume { _ in true } }
    }

    @Test(arguments: ["close", "lock", "lock click", "saved"])
    func recoveryCodeEndsWithItsSheet(_ end: String) async throws {
        let fake = try await testCore("flow_create_show_code")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.create)
        await model.create(name: "Test Account", device: "Test Mac")
        let attempt = try #require(model.flow?.attempt)
        let reply = try await model.secret(attempt, kind: .recoveryCode)
        #expect(!(try AccountSecretKind.recoveryCode.takeCode(from: reply)).isEmpty)
        await #expect(throws: CoreError.self) {
            try await model.secret(attempt, kind: .recoveryCode)
        }
        switch end {
        case "close":
            await fake.select("recovery_unseen")
            model.dismissSheet()
            await model.reload()
            #expect(model.snapshot?.recoveryNotice?.action == .newCode)
        case "lock":
            await fake.transport.simulateAutoLock()
            await model.receive(CoreEvent(topics: ["session"]))?.value
        case "lock click":
            model.setLocking(true)
        default:
            await model.acknowledgeCode(attempt: attempt)
        }
        #expect(model.sheet == nil)
        #expect(model.flow == nil)
        #expect(fake.calls.contains("account_recovery_seen") == (end == "saved"))
        #expect(fake.calls.filter { $0 == "account_secret" }.count == 1)
    }

    @Test(arguments: ["https://example.test/checkout", "http://example.test/checkout", "https:invalid",
                      "https://user@example.test/checkout"])
    func onlyAnHTTPSPaymentPageOpensAutomaticallyOnce(_ url: String) async throws {
        var fixtures = try String(contentsOf: Self.fixturesURL, encoding: .utf8)
        fixtures = fixtures.replacingOccurrences(of: "https://example.test/checkout", with: url)
        let fake = try FakeConnect(fixtures: Data(fixtures.utf8), initial: "account_open")
        await fake.install()
        var urls: [URL] = []
        let current = ConnectModel(
            core: MacCore(transport: fake.transport), openURL: { urls.append($0) },
            now: { Date(timeIntervalSince1970: 1) }
        )
        await current.showPane()
        current.show(.plans)
        let offer = AccountPlanOffer(id: "personal", name: "Personal", interval: "month", price: "€3.00")
        await fake.select("flow_checkout_open_url")
        await current.checkout(offer)
        await current.reload()
        await load(current, fixture: "flow_join_waiting", from: fake)
        let allowed = url == "https://example.test/checkout"
        #expect(urls.map(\.absoluteString) == (allowed ? [url] : []))
    }

    @Test func theWaitingPaymentPageOpensOnlyOnce() async throws {
        let fake = try await testCore("account_open")
        var urls: [URL] = []
        let model = ConnectModel(
            core: MacCore(transport: fake.transport), openURL: { urls.append($0) },
            now: { Date(timeIntervalSince1970: 1) }
        )
        await model.showPane()
        model.show(.plans)
        await fake.select("flow_checkout_open_url")
        await model.checkout(.init(id: "personal", name: "Personal", interval: "month", price: "€3.00"))
        await fake.transport.register(op: "account") { _, _ in
            """
            {"ok":true,"result":{"state":"open","name":"Test Account","account_id":"example-account",
            "devices":[],"recovery":"ok","shared_vaults":0,"synced_vaults":0,"only_device":false,
            "can_recover":false,"flow":{"attempt":1,"kind":"checkout","step":"waiting",
            "url":"https://example.test/checkout","expires_at":1764875000}}}
            """
        }
        await model.reload()
        #expect(urls.count == 1)
        // Contract: a URL opens only at `open_url`, once for each attempt. No new checkout starts.
        #expect(!model.canReopenPayment)
        await model.reopenPayment()
        #expect(urls.count == 1)
        #expect(model.errorCode == nil)
        #expect(fake.calls.filter { $0 == "account_checkout" }.count == 1)
    }

    @Test func pendingPlanWithoutAKnownPageStartsNoCheckout() async throws {
        let fake = try await testCore("plan_pending")
        var urls: [URL] = []
        let model = ConnectModel(core: MacCore(transport: fake.transport), openURL: { urls.append($0) })
        await model.showPane()
        let plan = try #require(model.snapshot?.plan)
        #expect(model.notice(for: plan)?.action == .checkAgain)
        await model.reopenPayment()
        #expect(model.sheet == nil)
        #expect(urls.isEmpty)
        #expect(!fake.calls.contains("account_plans"))
        #expect(!fake.calls.contains("account_checkout"))
    }

    @Test func closedPaymentPageDoesNotBlockOtherActions() async throws {
        let fake = try await testCore("account_open")
        var urls: [URL] = []
        let model = ConnectModel(
            core: MacCore(transport: fake.transport), openURL: { urls.append($0) },
            now: { Date(timeIntervalSince1970: 1) }
        )
        await model.showPane()
        model.show(.plans)
        await fake.select("flow_checkout_open_url")
        await model.checkout(.init(id: "personal", name: "Personal", interval: "month", price: "€3.00"))
        #expect(urls.count == 1)
        model.dismissSheet(cancel: false)
        await model.reload()
        #expect(model.sheet == nil)
        #expect(model.paymentFlow?.kind == "checkout")
        #expect(!fake.calls.contains("account_cancel"))
        let plan = try JSONDecoder().decode(AccountPlan.self, from: Data(#"""
            {"id":"personal","name":"Personal","status":"pending","can_buy":true,"can_manage":false}
            """#.utf8))
        // The page was opened once for this attempt; the row checks again instead of opening it again.
        #expect(model.notice(for: plan)?.action == .checkAgain)
        await model.reopenPayment()
        #expect(urls.count == 1)

        // Another action opens its sheet and asks to close the payment first.
        model.show(.newCode)
        #expect(model.sheet == .newCode)
        #expect(model.paymentBlocksSheet)
        await model.newCode()
        #expect(!fake.calls.contains("account_new_code"))
        model.dismissSheet()
        await #expect(throws: AccountSyncError.self) { try await model.link() }
        #expect(!fake.calls.contains("account_link"))

        model.show(.newCode)
        await model.endPayment()
        #expect(fake.calls.contains("account_cancel"))
        await fake.select("account_open")
        #expect(model.paymentFlow == nil)
        #expect(!model.paymentBlocksSheet)
        await model.newCode()
        #expect(fake.calls.contains("account_new_code"))
        model.dismissSheet()
        _ = try await model.link()
        #expect(fake.calls.contains("account_link"))
    }

    private func session(unlockID: String?, path: String = "/tmp/apassy-test/Personal.apassy") -> String {
        let unlock = #","unlock_id":"# + (unlockID.map { "\"\($0)\"" } ?? "null")
        return """
            {"ok":true,"result":{"state":"unlocked","vault":{"name":"Personal","path":"\(path)"},\
            "touch_id_unlock":false\(unlock)}}
            """
    }

    private func useSession(_ fake: FakeConnect, unlockID: String?, path: String = "/tmp/apassy-test/Personal.apassy") async {
        let reply = session(unlockID: unlockID, path: path)
        await fake.transport.register(op: "session") { _, _ in reply }
    }

    @Test func stoppingThePaymentContinuesChooseAPlan() async throws {
        let fake = try await testCore("flow_checkout_open_url")
        let model = ConnectModel(core: MacCore(transport: fake.transport), now: { Date(timeIntervalSince1970: 1) })
        await model.showPane()
        model.show(.plans)
        await model.choosePlan()
        #expect(model.paymentBlocksSheet)
        #expect(model.errorCode == nil)
        #expect(!fake.calls.contains("account_plans"))
        await model.endPayment()
        #expect(model.paymentFlow == nil)
        #expect(model.errorCode == nil)
        #expect(!model.paymentBlocksSheet)
        #expect(fake.calls.contains("account_cancel"))
        #expect(fake.calls.contains("account_plans"))
        #expect(model.sheet == .plans)
    }

    @Test func aFailedStopKeepsThePayment() async throws {
        let fake = try await testCore("flow_checkout_open_url")
        let model = ConnectModel(core: MacCore(transport: fake.transport), now: { Date(timeIntervalSince1970: 1) })
        await model.showPane()
        await fake.transport.register(op: "account_cancel") { fake, _ in try fake.failure("unavailable", "Offline.") }
        model.show(.newCode)
        await model.endPayment()
        #expect(model.paymentFlow?.attempt == 1)
        #expect(model.paymentBlocksSheet)
        #expect(model.message != nil)
        await model.reload()
        #expect(model.paymentFlow?.attempt == 1)
    }

    @Test func aPaymentWithoutAPageOffersCheckAgain() async throws {
        let fake = try await testCore("account_open")
        var urls: [URL] = []
        let model = ConnectModel(core: MacCore(transport: fake.transport), openURL: { urls.append($0) })
        await fake.transport.register(op: "account") { _, _ in
            """
            {"ok":true,"result":{"state":"open","devices":[],"recovery":"ok","shared_vaults":0,"synced_vaults":0,
            "only_device":false,"can_recover":false,"plan":{"id":"personal","name":"Personal","status":"pending",
            "can_buy":true,"can_manage":false},"flow":{"attempt":4,"kind":"checkout","step":"waiting"}}}
            """
        }
        await model.showPane()
        #expect(model.paymentFlow?.attempt == 4)
        let plan = try #require(model.snapshot?.plan)
        #expect(model.notice(for: plan)?.action == .checkAgain)
        await model.reopenPayment()
        #expect(urls.isEmpty)
        #expect(!fake.calls.contains("account_checkout"))
    }

    @Test func aMergedLockAndUnlockClosesTypedCodeForms() async throws {
        let fake = try await testCore("account_none")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await useSession(fake, unlockID: "first")
        await model.showPane()
        await model.receive(CoreEvent(topics: ["session"]))?.value
        model.show(.recover)
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == .recover)
        // A lock and an unlock in one reload: same state and vault, another unlock.
        await useSession(fake, unlockID: "second")
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == nil)
    }

    @Test func theLockClickPushEndsTheSheetAndTheNextUnlockKeepsItClosed() async throws {
        let fake = try await testCore("account_none")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await useSession(fake, unlockID: "first")
        await model.showPane()
        await model.receive(CoreEvent(topics: ["session"]))?.value
        model.show(.join)
        // While a lock click pushes its last change, the session is unlocked without an unlock ID.
        await useSession(fake, unlockID: nil)
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == nil)
        await useSession(fake, unlockID: "second")
        await model.receive(CoreEvent(topics: ["session"]))?.value
        model.show(.recover)
        await useSession(fake, unlockID: "second")
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == .recover)
    }

    @Test func withoutAnUnlockIDTypedCodeFormsClose() async throws {
        let fake = try await testCore("account_none")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await useSession(fake, unlockID: nil)
        await model.showPane()
        await model.receive(CoreEvent(topics: ["session"]))?.value
        model.show(.join)
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == nil)
        #expect(!fake.calls.contains("account_cancel"))
    }

    @Test func anotherVaultEndsTheAccountSheet() async throws {
        let fake = try await testCore("flow_create_show_code")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await useSession(fake, unlockID: "first")
        await model.receive(CoreEvent(topics: ["session"]))?.value
        await model.showPane()
        model.show(.create)
        await model.create(name: "Test Account", device: "Test Mac")
        #expect(model.flow?.step == "show_code")
        await useSession(fake, unlockID: "first", path: "/tmp/apassy-test/Work.apassy")
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == nil)
        #expect(model.flow == nil)
    }

    @Test func lockingReadsTheSessionDirectly() async throws {
        let fake = try await testCore("flow_link_compare")
        let session = SessionModel(core: MacCore(transport: fake.transport))
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        model.follow(session)
        let attempt = try await model.link()
        await fake.transport.register(op: "lock") { fake, _ in
            try fake.success(Session(state: .locked, vault: nil, touchIDUnlock: false))
        }
        await fake.transport.registerCallGate(op: "lock") { _, _ in
            try await Task.sleep(for: .milliseconds(150))
            return nil
        }
        await session.load()
        let lock = Task { await session.lock() }
        try await eventually { session.isLocking }
        // The model's own flag is clear; the session still locks.
        model.setLocking(false)
        await #expect(throws: CoreError.self) { try await model.secret(attempt, kind: .linkCode) }
        await model.refresh()
        await model.signIn()
        await lock.value
        #expect(!fake.calls.contains("account_refresh"))
        #expect(!fake.calls.contains("account_sign_in"))
        #expect(!fake.calls.contains("account_secret"))
    }

    @Test func aPaymentPageThatNoSheetOpenedOpensOnceByHand() async throws {
        let fake = try await testCore("flow_checkout_open_url")
        var urls: [URL] = []
        let model = ConnectModel(
            core: MacCore(transport: fake.transport), openURL: { urls.append($0) },
            now: { Date(timeIntervalSince1970: 1) }
        )
        await model.showPane()
        #expect(urls.isEmpty)
        let plan = try JSONDecoder().decode(AccountPlan.self, from: Data(#"""
            {"id":"personal","name":"Personal","status":"pending","can_buy":true,"can_manage":false}
            """#.utf8))
        #expect(model.canReopenPayment)
        #expect(model.notice(for: plan)?.action == .reopenPayment)
        await model.reopenPayment()
        await model.reopenPayment()
        #expect(urls.count == 1)
        #expect(!model.canReopenPayment)
        #expect(model.notice(for: plan)?.action == .checkAgain)
    }

    @Test func paymentAfterRestartWaitsInThePlanRow() async throws {
        let fake = try await testCore("flow_checkout_open_url")
        var urls: [URL] = []
        let model = ConnectModel(
            core: MacCore(transport: fake.transport), openURL: { urls.append($0) },
            now: { Date(timeIntervalSince1970: 1) }
        )
        await model.showPane()
        #expect(model.sheet == nil)
        #expect(model.paymentFlow?.attempt == 1)
        #expect(urls.isEmpty)
        model.show(.signOut)
        #expect(model.sheet == .signOut)
        #expect(model.paymentBlocksSheet)
    }

    @Test func sessionEventWithoutALockKeepsTheRecoveryCode() async throws {
        let fake = try await testCore("flow_create_show_code")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.create)
        await model.create(name: "Test Account", device: "Test Mac")
        let attempt = try #require(model.flow?.attempt)
        _ = try await model.secret(attempt, kind: .recoveryCode)
        // A Touch ID or passphrase setting also sends `session`.
        await model.receive(CoreEvent(topics: ["session"]))?.value
        await model.receive(CoreEvent(topics: ["session", "connect"]))?.value
        #expect(model.sheet == .create)
        #expect(model.flow?.step == "show_code")
        #expect(!fake.calls.contains("account_cancel"))
        await fake.transport.simulateAutoLock()
        await model.receive(CoreEvent(topics: ["session"]))?.value
        #expect(model.sheet == nil)
        #expect(model.flow == nil)
    }

    @Test func lockClickInTheSessionStopsAccountActionsAtOnce() async throws {
        let fake = try await testCore("flow_link_compare")
        let session = SessionModel(core: MacCore(transport: fake.transport))
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        model.follow(session)
        let attempt = try await model.link()
        #expect(model.deviceFlow?.step == "compare")
        let join = try #require(model.deviceFlow?.join?.id)
        await fake.transport.register(op: "lock") { fake, _ in
            try fake.success(Session(state: .locked, vault: nil, touchIDUnlock: false))
        }
        await fake.transport.registerCallGate(op: "lock") { _, _ in
            try await Task.sleep(for: .milliseconds(150))
            return nil
        }
        await session.load()
        let lock = Task { await session.lock() }
        try await eventually { session.isLocking }
        // While the session locks, the model sends nothing and no secret leaves.
        await #expect(throws: CoreError.self) { try await model.secret(attempt, kind: .linkCode) }
        await model.confirmLink(attempt: attempt, join: join)
        await model.refresh()
        await model.signIn()
        await model.acknowledgeCode()
        try await eventually { model.deviceFlow == nil }
        await lock.value
        for op in ["account_link_confirm", "account_refresh", "account_sign_in", "account_recovery_seen",
                   "account_secret"] {
            #expect(!fake.calls.contains(op))
        }
    }

    @Test func lockClickBlocksNewAccountActionsUntilTheReply() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.newCode)
        model.setLocking(true)
        #expect(model.sheet == nil)
        model.show(.signOut)
        #expect(model.sheet == nil)
        await #expect(throws: CoreError.busy) { try await model.link() }
        model.setLocking(false)
        model.show(.signOut)
        #expect(model.sheet == .signOut)
        #expect(!fake.calls.contains("account_link"))
    }

    @Test func checkArrivesBeforeSettingsOpens() async throws {
        let fake = try await testCore("flow_recover_owner_check")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        model.start()
        defer { model.stop() }
        let request = check()
        await fake.transport.emitOwnerCheck(.check(request))
        try await eventually { model.flow?.step == "owner_check" }
        #expect(model.ownerCheck == nil)
        await model.showPane()
        #expect(model.ownerCheck == request)
        await model.finishTouch(request.checkID, outcome: .passed)
        #expect(fake.calls.contains("owner_check_finish"))
    }

    @Test func lateFlowDoesNotReplaceNewAttempt() async throws {
        let fake = try await testCore("flow_create_working")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.create)
        await model.create(name: "Test Account", device: "Test Mac")
        model.dismissSheet()
        await fake.transport.register(op: "account_new_code") { fake, _ in
            try fake.success(AccountSyncAttempt(attempt: 2))
        }
        model.show(.newCode)
        await model.newCode()
        await load(model, fixture: "flow_create_show_code", from: fake)
        #expect(model.sheet == .newCode)
        #expect(model.flow == nil)
        #expect(!fake.calls.contains("account_secret"))
    }

    @Test func deviceCheckStaysInDevicesAndFinishDoesNotBlockAccount() async throws {
        let fake = try await testCore("flow_link_compare")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        model.start()
        defer { model.stop() }
        await model.showPane()
        model.show(.newCode)
        await #expect(throws: CoreError.busy) { try await model.link() }
        model.dismissSheet()
        let checking = """
            {"ok":true,"result":{"state":"open","devices":[],"recovery":"ok","shared_vaults":0,
            "synced_vaults":0,"only_device":false,"can_recover":false,
            "flow":{"attempt":1,"kind":"link","step":"owner_check"}}}
            """
        await fake.transport.register(op: "account") { _, _ in checking }
        await fake.transport.registerCallGate(op: "account_link") { [request = check()] fake, _ in
            fake.emitOwnerCheck(.check(request))
            try await Task.sleep(for: .milliseconds(40))
            return nil
        }
        let attempt = try await model.link()
        try await eventually { model.ownerCheck?.attempt == attempt }
        #expect(model.sheet == nil)
        model.hidePane()
        #expect(model.ownerCheck?.attempt == attempt)
        model.endDeviceFlow(attempt: attempt + 1)
        #expect(model.deviceFlow?.attempt == attempt)
        await model.finishTouch(check().checkID, outcome: .passed)
        await fake.transport.register(op: "account") { _, _ in
            checking.replacingOccurrences(of: "owner_check", with: "done")
        }
        await model.reload()
        #expect(model.deviceFlow?.step == "done")
        await model.showPane()
        model.show(.newCode)
        #expect(model.sheet == .newCode)
        #expect(model.deviceFlow?.step == "done")
        model.endDeviceFlow(attempt: attempt)
        #expect(model.deviceFlow == nil)
        #expect(model.sheet == .newCode)
    }

    @Test func closingPendingDeviceStartCancelsTheLateReceipt() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await fake.transport.registerCallGate(op: "account_link") { _, _ in
            try await Task.sleep(for: .milliseconds(80))
            return nil
        }
        let linking = Task { try await model.link() }
        try await eventually { model.isDeviceFlowActive }
        linking.cancel()
        await #expect(throws: CoreError.cancelled) { try await linking.value }
        #expect(!model.isDeviceFlowActive)
        #expect(model.deviceFlow == nil)
        #expect(fake.calls.contains("account_cancel"))
    }

    @Test func endingADeviceFlowBeforeItsReplyCancelsIt() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        model.start()
        defer { model.stop() }
        let request = check()
        await fake.transport.registerCallGate(op: "account_link") { [request] fake, _ in
            fake.emitOwnerCheck(.check(request))
            try await Task.sleep(for: .milliseconds(80))
            return nil
        }
        let linking = Task { try await model.link() }
        try await eventually { model.isStarting && model.pendingCheck == request }
        model.endDeviceFlow(attempt: request.attempt)
        #expect(!model.isDeviceFlowActive)
        await #expect(throws: CoreError.cancelled) { try await linking.value }
        try await eventually { fake.calls.contains("account_cancel") && fake.calls.contains("owner_check_finish") }
        #expect(model.deviceFlow == nil)
        #expect(model.ownerCheck == nil)
    }

    @Test(arguments: [false, true])
    func lockEndsADeviceFlow(_ lockClick: Bool) async throws {
        let fake = try await testCore("flow_link_compare")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        _ = try await model.link()
        #expect(model.deviceFlow?.kind == "link")
        if lockClick {
            model.setLocking(true)
        } else {
            await fake.transport.simulateAutoLock()
            await model.receive(CoreEvent(topics: ["session"]))?.value
        }
        #expect(model.deviceFlow == nil)
        #expect(!model.isDeviceFlowActive)
    }

    // MARK: Seams of the merged S10-12

    private func flowReply(_ attempt: UInt64, kind: String, step: String, state: String = "open",
                           error: String? = nil) -> String {
        let failure = error.map { #","error":{"code":"\#($0)","text":"Core text."}"# } ?? ""
        return """
            {"ok":true,"result":{"state":"\(state)","name":"Test Account","account_id":"example-account",
            "devices":[],"recovery":"ok","shared_vaults":0,"synced_vaults":0,"only_device":false,
            "can_recover":true,"flow":{"attempt":\(attempt),"kind":"\(kind)","step":"\(step)",
            "deleted_copies":2\(failure)}}}
            """
    }

    private func reply(_ fake: FakeConnect, _ json: String) async {
        await fake.transport.register(op: "account") { _, _ in json }
    }

    @Test(arguments: ["create", "new_code"])
    func aCancelThatComesTooLateStillShowsTheRecoveryCode(_ kind: String) async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        let sheet: AccountSheet = kind == "create" ? .create : .newCode
        model.show(sheet)
        await reply(fake, flowReply(1, kind: kind, step: "working"))
        if kind == "create" {
            await model.create(name: "Test Account", device: "Test Mac")
        } else {
            await model.newCode()
        }
        #expect(model.flow?.step == "working")
        // The core already sends the approved change: the cancel answers `busy`.
        await fake.transport.register(op: "account_cancel") { fake, _ in
            try fake.failure("busy", "An approved change is being sent.")
        }
        model.dismissSheet()
        #expect(model.sheet == nil)
        try await eventually { model.isFinishing && model.flow?.attempt == 1 }
        #expect(model.sheet == sheet)
        // While it finishes, the sheet has no Cancel and stays.
        model.dismissSheet()
        model.dismissSheetFromWindow()
        #expect(model.sheet == sheet)

        await reply(fake, flowReply(1, kind: kind, step: "show_code"))
        await model.reload()
        #expect(model.sheet == sheet)
        #expect(model.flow?.step == "show_code")
        #expect(!model.isFinishing)
        let secret = try await model.secret(1, kind: .recoveryCode)
        #expect(!(try AccountSecretKind.recoveryCode.takeCode(from: secret)).isEmpty)
    }

    @Test(arguments: ["none", "other"])
    func aFinishingAttemptThatEndsUnseenClosesItsSheet(_ next: String) async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.create)
        await reply(fake, flowReply(1, kind: "create", step: "working"))
        await model.create(name: "Test Account", device: "Test Mac")
        // The core clears the flow (an unlock or a vault switch) before any snapshot shows it again.
        let snapshot = next == "none"
            ? #"{"ok":true,"result":{"state":"open","devices":[],"recovery":"unseen","shared_vaults":0,"synced_vaults":0,"only_device":false,"can_recover":false,"flow":null}}"#
            : flowReply(2, kind: "plans", step: "choose")
        let reads = CancelCount()
        await fake.transport.register(op: "account") { _, _ in
            reads.value += 1
            return snapshot
        }
        let cancels = CancelCount()
        let readsAtCancel = CancelCount()
        await fake.transport.register(op: "account_cancel") { fake, _ in
            cancels.value += 1
            readsAtCancel.value = reads.value
            return try fake.failure("busy", "An approved change is being sent.")
        }
        model.dismissSheet()
        try await eventually { cancels.value == 1 }
        // The sheet is closed before the core answers `busy`: wait for the model to follow the attempt
        // and to read the snapshot after it, or the check below passes before the model reopened the sheet.
        try await eventually { reads.value > readsAtCancel.value }
        try await eventually { !model.isFinishing && model.sheet == nil }
        await model.reload()
        #expect(model.sheet == nil)
        #expect(!model.isFinishing)
        #expect(model.flow == nil)
        // Nothing stays blocked: another sheet opens and closes.
        model.show(.newCode)
        #expect(model.sheet == .newCode)
        model.dismissSheet()
        #expect(model.sheet == nil)
    }

    @Test func aCancelThatTheCoreTakesRetiresTheAttempt() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.create)
        await reply(fake, flowReply(1, kind: "create", step: "working"))
        await model.create(name: "Test Account", device: "Test Mac")
        model.dismissSheet()
        try await eventually { fake.calls.contains("account_cancel") }
        // A late snapshot of the cancelled attempt does not come back.
        await reply(fake, flowReply(1, kind: "create", step: "show_code"))
        await model.reload()
        try await Task.sleep(for: .milliseconds(20))
        await model.reload()
        #expect(model.sheet == nil)
        #expect(model.flow == nil)
        #expect(!model.isFinishing)
    }

    @Test func aRecoveryThatTheCoreResumesAfterAnUnlockShowsItsCode() async throws {
        let fake = try await testCore("account_none")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.recover)
        await reply(fake, flowReply(1, kind: "recover", step: "working", state: "none"))
        await model.recover(accountID: "example-account", device: "Test Mac", code: AccountCodeInput("one two three"))
        #expect(model.flow?.attempt == 1)

        // The Lock click ends the sheet; the core clears the flow and keeps the pending recovery.
        model.setLocking(true)
        #expect(model.sheet == nil)
        try await eventually { fake.calls.contains("account_cancel") }
        try await Task.sleep(for: .milliseconds(20))
        model.setLocking(false)
        await reply(fake, flowReply(1, kind: "recover", step: "show_code"))
        await model.reload()
        #expect(model.sheet == nil, "the old attempt never comes back")

        // After the unlock the core resumes the recovery with a new attempt.
        await reply(fake, flowReply(2, kind: "recover", step: "working"))
        await model.reload()
        #expect(model.sheet == .recover)
        #expect(model.flow?.attempt == 2)
        await reply(fake, flowReply(2, kind: "recover", step: "show_code"))
        await model.reload()
        #expect(model.sheet == .recover)
        #expect(model.flow?.step == "show_code")
        #expect(model.recoveryCopies == 2)
        let secret = try await model.secret(2, kind: .recoveryCode)
        #expect(!(try AccountSecretKind.recoveryCode.takeCode(from: secret)).isEmpty)
        await model.acknowledgeCode(attempt: 2)
        #expect(model.sheet == nil)
        #expect(fake.calls.contains("account_recovery_seen"))
    }

    @Test func aCodeThatNoSheetAskedForShowsWhenThePaneOpens() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await reply(fake, flowReply(3, kind: "new_code", step: "show_code"))
        await model.reload()
        #expect(model.sheet == nil)
        await model.showPane()
        #expect(model.sheet == .newCode)
        #expect(model.flow?.attempt == 3)
        // A link code belongs to the device sheet; it is never taken over here.
        let other = ConnectModel(core: MacCore(transport: fake.transport))
        await reply(fake, flowReply(4, kind: "link", step: "show_code"))
        await other.showPane()
        #expect(other.sheet == nil)
        #expect(other.flow == nil)
    }

    @Test func aWrongRecoveryCodeKeepsTheFormOpen() async throws {
        let fake = try await testCore("account_none")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.recover)
        await reply(fake, flowReply(1, kind: "recover", step: "failed", state: "none", error: "invalid_input"))
        await model.recover(accountID: "example-account", device: "Test Mac", code: AccountCodeInput("wrong words"))
        #expect(model.sheet == .recover)
        #expect(model.errorCode == "invalid_input")
        #expect(model.keepsFormAfterError)
        #expect(AccountFailure.text(sheet: .recover, code: "invalid_input", text: model.errorText)
                == "The code or the account ID is not valid. Check it and try again.")
        #expect(!AccountFailure.isFinal(sheet: .recover, code: "invalid_input"))
        // The owner corrects the entry and sends it again from the same form.
        await reply(fake, flowReply(2, kind: "recover", step: "working", state: "none"))
        await fake.transport.register(op: "account_recover") { fake, _ in try fake.success(AccountSyncAttempt(attempt: 2)) }
        await model.recover(accountID: "example-account", device: "Test Mac", code: AccountCodeInput("right words"))
        #expect(model.errorCode == nil)
        #expect(!model.keepsFormAfterError)
        #expect(model.flow?.attempt == 2)
    }

    @Test func anAccountThatOthersUseIsNotDeleted() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        model.show(.delete)
        await reply(fake, flowReply(1, kind: "delete", step: "failed", error: "group_not_empty"))
        await model.deleteAccount()
        #expect(model.flow?.error?.code == "group_not_empty")
        #expect(model.errorCode == "group_not_empty")
        #expect(AccountFailure.text(sheet: .delete, code: "group_not_empty", text: model.errorText)
                == "Other people use this account or its shared vaults. Remove the other people first.")
        // Try Again cannot help: the sheet offers only Close.
        #expect(AccountFailure.isFinal(sheet: .delete, code: "group_not_empty"))
    }

    @Test func anUnknownCallErrorKeepsTheCoreTextAsOneLineOfPlainText() async throws {
        let fake = try await testCore("account_open")
        let model = ConnectModel(core: MacCore(transport: fake.transport))
        await model.showPane()
        await fake.transport.register(op: "account_sign_in") { fake, _ in
            try fake.failure("future_code", "A **new**\nreason.")
        }
        await model.signIn()
        #expect(model.errorCode == "future_code")
        #expect(model.errorText == "A **new**\nreason.")
        #expect(AccountFailure.text(sheet: .create, code: "future_code", text: model.errorText) == "A **new** reason.")
        // A known code keeps deciding by code.
        await fake.transport.register(op: "account_sign_in") { fake, _ in try fake.failure("busy", "Other text.") }
        await model.signIn()
        #expect(AccountFailure.text(sheet: .create, code: model.errorCode ?? "", text: model.errorText)
                == "Another account action is running. Wait until it ends, then try again.")
    }
}

private final class CancelCount: @unchecked Sendable {
    var value = 0
}
