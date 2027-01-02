import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

/// An answer key in memory: it counts the signatures and their reasons, and fails as told.
final class ScriptedSigner: AnswerSigner {
    private struct State {
        var key = Data([4] + [UInt8](repeating: 1, count: 64))
        var reasons: [String] = []
        var everyTime: [Bool] = []
        var failure: CompanionKeyError?
        var beforeSignature: (@Sendable () async -> Void)?
        var renewals = 0
        let renewedKey = Data([4] + [UInt8](repeating: 2, count: 64))
    }

    private let state = Mutex(State())

    var reasons: [String] { state.withLock { $0.reasons } }
    /// For each signature: whether Face ID had to ask now (a production request).
    var everyTime: [Bool] { state.withLock { $0.everyTime } }
    var renewals: Int { state.withLock { $0.renewals } }
    var key: Data { state.withLock { $0.key } }

    func fail(with error: CompanionKeyError?) { state.withLock { $0.failure = error } }

    func beforeSigning(_ action: @escaping @Sendable () async -> Void) {
        state.withLock { $0.beforeSignature = action }
    }

    func publicKey() throws -> Data { state.withLock { $0.key } }

    func sign(_ message: Data, reason: String) async throws -> Data {
        let result = try state.withLock { state in
            state.reasons.append(reason)
            if let failure = state.failure { throw failure }
            return Data("signature".utf8)
        }
        let action = state.withLock { $0.beforeSignature }
        await action?()
        return result
    }

    func sign(_ message: Data, reason: String, everyTime: Bool) async throws -> Data {
        state.withLock { $0.everyTime.append(everyTime) }
        return try await sign(message, reason: reason)
    }

    func renew() throws -> Data {
        state.withLock { state in
            state.renewals += 1
            state.key = state.renewedKey
            state.failure = nil
            return state.key
        }
    }
}

@MainActor
final class ScriptedPush: PushPermission {
    var allows: Bool
    private(set) var asked = 0
    private(set) var registrations = 0
    private var onOpen: (@MainActor () -> Void)?
    let environment = PushEnvironment.development
    var quiet = false
    var delivered: [String] = []
    private(set) var removed: [String] = []
    var afterDeliveredSnapshot: (() -> Void)?
    private(set) var requestsVisible = false
    private(set) var foregroundAlerts: [Bool] = []
    private var onFailure: (@MainActor (String) -> Void)?
    private var onForeground: (@MainActor () -> Void)?
    var holdsAuthorization = false
    var holdsDeliveredSnapshot = false
    private(set) var authorizationReads = 0
    private(set) var deliveredReads = 0
    private var authorizationWaiter: CheckedContinuation<Void, Never>?
    private var deliveredWaiter: CheckedContinuation<Void, Never>?

    func authorization() async -> RequestNotificationAuthorization {
        authorizationReads += 1
        if holdsAuthorization { await withCheckedContinuation { authorizationWaiter = $0 } }
        return allows ? (quiet ? .quiet : .allowed) : .denied
    }
    func releaseAuthorization() {
        holdsAuthorization = false
        authorizationWaiter?.resume()
        authorizationWaiter = nil
    }
    func releaseDeliveredSnapshot() {
        holdsDeliveredSnapshot = false
        deliveredWaiter?.resume()
        deliveredWaiter = nil
    }
    func observeRegistrationFailures(_ handler: @escaping @MainActor (String) -> Void) { onFailure = handler }
    func observeForegroundRequests(_ handler: @escaping @MainActor () -> Void) { onForeground = handler }
    func setRequestsVisible(_ visible: Bool) { requestsVisible = visible }
    func deliveredRequestIdentifiers() async -> [String] {
        deliveredReads += 1
        if holdsDeliveredSnapshot { await withCheckedContinuation { deliveredWaiter = $0 } }
        let snapshot = delivered
        afterDeliveredSnapshot?()
        return snapshot
    }
    func removeDeliveredRequests(identifiers: [String]) { removed += identifiers }
    func failRegistration(_ message: String) { onFailure?(message) }
    func foreground() {
        foregroundAlerts.append(!requestsVisible)
        onForeground?()
    }

    init(allows: Bool) { self.allows = allows }

    func requestAuthorization() async -> Bool {
        asked += 1
        return allows
    }

    func registerForPushes() { registrations += 1 }

    private(set) var unregistrations = 0
    func unregisterForPushes() { unregistrations += 1 }

    func observeOpens(_ handler: @escaping @MainActor () -> Void) { onOpen = handler }

    /// The owner opens a notification.
    func open() { onOpen?() }
}

/// Cancel the task that runs this call. Not async, so that it takes the synchronous overload.
private func cancelCurrentTask() {
    withUnsafeCurrentTask { $0?.cancel() }
}

/// The time of `QuestionsModel.watch` in a test: only a pause moves it, and no pause really waits.
@MainActor
private final class WatchTimeline {
    private(set) var now = ContinuousClock.now
    private(set) var pauses: [Duration] = []
    private let pauseLimit: Int

    init(pauseLimit: Int) { self.pauseLimit = pauseLimit }

    /// Record a pause; the last one cancels the loop.
    func pause(for duration: Duration) {
        pauses.append(duration)
        now = now.advanced(by: duration)
        if pauses.count >= pauseLimit { cancelCurrentTask() }
    }
}

/// A relay start that ignores task cancellation until the test explicitly releases its response.
/// All unrelated vault operations forward to the in-memory test service.
private actor SuspendedQuestionsAttachService: VaultService {
    enum Completion: CaseIterable, Sendable { case success, relayError, keyError }
    private let inner = SpyVaultService()
    private var response: CheckedContinuation<AttachInfo, any Error>?
    private var started = false
    private var startWaiter: CheckedContinuation<Void, Never>?
    private var cancelWaiter: CheckedContinuation<Void, Never>?
    private(set) var pollCalls = 0
    private(set) var cancelCalls = 0

    func waitForStart() async {
        if started { return }
        await withCheckedContinuation { startWaiter = $0 }
    }

    func waitForCancel() async {
        if cancelCalls > 0 { return }
        await withCheckedContinuation { cancelWaiter = $0 }
    }

    func complete(_ completion: Completion) {
        let continuation = response
        response = nil
        switch completion {
        case .success:
            continuation?.resume(returning: AttachInfo(
                state: .waiting, team: "Notifications", words: ["amber", "marble"], expiresAt: 4_000_000_000))
        case .relayError:
            continuation?.resume(throwing: VaultError(.linkInvalid, "The old relay link was rejected."))
        case .keyError:
            continuation?.resume(throwing: CompanionKeyError.authenticationFailed)
        }
    }

    func joinAttach(link: String, deviceName: String, answerKey: Data) async throws -> AttachInfo {
        try await withCheckedThrowingContinuation { continuation in
            response = continuation
            started = true
            startWaiter?.resume()
            startWaiter = nil
        }
    }
    func joinAttachPoll() async throws -> AttachInfo {
        pollCalls += 1
        throw VaultError(.invalidInput, "An obsolete request must not poll.")
    }
    func joinAttachCancel() async throws {
        cancelCalls += 1
        cancelWaiter?.resume()
        cancelWaiter = nil
    }

    func info() async throws -> CoreInfo { try await inner.info() }
    func select(vaultID: String) async throws { try await inner.select(vaultID: vaultID) }
    func unlock(passphrase: String, keep: Bool) async throws { try await inner.unlock(passphrase: passphrase, keep: keep) }
    func lock() async throws { try await inner.lock() }
    func suspend() async throws { try await inner.suspend() }
    func resume() async throws -> Bool { try await inner.resume() }
    func checkPassphrase(_ passphrase: String) async throws -> Bool { try await inner.checkPassphrase(passphrase) }
    func createLocalVault(name: String, passphrase: String) async throws -> VaultEntry {
        try await inner.createLocalVault(name: name, passphrase: passphrase)
    }
    func removeVault(id: String, force: Bool) async throws -> Bool { try await inner.removeVault(id: id, force: force) }
    func joinStart(link: String, deviceName: String, answerKey: Data?) async throws -> JoinInfo {
        try await inner.joinStart(link: link, deviceName: deviceName, answerKey: answerKey)
    }
    func joinPoll() async throws -> JoinInfo { try await inner.joinPoll() }
    func joinCancel() async throws { try await inner.joinCancel() }
    func joinFinish(passphrase: String) async throws -> VaultEntry { try await inner.joinFinish(passphrase: passphrase) }
    func items(archived: ArchiveFilter) async throws -> [ItemRow] { try await inner.items(archived: archived) }
    func item(id: UInt64) async throws -> ItemDetail { try await inner.item(id: id) }
    func reveal(id: UInt64, field: String) async throws -> String { try await inner.reveal(id: id, field: field) }
    func totp(id: UInt64, field: String) async throws -> TotpCode { try await inner.totp(id: id, field: field) }
    func history(id: UInt64) async throws -> [ItemEvent] { try await inner.history(id: id) }
    func save(id: UInt64?, revision: UInt64?, draft: ItemDraft) async throws -> SavedItem {
        try await inner.save(id: id, revision: revision, draft: draft)
    }
    func archive(id: UInt64, archived: Bool) async throws { try await inner.archive(id: id, archived: archived) }
    func delete(id: UInt64, revision: UInt64) async throws { try await inner.delete(id: id, revision: revision) }
    func generate(_ options: GeneratorOptions) async throws -> GeneratedPassword { try await inner.generate(options) }
    func strength(_ value: String) async throws -> Strength { try await inner.strength(value) }
    func watchtower() async throws -> WatchtowerReport { try await inner.watchtower() }
    func sync() async throws -> SyncStatus { try await inner.sync() }
    func syncStatus() async throws -> SyncStatus { try await inner.syncStatus() }
    func syncWait(timeout: Int) async throws -> Bool { try await inner.syncWait(timeout: timeout) }
    func takeNewPassphrase(_ passphrase: String) async throws -> PassphraseChange {
        try await inner.takeNewPassphrase(passphrase)
    }
    func useRelayCopy() async throws -> SyncStatus { try await inner.useRelayCopy() }
    func devices() async throws -> [RelayDevice] { try await inner.devices() }
    func autofillList(domains: [String]) async throws -> AutofillList { try await inner.autofillList(domains: domains) }
    func autofillCredential(id: UInt64) async throws -> FillCredential { try await inner.autofillCredential(id: id) }
    func credentialIdentities() async throws -> [CredentialIdentity] { try await inner.credentialIdentities() }
}

@MainActor
@Suite("QuestionsModel")
struct QuestionsModelTests {
    @MainActor
    final class Fixture {
        let service = PreviewVaultService()
        let signer = ScriptedSigner()
        let push: ScriptedPush
        let defaults: UserDefaults
        let model: QuestionsModel

        init(allows: Bool = true, now: @escaping @MainActor () -> Date = { Date() }, onCompanionCode: @escaping @MainActor (String) -> String? = { _ in nil }) {
            push = ScriptedPush(allows: allows)
            let suite = "questions-\(UUID().uuidString)"
            defaults = UserDefaults(suiteName: suite)!
            defaults.removePersistentDomain(forName: suite)
            model = QuestionsModel(
                service: service, signer: signer, push: push, deviceName: "Test iPhone", defaults: defaults,
                now: now, retryInterval: .milliseconds(10), onCompanionCode: onCompanionCode)
        }

        func withQuestion() async -> RemoteQuestion {
            let question = PreviewVaultService.sampleQuestion()
            await service.setQuestions(enabled: true, questions: [question])
            await model.refresh()
            return question
        }
    }

    private static func card(validAnswers: [String], project: Bool = true, unconfirmed: Bool = true) -> QuestionCard {
        var card = PreviewVaultService.sampleQuestion().card!
        card.question.validAnswers = validAnswers
        if !project { card.question.project = nil }
        if !unconfirmed { card.question.items = card.question.items.map { var item = $0; item.unconfirmed = false; return item } }
        return card
    }

    // MARK: The answer bar (ADR 0026)

    @Test("v1 item facts determine current choices independently of legacy offers")
    func currentButtonSets() {
        for production in [false, true] {
            for unknown in [false, true] {
                var card = Self.card(validAnswers: [], unconfirmed: false)
                card.question.production = !production
                card.question.items = card.question.items.enumerated().map { index, item in
                    var item = item; item.production = production; item.unconfirmed = unknown && index == 0; return item
                }
                let bar = AnswerBar.make(for: card)
                #expect(bar.primary?.answer.kind == (unknown ? .approveAsDevelopment : .approve))
                #expect(bar.primary?.label == (unknown ? "Allow as dev" : "Allow"))
                #expect(bar.secondaryApproval?.answer.kind == (unknown ? .approveAsProduction : nil))
                #expect(bar.deny.label == "Dismiss")
                #expect(bar.menu.map(\.answer.kind) == [.denyWithComment])
            }
        }
        let mixed = AnswerBar.make(for: PreviewVaultService.sampleQuestion().card!)
        #expect(mixed.primary?.answer.kind == .approveAsDevelopment)
        #expect(mixed.secondaryApproval?.label == "Allow as prod")
    }

    @Test("two unconfirmed items label the first one, and Allow once labels nothing")
    func twoUnknownItemsLabelTheFirst() {
        var card = Self.card(validAnswers: [])
        card.question.items = card.question.items.map { var item = $0; item.unconfirmed = true; return item }
        #expect(card.question.items.count >= 2)
        let bar = AnswerBar.make(for: card)
        #expect(bar.primary?.answer.kind == .approveAsDevelopment)
        #expect(bar.primary?.label == "Allow as dev")
        #expect(bar.secondaryApproval?.answer.kind == .approveAsProduction)
        #expect(bar.menu.map(\.answer.kind) == [.approve, .denyWithComment])
        #expect(bar.menu.first?.label == "Allow once")
        #expect(bar.menu.first?.destructive == false)
        #expect(bar.labelNote?.contains(card.question.items[0].name) == true)
    }

    @Test("the Face ID reason names the agent without control characters or quotes, and the answer")
    func faceIDReason() {
        #expect(
            QuestionsModel.faceIDReason(agent: "claude-code", answer: "Allow Once")
                == "answer a question of agent \"claude-code\": Allow Once")
        let long = QuestionsModel.faceIDReason(agent: "a\"b\nc" + String(repeating: "x", count: 60), answer: "Deny")
        #expect(long == "answer a question of agent \"abc\(String(repeating: "x", count: 37))\": Deny")
    }

    // MARK: States

    @Test("dismissal comments send normalized bytes without Face ID; empty becomes deny")
    func sendsNormalizedComment() async throws {
        for (input, expectedKind, expectedComment) in [
            (" N\no\u{2028} ", AnswerKind.denyWithComment, Optional("No")),
            (" \n\u{2029}", AnswerKind.deny, nil),
        ] {
            let fixture = Fixture()
            let question = await fixture.withQuestion()
            let answer = RemoteAnswer(kind: .denyWithComment, comment: input)
            await fixture.model.send(.init(answer: answer, label: "Dismiss with comment"), for: question)
            let sent = try #require(await fixture.service.sentAnswers().first)
            #expect(sent.answer.kind == expectedKind)
            #expect(sent.answer.comment == expectedComment)
            #expect(sent.signature == nil)
            #expect(fixture.signer.reasons.isEmpty)
        }
    }

    @Test("off without a team; ready with one, and the answer key is registered once")
    func registersTheAnswerKeyOnce() async {
        let fixture = Fixture()
        await fixture.model.refresh()
        #expect(fixture.model.phase == .off)
        #expect(await fixture.service.answerKeyRegistrations() == 0)
        _ = await fixture.withQuestion()
        #expect(fixture.model.phase == .ready)
        #expect(fixture.model.waitingCount == 1)
        #expect(await fixture.service.registeredAnswerKey() == fixture.signer.key)
        await fixture.model.refresh()
        #expect(await fixture.service.answerKeyRegistrations() == 1)
    }

    @Test("an answer that gives authority asks for Face ID and sends the signature")
    func approvingNeedsFaceID() async throws {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        let bar = AnswerBar.make(for: question.card!)
        await fixture.model.send(bar.primary!, for: fixture.model.questions[0])
        #expect(fixture.signer.reasons == [
            "answer a question of agent \"claude-code\": Allow as dev"
        ])
        let sent = await fixture.service.sentAnswers()
        #expect(sent.map(\.answer.kind) == [.approveAsDevelopment])
        #expect(sent[0].signature == Data("signature".utf8))
        #expect(fixture.model.delivery(for: question) == .sent(.approveAsDevelopment))
        #expect(fixture.model.deliveryText(for: fixture.model.questions[0])
            == QuestionsModel.sentText(.approveAsDevelopment, mac: question.askerName))
    }

    @Test("a production request asks for Face ID at each answer; a development one may use the window")
    func productionAsksEveryTime() async throws {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        let card = try #require(question.card)
        #expect(QuestionsModel.asksEveryTime(card))
        await fixture.model.send(AnswerBar.make(for: card).primary!, for: fixture.model.questions[0])
        #expect(fixture.signer.everyTime == [true])

        var development = card
        development.question.production = false
        development.question.items = card.question.items.map {
            var item = $0; item.production = false; item.unconfirmed = false; return item
        }
        #expect(!QuestionsModel.asksEveryTime(development))
        var unconfirmed = development
        unconfirmed.question.items[0].unconfirmed = true
        #expect(QuestionsModel.asksEveryTime(unconfirmed), "production only by default counts")

        let other = Fixture()
        var routine = PreviewVaultService.sampleQuestion()
        routine.card = development
        await other.service.setQuestions(enabled: true, questions: [routine])
        await other.model.refresh()
        await other.model.send(AnswerBar.make(for: development).primary!, for: other.model.questions[0])
        #expect(other.signer.everyTime == [false])
    }

    @Test("Deny and the stricter answers go without Face ID")
    func stricterAnswersNeedNoFaceID() async throws {
        for kind in [AnswerKind.deny, .denyWithComment] {
            let fixture = Fixture()
            let question = await fixture.withQuestion()
            let bar = AnswerBar.make(for: question.card!)
            let choice = kind == .deny ? bar.deny : AnswerBar.Choice(
                answer: RemoteAnswer(kind: .denyWithComment, comment: "No"), label: "Dismiss with comment")
            await fixture.model.send(choice, for: question)
            #expect(fixture.signer.reasons.isEmpty)
            let sent = await fixture.service.sentAnswers()
            #expect(sent.map(\.answer.kind) == [kind])
            #expect(sent.allSatisfy { $0.signature == nil })
        }
    }

    @Test("a cancelled Face ID sends nothing")
    func cancelledFaceID() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        fixture.signer.fail(with: .cancelled)
        await fixture.model.send(AnswerBar.make(for: question.card!).secondaryApproval!, for: fixture.model.questions[0])
        #expect(await fixture.service.sentAnswers().isEmpty)
        #expect(fixture.model.delivery(for: question) == nil)
    }

    @Test("a new Face ID enrollment makes a new answer key but does not register it")
    func biometryChanged() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        fixture.signer.fail(with: .biometryChanged)
        await fixture.model.send(AnswerBar.make(for: question.card!).secondaryApproval!, for: fixture.model.questions[0])
        #expect(await fixture.service.sentAnswers().isEmpty)
        #expect(fixture.signer.renewals == 1)
        #expect(await fixture.service.answerKeyRegistrations() == 1)
        #expect(await fixture.service.registeredAnswerKey() != fixture.signer.key)
        guard case .failed(let message) = fixture.model.delivery(for: question) else {
            Issue.record("no failure shown")
            return
        }
        #expect(message.contains("Face ID changed"))
        #expect(message.contains("remove this iPhone in Settings"))
    }

    @Test("a network failure sends the same answer again; a settled question says so")
    func retriesAndLateAnswers() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        await fixture.service.failNextAnswer(VaultError(.relayUnreachable, "The relay is not reachable."))
        await fixture.model.send(AnswerBar.make(for: question.card!).deny, for: fixture.model.questions[0])
        #expect(await fixture.service.sentAnswers().count == 1)
        #expect(fixture.model.delivery(for: question) == .sent(.deny))

        // A known accepted answer cannot be submitted a second time while its Mac is offline.
        await fixture.model.send(AnswerBar.make(for: question.card!).deny, for: fixture.model.questions[0])
        #expect(await fixture.service.sentAnswers().count == 1)
        #expect(fixture.model.delivery(for: question) == .sent(.deny))
        let late = Fixture()
        let lateQuestion = await late.withQuestion()
        await late.service.failNextAnswer(VaultError(.alreadyAnswered, "Already answered on another device."))
        await late.model.send(AnswerBar.make(for: lateQuestion.card!).deny, for: lateQuestion)
        #expect(late.model.deliveries[lateQuestion.qid] == .failed("Already answered."))

        await fixture.service.settleQuestion(qid: question.qid, by: "Test iPhone")
        await fixture.model.refresh()
        #expect(fixture.model.waitingCount == 0)
        #expect(fixture.model.deliveryText(for: fixture.model.questions[0]) == "Confirmed on Test iPhone")
    }

    @Test("a removed device gets a notice and no registration")
    func removedDevice() async {
        let fixture = Fixture()
        await fixture.service.setQuestions(
            enabled: true, questions: [PreviewVaultService.sampleQuestion()], removed: true)
        await fixture.model.refresh()
        #expect(fixture.model.status.removed)
        #expect(fixture.model.questions.isEmpty)
        #expect(fixture.model.notice?.contains("removed from questions") == true)
        #expect(await fixture.service.answerKeyRegistrations() == 0)
    }

    @Test("a row that has not synced yet gets a notice and no registration")
    func notRegisteredYet() async {
        let fixture = Fixture()
        await fixture.service.setQuestions(
            enabled: true, questions: [PreviewVaultService.sampleQuestion()], registered: false)
        await fixture.model.refresh()
        #expect(!fixture.model.status.registered)
        #expect(fixture.model.notice?.contains("Waiting for the Mac") == true)
        #expect(await fixture.service.answerKeyRegistrations() == 0)
    }

    @Test("a row with this key needs no registration and clears the notice")
    func sameKeyNeedsNothing() async {
        let fixture = Fixture()
        await fixture.service.setQuestions(enabled: true, registered: false)
        await fixture.model.refresh()
        #expect(fixture.model.notice != nil)
        await fixture.service.setQuestions(
            enabled: true, questions: [PreviewVaultService.sampleQuestion()], answerKey: fixture.signer.key)
        await fixture.model.refresh()
        #expect(fixture.model.notice == nil)
        #expect(await fixture.service.answerKeyRegistrations() == 0)
    }

    // MARK: Notifications

    @Test("notifications ask for permission when turned on, and the token goes to the relay")
    func notifications() async {
        let refused = Fixture(allows: false)
        _ = await refused.withQuestion()
        await refused.model.setNotifications(true)
        #expect(refused.push.asked == 1)
        #expect(refused.model.notificationsOn)
        #expect(refused.model.notificationStatus == .denied)
        #expect(refused.model.notificationNeedsSettings)
        #expect(refused.push.registrations == 0)
        #expect(refused.model.notice?.contains("Notifications are off") == true)

        let fixture = Fixture()
        _ = await fixture.withQuestion()
        #expect(fixture.push.asked == 0)
        await fixture.model.setNotifications(true)
        #expect(fixture.model.notificationsOn)
        #expect(fixture.defaults.bool(forKey: QuestionsModel.notificationsKey))
        #expect(fixture.push.registrations == 1)
        await fixture.model.receivePushToken(Data([1, 2, 3]))
        #expect(await fixture.service.currentPushToken() == Data([1, 2, 3]))
        await fixture.model.setNotifications(false)
        #expect(await fixture.service.currentPushToken() == nil)
        // iOS delivers nothing more.
        #expect(fixture.push.unregistrations == 1)
        await fixture.model.receivePushToken(Data([4]))
        #expect(await fixture.service.currentPushToken() == nil)
    }

    @Test("without a vault that sends requests through the relay, the status says so, not Apple")
    func noRelayVaultStatus() async {
        let fixture = Fixture()
        await fixture.model.refresh()
        await fixture.model.setNotifications(true)
        #expect(fixture.model.notificationStatus == .noRelayVault)
        #expect(!fixture.model.notificationCanRetry)
        _ = await fixture.withQuestion()
        #expect(fixture.model.notificationStatus == .registering)
    }

    @Test("OS revocation and APNs failure are visible, and registration can recover")
    func effectiveNotificationStatus() async {
        let fixture = Fixture()
        _ = await fixture.withQuestion()
        await fixture.model.setNotifications(true)
        #expect(fixture.model.notificationStatus == .registering)
        fixture.push.failRegistration("Synthetic registration error.")
        #expect(fixture.model.notificationStatus == .failed("Synthetic registration error."))
        #expect(fixture.model.notificationCanRetry)
        await fixture.model.retryNotifications()
        #expect(fixture.push.registrations == 2)
        await fixture.model.receivePushToken(Data([7]))
        #expect(fixture.model.notificationStatus == .ready)
        fixture.push.allows = false
        let asks = fixture.push.asked
        await fixture.model.refreshNotificationStatus()
        #expect(fixture.model.notificationsOn)
        #expect(fixture.model.notificationStatus == .denied)
        #expect(fixture.model.notificationNeedsSettings)
        #expect(fixture.push.asked == asks, "Refreshing settings must not request permission")
        fixture.push.allows = true
        fixture.push.quiet = true
        await fixture.model.refreshNotificationStatus()
        #expect(fixture.model.notificationStatus == .quiet)
    }

    @Test("settlement clears only the delivered snapshot when no request still waits")
    func reconcileDeliveredAlerts() async {
        let fixture = Fixture()
        await fixture.service.addQuestionsVault(id: "complete-list", name: "Test", team: "t_test")
        let question = await fixture.withQuestion()
        fixture.push.delivered = ["old-private-alert"]
        await fixture.model.refresh()
        #expect(fixture.push.removed.isEmpty)
        await fixture.model.send(AnswerBar.make(for: question.card!).deny, for: question)
        #expect(fixture.push.removed.isEmpty, "Relay acceptance is not settlement")
        await fixture.service.settleQuestion(qid: question.qid, by: "Test Mac")
        fixture.push.afterDeliveredSnapshot = { fixture.push.delivered += ["new-alert-during-refresh"] }
        await fixture.model.refresh()
        await fixture.model.alertReconciliationFinished()
        #expect(fixture.push.removed == ["old-private-alert"])
        #expect(!fixture.push.removed.contains("new-alert-during-refresh"))
    }

    @Test("an offline Mac leaves a sent answer unconfirmed, never refused")
    func offlineMacRemainsUnconfirmed() async {
        var time = Date()
        let fixture = Fixture(now: { time })
        let question = await fixture.withQuestion()
        await fixture.model.send(AnswerBar.make(for: question.card!).deny, for: question)
        #expect(fixture.model.outcome(for: question)?.text == "Denied · Waiting for MacBook Pro to confirm")
        #expect(fixture.model.waitingCount == 0)
        time = time.addingTimeInterval(61)
        #expect(fixture.model.outcome(for: question) == QuestionOutcome(text: "Not confirmed. You chose: Deny. Check on MacBook Pro.", tone: .neutral))
        #expect(fixture.model.needsConfirmation(for: question))
        time = time.addingTimeInterval(301)
        #expect(fixture.model.outcome(for: question)?.text == "Not confirmed. You chose: Deny. Check on MacBook Pro.")
        await fixture.model.refresh()
        #expect(fixture.model.outcome(for: fixture.model.questions[0])?.text == "Not confirmed. You chose: Deny. Check on MacBook Pro.")
        #expect(fixture.model.delivery(for: question) == .sent(.deny))
    }

    @Test("foreground quieting is limited to an unlocked visible list")
    func visibleRequests() async {
        let fixture = Fixture()
        fixture.model.setRequestsPresented(true)
        fixture.model.setRequestsVisible(true)
        #expect(!fixture.push.requestsVisible)
        await fixture.service.addQuestionsVault(id: "complete-list", name: "Test", team: "t_test")
        _ = await fixture.withQuestion()
        #expect(fixture.push.requestsVisible)
        fixture.model.setRequestsVisible(false)
        #expect(!fixture.push.requestsVisible)
        fixture.model.setRequestsVisible(true)
        fixture.model.vaultDidLock()
        #expect(!fixture.push.requestsVisible)
    }

    @Test("parent Settings, dismissal, and tab changes retain foreground request alerts")
    func coveredRequestsKeepAlerts() async {
        let fixture = Fixture()
        await fixture.service.addQuestionsVault(id: "complete-list", name: "Test", team: "t_test")
        _ = await fixture.withQuestion()
        fixture.model.setRequestsPresented(true)
        fixture.model.setRequestsVisible(true)
        fixture.push.foreground()
        #expect(fixture.push.foregroundAlerts == [false], "The actual uncovered Requests list updates quietly")

        // Requests remains mounted when Settings opens above it.
        fixture.model.setRequestsPresented(false)
        fixture.model.setRequestsVisible(true)
        fixture.push.foreground()
        #expect(!fixture.push.requestsVisible)
        #expect(fixture.push.foregroundAlerts == [false, true])

        // Parent ui.sheet becomes nil before its dismissal finishes. The parent gate stays false.
        fixture.model.setRequestsPresented(false)
        fixture.push.foreground()
        #expect(fixture.push.foregroundAlerts == [false, true, true])
        fixture.model.setRequestsPresented(true)  // Parent sheet onDismiss.
        fixture.push.foreground()
        #expect(fixture.push.foregroundAlerts == [false, true, true, false])

        // A tab change must win even if the mounted list sends another appearance update.
        fixture.model.setRequestsPresented(false)
        fixture.model.setRequestsVisible(true)
        fixture.push.foreground()
        #expect(fixture.push.foregroundAlerts == [false, true, true, false, true])
    }

    @Test("a stalled OS permission read cannot block discovery of an unconnected vault")
    func permissionReadDoesNotBlockConnectionState() async {
        let fixture = Fixture()
        fixture.push.holdsAuthorization = true
        await fixture.service.setQuestions(enabled: false)
        let watching = Task { await fixture.model.watch() }
        for _ in 0..<1_000 {
            if fixture.push.authorizationReads > 0 && fixture.model.phase == .off { break }
            await Task.yield()
        }
        #expect(fixture.push.authorizationReads == 1)
        #expect(fixture.model.phase == .off)
        #expect(fixture.model.canConnect)
        #expect(fixture.push.asked == 0)
        fixture.push.releaseAuthorization()
        watching.cancel()
        await watching.value
    }

    @Test("stalled delivered-alert housekeeping cannot block connection discovery or clear a new request")
    func deliveredReadDoesNotBlockConnectionState() async {
        let fixture = Fixture()
        await fixture.service.addQuestionsVault(id: "complete-list", name: "Test", team: "t_test")
        let question = await fixture.withQuestion()
        await fixture.service.settleQuestion(qid: question.qid, by: "Test Mac")
        fixture.push.delivered = ["old-private-alert"]
        fixture.push.holdsDeliveredSnapshot = true
        await fixture.model.refresh()
        for _ in 0..<1_000 {
            if fixture.push.deliveredReads > 0 { break }
            await Task.yield()
        }
        #expect(fixture.model.phase == .ready)
        #expect(fixture.push.deliveredReads == 1)

        // A new request arrives while the notification daemon still has not returned its snapshot.
        let newer = PreviewVaultService.sampleQuestion(qid: "newer")
        await fixture.service.setQuestions(enabled: true, questions: [newer])
        await fixture.model.refresh()
        #expect(fixture.model.waiting.map(\.qid) == ["newer"])
        fixture.push.releaseDeliveredSnapshot()
        await fixture.model.alertReconciliationFinished()
        #expect(fixture.push.removed.isEmpty)
    }

    // MARK: The long poll

    @Test("a long poll that ends at once without news waits before the next one, longer each time")
    func quickWaitsBackOff() async {
        let service = AttemptedAnswerService()
        // This iPhone was removed from the team: the status is still enabled, so the list is
        // ready, and an older core answers each wait at once.
        await service.installRemoved()
        let model = QuestionsModel(
            service: service, signer: ScriptedSigner(), push: nil, deviceName: "Synthetic iPhone",
            defaults: Fixture().defaults, retryInterval: .milliseconds(10))
        // The test owns the time: a wait takes none, and a pause ends at once. The fifth pause
        // cancels the loop, so the load of the machine cannot change the result.
        let timeline = WatchTimeline(pauseLimit: 5)
        model.watchNow = { timeline.now }
        model.watchSleep = { timeline.pause(for: $0) }
        // Its own task: the limits cancel the loop, not the test.
        let watching = Task { await model.watch() }
        await watching.value
        #expect(model.phase == .ready)
        #expect(timeline.pauses == [10, 20, 40, 80, 160].map { Duration.milliseconds($0) })
        #expect(await service.waits == 5, "one wait before each pause, not a busy loop")
    }

    // MARK: The vault of an answer

    @Test("an answer to a question of a vault whose questions are not open is refused before Face ID")
    func answerOfAVaultThatIsNotOpen() async throws {
        let fixture = Fixture()
        _ = await fixture.withQuestion()
        var question = PreviewVaultService.sampleQuestion(qid: "ZmFtaWx5LXF1ZXN0aW9uLTAwMQ")
        question.vaultID = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
        question.vaultName = "Family"
        let bar = AnswerBar.make(for: try #require(question.card))
        await fixture.model.send(try #require(bar.secondaryApproval), for: question)
        #expect(fixture.signer.reasons.isEmpty, "no Face ID")
        #expect(await fixture.service.sentAnswers().isEmpty)
        #expect(
            fixture.model.delivery(for: question)
                == .failed("Family is locked on this iPhone. Unlock it in Requests, then answer."))
        // Deny needs no Face ID, and it is refused too: never the key of the selected vault.
        await fixture.model.send(bar.deny, for: question)
        #expect(await fixture.service.sentAnswers().isEmpty)
    }

    @Test("a journal attempt during retry preserves exactly one original signed payload")
    func ownAttemptDuringRetry() async throws {
        let service = AttemptedAnswerService()
        let question = PreviewVaultService.sampleQuestion()
        await service.install(question)
        let signer = ScriptedSigner()
        let model = QuestionsModel(service: service, signer: signer, push: nil,
            deviceName: "Synthetic iPhone", retryInterval: .milliseconds(1))
        await model.refresh()
        let sending = Task { await model.send(AnswerBar.make(for: question.card!).secondaryApproval!, for: question) }
        await service.waitForPost()
        await model.refresh()
        let attempted = try #require(model.questions.first)
        #expect(attempted.answered == .approveAsProduction)
        await model.send(AnswerBar.make(for: question.card!).deny, for: attempted)
        #expect(await service.payloads.count == 1)
        await service.failFirstPost()
        await sending.value
        let payloads = await service.payloads
        #expect(payloads.count == 2)
        #expect(payloads.first == payloads.last)
        #expect(await service.preparations == 1)
        #expect(signer.reasons.count == 1)
        #expect(model.delivery(for: question) == .sent(.approveAsProduction))
    }

    @Test("a restored attempt without known acceptance never claims Answer sent")
    func restoredAttemptIsUnconfirmed() async {
        let fixture = Fixture()
        var attempted = PreviewVaultService.sampleQuestion()
        attempted.answered = .approveOnce
        await fixture.service.setQuestions(enabled: true, questions: [attempted])
        await fixture.model.refresh()
        let unconfirmed = "Not confirmed. You chose: Allow once. Check on MacBook Pro."
        #expect(fixture.model.deliveryText(for: attempted) == unconfirmed)
        #expect(fixture.model.outcome(for: attempted) == QuestionOutcome(text: unconfirmed, tone: .neutral))
    }

    @Test("a receipt names the answer, and never an execution", arguments: [
        (AnswerKind.approve, "Allowed once"), (.approveAsDevelopment, "Allowed as development"),
        (.approveAsProduction, "Allowed as production"), (.deny, "Denied"),
        (.denyWithComment, "Denied with comment"), (.allowConnect, "Allowed"),
    ])
    func receiptNamesTheAnswer(answer: AnswerKind, words: String) {
        #expect(QuestionsModel.sentText(answer, mac: "Mac mini") == "\(words) · Waiting for Mac mini to confirm")
        #expect(QuestionsModel.unconfirmedText(answer, mac: "Mac mini").hasPrefix("Not confirmed. You chose: "))
    }

    @Test("history is only available metadata, clears locally, and disappears on leave")
    func historyPrivacyAndClear() async throws {
        let fixture = Fixture()
        _ = await fixture.withQuestion()
        let info = try await fixture.service.info()
        let vaultID = try #require(info.selected)
        let entry = RequestHistoryEntry(id: "relay:\(vaultID):synthetic", vaultID: vaultID,
            qid: "synthetic", title: "SYNTHETIC_TOKEN", agent: "codex", project: "Synthetic",
            action: "Read", production: false, deviceName: "Synthetic Mac",
            firstSeenAt: 100, lastSeenAt: 120, expiresAt: 300, selectedKind: "approve_once", sentAt: 125)
        await fixture.service.setRequestHistory([
            RequestHistoryVault(vaultID: vaultID, vaultName: "Synthetic", availability: .available, entries: [entry])
        ])
        await fixture.model.refreshHistory()
        #expect(fixture.model.history == [entry])
        #expect(fixture.model.history.first?.outcome == nil)
        await fixture.model.clearLocalHistory(vaultID: vaultID)
        #expect(fixture.model.history.isEmpty)
        #expect(await fixture.service.sentAnswers().isEmpty)
        await fixture.service.setRequestHistory([
            RequestHistoryVault(vaultID: vaultID, vaultName: "Synthetic", availability: .available, entries: [entry])
        ])
        await fixture.model.refreshHistory()
        #expect(fixture.model.history.count == 1)
        fixture.model.vaultWillLeave()
        #expect(fixture.model.historyVaults.isEmpty)
        #expect(fixture.model.history.isEmpty)
        #expect(fixture.model.receiptQuestions.isEmpty)
        #expect(fixture.model.questions.isEmpty)
    }

    @MainActor
    private final class SeenDuringRead {
        var value: (loading: Bool, menu: [String], clearable: [String])?
    }

    /// The menu of the Requests tab can be open during a read. When its entries went away for the time
    /// of the read, iOS built the menu again and dropped the touch of the owner.
    @Test("a new read of the history keeps the entries of the menu, and nothing is cleared meanwhile")
    func historyMenuStaysDuringARead() async throws {
        let fixture = Fixture()
        _ = await fixture.withQuestion()
        let vaultID = try #require(try await fixture.service.info().selected)
        let entry = RequestHistoryEntry(id: "relay:\(vaultID):synthetic", vaultID: vaultID,
            qid: "synthetic", title: "SYNTHETIC_TOKEN", agent: "codex", project: "Synthetic",
            action: "Read", production: false, deviceName: "Synthetic Mac",
            firstSeenAt: 100, lastSeenAt: 120, expiresAt: 300, selectedKind: "approve_once", sentAt: 125)
        await fixture.service.setRequestHistory([
            RequestHistoryVault(vaultID: vaultID, vaultName: "Synthetic", availability: .available, entries: [entry])
        ])
        await fixture.model.refreshHistory()
        #expect(fixture.model.historyMenuVaults.map(\.vaultID) == [vaultID])
        #expect(fixture.model.clearableHistoryVaults.map(\.vaultID) == [vaultID])

        // The answer of the read changes the history, and at that change the read still runs.
        var second = entry
        second.id = "relay:\(vaultID):second"
        await fixture.service.setRequestHistory([
            RequestHistoryVault(vaultID: vaultID, vaultName: "Synthetic", availability: .available, entries: [entry, second])
        ])
        let model = fixture.model
        let seen = SeenDuringRead()
        withObservationTracking {
            _ = model.historyVaults
        } onChange: {
            MainActor.assumeIsolated {
                seen.value = (
                    model.historyLoading, model.historyMenuVaults.map(\.vaultID),
                    model.clearableHistoryVaults.map(\.vaultID))
            }
        }
        await model.refreshHistory()
        let during = try #require(seen.value, "The read must change the history")
        #expect(during.loading)
        #expect(during.menu == [vaultID])
        #expect(during.clearable.isEmpty)
        #expect(model.history.count == 2)
        #expect(model.clearableHistoryVaults.map(\.vaultID) == [vaultID])

        fixture.model.vaultWillLeave()
        #expect(fixture.model.historyMenuVaults.isEmpty)
    }

    @Test("a request changed while Face ID is pending never posts the old choice")
    func changedDuringAuthentication() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        fixture.signer.beforeSigning {
            var changed = question
            changed.card?.digest = "changed-digest"
            changed.card?.run.command = ["rm", "-rf", "important"]
            await fixture.service.setQuestions(enabled: true, questions: [changed])
            await fixture.model.refresh()
        }
        await fixture.model.send(AnswerBar.make(for: question.card!).secondaryApproval!, for: question)
        #expect(await fixture.service.sentAnswers().isEmpty)
        #expect(fixture.model.receiptQuestions.count == 1)
        #expect(fixture.model.outcome(for: fixture.model.receiptQuestions[0])?.tone != .allowed)
    }

    @Test("a lock while Face ID is pending drops request and receipt metadata")
    func lockedDuringAuthentication() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        fixture.signer.beforeSigning { await fixture.model.vaultDidLock() }
        await fixture.model.send(AnswerBar.make(for: question.card!).secondaryApproval!, for: question)
        #expect(await fixture.service.sentAnswers().isEmpty)
        #expect(fixture.model.questions.isEmpty)
        #expect(fixture.model.receiptQuestions.isEmpty)
        #expect(fixture.model.history.isEmpty)
        #expect(fixture.model.phase == .locked)
    }

    @Test("duplicate taps during Face ID cannot prepare another answer")
    func duplicateDuringAuthentication() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        let bar = AnswerBar.make(for: question.card!)
        fixture.signer.beforeSigning { await fixture.model.send(bar.deny, for: question) }
        await fixture.model.send(bar.secondaryApproval!, for: question)
        #expect(await fixture.service.sentAnswers().map(\.answer.kind) == [.approveAsProduction])
        #expect(fixture.model.receiptQuestions.count == 1)
        #expect(fixture.model.outcome(for: fixture.model.receiptQuestions[0])?.tone == .neutral)
    }

    @Test("an answered question waits for the Mac, not for the owner, and Done closes its card")
    func answeredIsNotWaiting() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        let now = Date(timeIntervalSince1970: TimeInterval(question.createdAt + 1))
        #expect(fixture.model.isWaiting(question, at: now))
        #expect(!fixture.model.isWaiting(question, at: Date(timeIntervalSince1970: TimeInterval(question.expiresAt))))
        fixture.signer.beforeSigning { #expect(await !fixture.model.isWaiting(question, at: now)) }
        await fixture.model.send(AnswerBar.make(for: question.card!).secondaryApproval!, for: question)
        #expect(!fixture.model.isWaiting(question, at: now))
        #expect(fixture.model.receiptQuestions.count == 1)
        #expect(fixture.model.closedReceipts.isEmpty)
        fixture.model.dismissReceipt(for: question)
        #expect(fixture.model.receiptQuestions.isEmpty)
        #expect(fixture.model.closedReceipts == [question.requestIdentity])
        fixture.model.vaultDidLock()
        #expect(fixture.model.closedReceipts.isEmpty)
    }

    @Test("an unoffered answer cannot be prepared or authenticated")
    func unofferedChoice() async {
        let fixture = Fixture()
        var question = await fixture.withQuestion()
        question.card?.question.validAnswers = ["once"]
        await fixture.service.setQuestions(enabled: true, questions: [question])
        await fixture.model.refresh()
        let choice = AnswerBar.Choice(answer: RemoteAnswer(kind: .allowProduction), label: "Allow production")
        await fixture.model.send(choice, for: question)
        #expect(await fixture.service.sentAnswers().isEmpty)
        #expect(fixture.signer.reasons.isEmpty)
    }

    // MARK: Connecting a vault from iCloud Drive

    @Test("a cancelled or dismissed relay start cannot replace a newer companion scan", arguments:
        [false, true], SuspendedQuestionsAttachService.Completion.allCases)
    fileprivate func obsoleteRelayStart(dismiss: Bool, completion: SuspendedQuestionsAttachService.Completion) async {
        let fixture = Fixture()
        let service = SuspendedQuestionsAttachService()
        var companionCodes: [String] = []
        let model = QuestionsModel(
            service: service, signer: fixture.signer, push: fixture.push, deviceName: "Test iPhone",
            defaults: fixture.defaults,
            onCompanionCode: { companionCodes.append($0); return nil })
        let request = Task {
            await model.startAttach(link: "https://apassy-relay.example/link#apassy_lnk_old")
        }
        // This gate resumes only after joinAttach has suspended its result, without sleep timing.
        await service.waitForStart()
        #expect(model.attach == .starting)
        if dismiss { model.dismissAttach() } else { model.cancelAttach() }
        let companionCode = pairingLinkText(expiresIn: 300)
        await model.startAttach(link: companionCode)
        #expect(model.attach == .companion)

        await service.complete(completion)
        await request.value
        #expect(model.attach == .companion)
        #expect(companionCodes == [companionCode])
        #expect(await service.pollCalls == 0)
        model.dismissAttach()
    }

    @Test("cancelling a current waiting relay connection still cancels it on the service")
    func cancelCurrentRelayAttach() async {
        let fixture = Fixture()
        let service = SuspendedQuestionsAttachService()
        let model = QuestionsModel(
            service: service, signer: fixture.signer, push: fixture.push, deviceName: "Test iPhone",
            defaults: fixture.defaults)
        let request = Task {
            await model.startAttach(link: "https://apassy-relay.example/link#apassy_lnk_current")
        }
        await service.waitForStart()
        await service.complete(.success)
        await request.value
        guard case .waiting = model.attach else {
            Issue.record("the current response did not reach waiting")
            return
        }
        model.cancelAttach()
        await service.waitForCancel()
        #expect(model.attach == nil)
        #expect(await service.cancelCalls == 1)
    }

    @Test("Connect this iPhone routes a companion QR after dismissal without starting a relay join")
    func companionFromConnectSheet() async throws {
        let pairing = PairingModelTests.Fixture(polls: [.waiting, .paired])
        let fixture = Fixture(onCompanionCode: { pairing.model.receiveCode($0) })
        await fixture.model.refresh()
        let code = pairingLinkText(expiresIn: 300)
        #expect(QuestionsModel.isConnectionCode(code))
        #expect(QuestionsModel.isConnectionCode("  \(code) \n"))
        #expect(!QuestionsModel.isLink(code))
        await fixture.model.startAttach(link: "  \(code) \n")
        #expect(fixture.model.attach == .companion)
        #expect(fixture.model.phase == .off)
        #expect(await fixture.service.attachedAnswerKey() == nil)
        #expect(fixture.signer.renewals == 0)
        #expect(fixture.signer.reasons.isEmpty)
        #expect(pairing.model.step == .welcome)
        #expect(pairing.model.hasScannedCode)
        #expect(pairing.mac.requests.isEmpty)

        // The host dismisses the scanner before opening the prepared companion flow.
        fixture.model.dismissAttach()
        #expect(fixture.model.attach == nil)
        #expect(pairing.model.hasScannedCode)
        pairing.model.startScanning()
        #expect(await waitUntil {
            if case .code = pairing.model.step { return true }
            return false
        })
        #expect(await waitUntil { pairing.model.step == .paired(macName: "Mac mini") })
        #expect(pairing.paired.isEmpty)
        pairing.model.finish()
        #expect(pairing.paired.count == 1)
    }

    @Test("Connect this iPhone rejects malformed or expired companion QR without a relay fallback")
    func invalidCompanionFromConnectSheet() async {
        let valid = pairingLinkText(expiresIn: 300)
        let invalid = [
            pairingLinkText(expiresIn: -10),
            valid + "&v=1",
            valid.replacingOccurrences(of: "p=48620", with: "p=0"),
            "apassy://pair/wrong/link#apassy_lnk_abc",
            "APASSY://pair/wrong/link#apassy_lnk_abc",
        ]
        for code in invalid {
            var called = false
            let fixture = Fixture(onCompanionCode: { _ in called = true; return nil })
            await fixture.model.startAttach(link: code)
            guard case .failed = fixture.model.attach else {
                Issue.record("invalid companion code started a connection")
                continue
            }
            #expect(!called)
            #expect(await fixture.service.attachedAnswerKey() == nil)
        }
    }

    @Test("an existing companion pairing keeps its keys and stays in the connect sheet")
    func companionGuardFromConnectSheet() async throws {
        let pairing = PairingModelTests.Fixture(polls: [.paired])
        #expect(await pairing.scanToCode())
        #expect(await waitUntil { pairing.model.step == .paired(macName: "Mac mini") })
        let saved = try #require(try pairing.store.load())
        let fixture = Fixture(onCompanionCode: { pairing.model.receiveCode($0) })
        await fixture.model.startAttach(link: pairingLinkText(expiresIn: 300))
        guard case .failed = fixture.model.attach else {
            Issue.record("existing pairing was replaced")
            return
        }
        #expect(try pairing.store.load() == saved)
        #expect(pairing.model.step == .paired(macName: "Mac mini"))
        #expect(await fixture.service.attachedAnswerKey() == nil)
        pairing.model.finish()
    }

    @Test("Connect this iPhone takes each kind of the Mac's codes: a Connect code goes to the join of Connect")
    func everyKindOfCode() async {
        let connect = "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))_\(String(repeating: "ab", count: 16))"
        let fixture = Fixture()
        await fixture.model.refresh()
        #expect(QuestionsModel.isConnectionCode(connect))
        await fixture.model.startAttach(link: "  \(connect)\n")
        #expect(fixture.model.attach == .connect(connect))
        #expect(fixture.model.handsOn)
        #expect(await fixture.service.attachedAnswerKey() == nil)
        fixture.model.dismissAttach()
        #expect(fixture.model.attach == nil)

        // A node pairing code keeps its note; a cut Connect code gets the core's reason.
        let node = "https://100.64.0.7:8444/pair#apassy_tcd_\(String(repeating: "cd", count: 32))"
        for (text, reason) in [(node, ApassyCode.nodePairingText), ("apassy_alk_", ApassyCode.connectInvalidText)] {
            #expect(!QuestionsModel.isConnectionCode(text))
            await fixture.model.startAttach(link: text)
            #expect(fixture.model.attach == .failed(reason))
        }
        #expect(await fixture.service.attachedAnswerKey() == nil)
    }

    @Test("a device link connects the vault after the Mac confirms")
    func attach() async {
        let fixture = Fixture()
        await fixture.model.refresh()
        #expect(fixture.model.phase == .off)
        await fixture.model.startAttach(link: "not a link")
        guard case .failed(let message) = fixture.model.attach else {
            Issue.record("a text that is not a link started")
            return
        }
        #expect(message == ApassyCode.notApassyText)
        await fixture.model.startAttach(
            link: "https://apassy-relay.example/link#apassy_lnk_t_7k2m5q4x3c_00", pollInterval: .milliseconds(10))
        guard case .waiting(let info) = fixture.model.attach else {
            Issue.record("no words shown")
            return
        }
        #expect(info.words == ["amber", "marble"])
        await fixture.model.attachFinished()
        #expect(fixture.model.attach == .attached)
        #expect(fixture.model.phase == .ready)
        #expect(await fixture.service.registeredAnswerKey() == fixture.signer.key)
        #expect(await fixture.service.attachedAnswerKey() == fixture.signer.key)
    }

    private static let nodeLink =
        "https://100.64.0.7:8444/link#apassy_lnk_t_7k2m5q4x3c_00&pin=u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE"
    private static let dialLink =
        nodeLink + "&alt=wss://connect.example.test/v1/tunnel/dial/node_aaaaaaaaaa&node=node_aaaaaaaaaa"

    @Test("Connect this iPhone names why the Mac does not answer")
    func attachUnreachable() async {
        let silent = VaultError(.relayUnreachable, "The relay cannot be reached.")
        let tailscale = "Turn on Tailscale on this iPhone to reach your Mac, then try again."
        let cases: [(String, ConnectDialState, String)] = [
            (Self.dialLink, .notOnConnect, "Turn on Tailscale, or join the Connect account of your Mac in Settings."),
            (Self.dialLink, .refused, "Apassy Connect refused this iPhone. Check Apassy on your Mac."),
            (Self.dialLink, .unused, tailscale),
            (Self.nodeLink, .refused, tailscale),
            // A hosted relay keeps its own words.
            ("https://apassy-relay.example/link#apassy_lnk_t_7k2m5q4x3c_00", .refused, silent.message),
        ]
        for (link, state, message) in cases {
            let fixture = Fixture()
            await fixture.model.refresh()
            await fixture.service.setConnectDial(route: false, state: state)
            await fixture.service.failNextAttach(silent)
            await fixture.model.startAttach(link: link)
            #expect(fixture.model.attach == .failed(message))
        }
    }

    @Test("while the Mac is awaited, Connect this iPhone reads the dial once for a silence")
    func attachPollReadsTheDialOnce() async {
        let fixture = Fixture()
        await fixture.model.refresh()
        await fixture.service.setConnectDial(route: false, state: .macOffline)
        await fixture.service.failAttachPolls(
            Array(repeating: VaultError(.relayUnreachable, "The relay cannot be reached."), count: 5))
        await fixture.model.startAttach(link: Self.dialLink, pollInterval: .milliseconds(20))
        #expect(
            await waitUntil {
                fixture.model.attachNotice == "Your Mac is offline. Open Apassy there and unlock the vault."
            })
        await fixture.model.attachFinished()
        #expect(fixture.model.attach == .attached)
        #expect(fixture.model.attachNotice == nil)
        #expect(await fixture.service.connectStatusReads() == 1)
    }

    @Test("Connect pairing offers push only after confirmation and an explicit notification action")
    func connectPairingPush() async {
        let fixture = Fixture()
        await fixture.model.refresh()
        await fixture.model.startAttach(
            link: "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_00&handoff=synthetic.capsule",
            pollInterval: .milliseconds(10))
        guard case .waiting = fixture.model.attach else { Issue.record("no safety words"); return }
        #expect(fixture.push.asked == 0)
        #expect(fixture.signer.renewals == 1, "A retained Keychain key from before reinstall is not reused")
        await fixture.model.attachFinished()
        #expect(fixture.model.attach == .attached)
        #expect(fixture.model.phase == .ready)
        #expect(await fixture.service.attachedAnswerKey() == fixture.signer.key)
        #expect(fixture.push.asked == 0, "Pairing does not prompt for notifications")
        await fixture.model.setNotifications(true)
        #expect(fixture.push.asked == 1)
        await fixture.model.receivePushToken(Data([9, 8, 7]))
        #expect(await fixture.service.currentPushToken() == Data([9, 8, 7]))
        fixture.model.dismissAttach()
        #expect(fixture.model.attach == nil)
        #expect(fixture.model.phase == .ready, "Open Requests keeps the confirmed connection")
    }

    @Test("a removed device connects again with a new answer key")
    func attachAfterRemoval() async {
        let fixture = Fixture()
        await fixture.service.setQuestions(enabled: true, removed: true)
        await fixture.model.refresh()
        #expect(fixture.model.status.removed)
        let oldKey = fixture.signer.key
        await fixture.model.startAttach(
            link: "https://apassy-relay.example/link#apassy_lnk_t_7k2m5q4x3c_00", pollInterval: .milliseconds(10))
        #expect(fixture.signer.renewals == 1)
        #expect(fixture.signer.key != oldKey)
        #expect(await fixture.service.attachedAnswerKey() == fixture.signer.key)
        fixture.model.cancelAttach()
    }

    private static let hostedLink = "https://apassy-relay.example/link#apassy_lnk_t_7k2m5q4x3c_00"
    private static let handoffLink = hostedLink + "&handoff=synthetic.capsule"

    /// The keys that `joinAttach` got for `link`, in order.
    private func sentKeys(_ fixture: Fixture, link: String) async -> [Data] {
        let calls = await fixture.service.attachCalls()
        #expect(calls.allSatisfy { $0.link == link }, "the same link each time")
        return calls.map(\.answerKey)
    }

    @Test("a removal that only the relay knows gives one new answer key and one more try", arguments: [false, true])
    func attachAfterRelayRemoval(handoff: Bool) async {
        let fixture = Fixture()
        let link = handoff ? Self.handoffLink : Self.hostedLink
        let oldKey = fixture.signer.key
        await fixture.service.setQuestions(enabled: true, answerKey: oldKey)
        await fixture.model.refresh()
        #expect(!fixture.model.canConnect)
        await fixture.service.setQuestionsRelayRemoved(true)
        await fixture.model.refresh()
        #expect(fixture.model.canConnect, "the connection is reachable after the relay says removed")
        #expect(fixture.signer.renewals == 0, "a read alone renews nothing")

        await fixture.model.startAttach(link: link, pollInterval: .milliseconds(10))
        #expect(fixture.signer.renewals == 1)
        #expect(await sentKeys(fixture, link: link) == [oldKey, fixture.signer.key])
        await fixture.model.attachFinished()
        #expect(fixture.model.attach == .attached)
        #expect(await fixture.service.registeredAnswerKey() == fixture.signer.key)
        #expect(!fixture.model.canConnect)
    }

    @Test("a core that says removed again gets no second renewal")
    func attachRenewsOnce() async {
        let fixture = Fixture()
        await fixture.service.setQuestions(enabled: true, answerKey: fixture.signer.key)
        await fixture.service.setQuestionsRelayRemoved(true)
        await fixture.model.refresh()
        // The first call fails with this error, and the second with the key that a row holds now.
        await fixture.service.failNextAttach(VaultError(.removed, "Removed."))
        await fixture.service.setQuestions(
            enabled: true, answerKey: Data([4] + [UInt8](repeating: 2, count: 64)))
        await fixture.model.startAttach(link: Self.handoffLink)
        guard case .failed = fixture.model.attach else { Issue.record("it started"); return }
        #expect(fixture.signer.renewals == 1)
        #expect(await fixture.service.attachCalls().count == 2)
    }

    @Test("a refusal after a failed read never renews the answer key", arguments: [false, true])
    func refusalKeepsTheKey(handoff: Bool) async {
        let fixture = Fixture()
        let key = fixture.signer.key
        // The first read of this launch fails: the status is still its default, not "off".
        await fixture.service.setQuestions(enabled: true, answerKey: key)
        await fixture.service.setQuestionsNode(NodeInfo(origin: "https://100.64.0.7:8444"), unreachable: true)
        await fixture.model.refresh()
        guard case .failed = fixture.model.phase else { Issue.record("the read worked"); return }
        #expect(!fixture.model.status.enabled)
        let link = handoff ? Self.handoffLink : Self.hostedLink
        for error in [
            nil, VaultError(.relayUnreachable, "The relay cannot be reached."),
            VaultError(.relayEnded, "Approvals through this relay have ended."),
            VaultError(.pinMismatch, "Another certificate."),
        ] {
            if let error {
                await fixture.service.setQuestionsRelayRemoved(true)
                await fixture.service.failNextAttach(error)
            }
            await fixture.model.startAttach(link: link)
            guard case .failed = fixture.model.attach else { Issue.record("it started"); return }
        }
        #expect(fixture.signer.renewals == 0)
        #expect(await sentKeys(fixture, link: link) == [key, key, key, key])
    }

    @Test("a read that failed after a good one does not count as no team")
    func staleOffKeepsTheKey() async {
        let fixture = Fixture()
        await fixture.model.refresh()
        #expect(fixture.model.phase == .off)
        await fixture.service.setQuestions(enabled: true, answerKey: fixture.signer.key)
        await fixture.service.setQuestionsNode(NodeInfo(origin: "https://100.64.0.7:8444"), unreachable: true)
        await fixture.model.refresh()
        await fixture.model.startAttach(link: Self.handoffLink)
        guard case .failed(let message) = fixture.model.attach else { Issue.record("it started"); return }
        #expect(message.contains("still connected") && message.contains("“Answers requests”"))
        #expect(!message.contains("Syncs vaults"))
        #expect(fixture.signer.renewals == 0)
    }

    // MARK: The outcome in place of the bar

    @Test("an open question has no outcome; this iPhone's answer, a settle, or the expiry replace the bar")
    func outcomes() async {
        let fixture = Fixture()
        let question = await fixture.withQuestion()
        #expect(fixture.model.outcome(for: fixture.model.questions[0]) == nil)

        await fixture.model.send(AnswerBar.make(for: question.card!).deny, for: fixture.model.questions[0])
        #expect(fixture.model.outcome(for: fixture.model.questions[0])
            == QuestionOutcome(text: QuestionsModel.sentText(.deny, mac: question.askerName), tone: .neutral))

        await fixture.service.settleQuestion(qid: question.qid, by: "Mac mini")
        await fixture.model.refresh()
        #expect(fixture.model.outcome(for: fixture.model.questions[0])
            == QuestionOutcome(text: "Allowed on Mac mini", tone: .allowed))

        var denied = PreviewVaultService.sampleQuestion()
        denied.state = .settled
        denied.settle = QuestionSettle(outcome: "denied", deviceName: "MacBook Pro", at: 1)
        #expect(fixture.model.outcome(for: denied) == QuestionOutcome(text: "Denied on MacBook Pro", tone: .denied))
        denied.settle = QuestionSettle(outcome: "timed_out", at: 1)
        #expect(fixture.model.outcome(for: denied)?.text == "Expired")

        let late = PreviewVaultService.sampleQuestion(qid: "late", now: Date().addingTimeInterval(-301))
        #expect(late.state == .open)
        #expect(fixture.model.outcome(for: late) == QuestionOutcome(text: "Expired", tone: .neutral))
    }

    // MARK: Opening a notification

    @Test("a generic notification refreshes the list once without choosing a question")
    func notificationOpensTheList() async {
        let fixture = Fixture()
        let older = PreviewVaultService.sampleQuestion(qid: "older", now: Date().addingTimeInterval(-60))
        let newer = PreviewVaultService.sampleQuestion(qid: "newer")
        var expired = PreviewVaultService.sampleQuestion(qid: "ended", now: Date().addingTimeInterval(5))
        expired.state = .expired
        await fixture.service.setQuestions(enabled: true, questions: [older, newer, expired])
        await fixture.model.refresh()
        #expect(await fixture.model.takeFocus(stillFree: { true }) == nil)
        #expect(fixture.model.focusRequests == 0)

        fixture.push.open()
        #expect(fixture.model.focusRequests == 1)
        #expect(await fixture.model.takeFocus(stillFree: { true }) == nil)
        #expect(await fixture.model.takeFocus(stillFree: { true }) == nil)

        await fixture.service.setQuestions(enabled: true, questions: [expired])
        await fixture.model.refresh()
        fixture.push.open()
        #expect(fixture.model.focusRequests == 2)
        #expect(await fixture.model.takeFocus(stillFree: { true }) == nil)
    }

    @Test("an old generic push never opens an unrelated newer request")
    func staleNotificationRefreshesTheList() async {
        let fixture = Fixture()
        let older = PreviewVaultService.sampleQuestion(qid: "older", now: Date().addingTimeInterval(-60))
        await fixture.service.setQuestions(enabled: true, questions: [older])
        await fixture.model.refresh()
        // The list on the iPhone is old: the newer question reaches it only with the refresh.
        let newer = PreviewVaultService.sampleQuestion(qid: "newer")
        var settled = older
        settled.state = .settled
        settled.settle = QuestionSettle(outcome: "approved", deviceName: "Test Mac", at: 1)
        await fixture.service.setQuestions(enabled: true, questions: [settled, newer])
        fixture.push.open()
        #expect(await fixture.model.takeFocus(stillFree: { true }) == nil)
        #expect(fixture.model.waiting.map(\.qid) == ["newer"])
        #expect(fixture.model.unlockPrompt == nil)
    }

    @Test("an opened notification opens nothing when the owner opened something during the refresh")
    func notificationYieldsToTheOwner() async {
        let fixture = Fixture()
        await fixture.service.setQuestions(enabled: true, questions: [PreviewVaultService.sampleQuestion(qid: "q")])
        await fixture.model.refresh()
        fixture.push.open()
        var asked = 0
        #expect(await fixture.model.takeFocus(stillFree: { asked += 1; return false }) == nil)
        #expect(asked == 1)
        // The request is used up: a later look opens nothing either.
        #expect(await fixture.model.takeFocus(stillFree: { true }) == nil)
    }
}

/// Models a durable attempted marker becoming visible while an exact signed POST is retried.
private actor AttemptedAnswerService: VaultService {
    struct Payload: Equatable, Sendable {
        let qid: String
        let answer: RemoteAnswer
        let time: Int64
        let signature: Data?
        let vaultID: String?
    }
    private let inner = PreviewVaultService()
    private var question: RemoteQuestion?
    private var post: CheckedContinuation<Void, Never>?
    private var started: CheckedContinuation<Void, Never>?
    private(set) var payloads: [Payload] = []
    private(set) var preparations = 0
    private(set) var waits = 0

    func install(_ question: RemoteQuestion) async {
        self.question = question
        await inner.setQuestions(enabled: true, questions: [question])
    }
    func installRemoved() async { await inner.setQuestions(enabled: true, removed: true) }
    /// Ends at once without news. The limit stops a watch loop that lost its pause.
    func questionsWait(timeout: Int) async throws -> Bool {
        waits += 1
        if waits >= 50 { cancelCurrentTask() }
        return false
    }
    func questionsList() async throws -> QuestionsList { try await inner.questionsList() }
    func answerKeyRegister(publicKey: Data) async throws -> AnswerKeyRegistration {
        try await inner.answerKeyRegister(publicKey: publicKey)
    }
    func questionAnswerString(qid: String, answer: RemoteAnswer, vaultID: String?) async throws -> PreparedAnswer {
        preparations += 1
        return try await inner.questionAnswerString(qid: qid, answer: answer, vaultID: vaultID)
    }
    func questionAnswer(qid: String, answer: RemoteAnswer, time: Int64, signature: Data?, vaultID: String?) async throws -> SentAnswer {
        payloads.append(Payload(qid: qid, answer: answer, time: time, signature: signature, vaultID: vaultID))
        if payloads.count == 1 {
            var pending = question!
            pending.answered = answer.kind
            let key = await inner.registeredAnswerKey()
            await inner.setQuestions(enabled: true, questions: [pending], answerKey: key)
            await withCheckedContinuation { continuation in
                post = continuation
                started?.resume()
                started = nil
            }
            throw VaultError(.relayUnreachable, "Synthetic lost response")
        }
        return SentAnswer(id: 2, at: time, kind: answer.kind)
    }
    func waitForPost() async {
        if post != nil { return }
        await withCheckedContinuation { started = $0 }
    }
    func failFirstPost() { post?.resume(); post = nil }
    func info() async throws -> CoreInfo { try await inner.info() }
    func select(vaultID: String) async throws { try await inner.select(vaultID: vaultID) }
    func unlock(passphrase: String, keep: Bool) async throws { try await inner.unlock(passphrase: passphrase, keep: keep) }
    func lock() async throws { try await inner.lock() }
    func suspend() async throws { try await inner.suspend() }
    func resume() async throws -> Bool { try await inner.resume() }
    func checkPassphrase(_ passphrase: String) async throws -> Bool { try await inner.checkPassphrase(passphrase) }
    func createLocalVault(name: String, passphrase: String) async throws -> VaultEntry {
        try await inner.createLocalVault(name: name, passphrase: passphrase)
    }
    func removeVault(id: String, force: Bool) async throws -> Bool { try await inner.removeVault(id: id, force: force) }
    func joinStart(link: String, deviceName: String, answerKey: Data?) async throws -> JoinInfo {
        try await inner.joinStart(link: link, deviceName: deviceName, answerKey: answerKey)
    }
    func joinPoll() async throws -> JoinInfo { try await inner.joinPoll() }
    func joinCancel() async throws { try await inner.joinCancel() }
    func joinFinish(passphrase: String) async throws -> VaultEntry { try await inner.joinFinish(passphrase: passphrase) }
    func items(archived: ArchiveFilter) async throws -> [ItemRow] { try await inner.items(archived: archived) }
    func item(id: UInt64) async throws -> ItemDetail { try await inner.item(id: id) }
    func reveal(id: UInt64, field: String) async throws -> String { try await inner.reveal(id: id, field: field) }
    func totp(id: UInt64, field: String) async throws -> TotpCode { try await inner.totp(id: id, field: field) }
    func history(id: UInt64) async throws -> [ItemEvent] { try await inner.history(id: id) }
    func save(id: UInt64?, revision: UInt64?, draft: ItemDraft) async throws -> SavedItem {
        try await inner.save(id: id, revision: revision, draft: draft)
    }
    func archive(id: UInt64, archived: Bool) async throws { try await inner.archive(id: id, archived: archived) }
    func delete(id: UInt64, revision: UInt64) async throws { try await inner.delete(id: id, revision: revision) }
    func generate(_ options: GeneratorOptions) async throws -> GeneratedPassword { try await inner.generate(options) }
    func strength(_ value: String) async throws -> Strength { try await inner.strength(value) }
    func watchtower() async throws -> WatchtowerReport { try await inner.watchtower() }
    func sync() async throws -> SyncStatus { try await inner.sync() }
    func syncStatus() async throws -> SyncStatus { try await inner.syncStatus() }
    func syncWait(timeout: Int) async throws -> Bool { try await inner.syncWait(timeout: timeout) }
    func takeNewPassphrase(_ passphrase: String) async throws -> PassphraseChange {
        try await inner.takeNewPassphrase(passphrase)
    }
    func useRelayCopy() async throws -> SyncStatus { try await inner.useRelayCopy() }
    func devices() async throws -> [RelayDevice] { try await inner.devices() }
    func autofillList(domains: [String]) async throws -> AutofillList { try await inner.autofillList(domains: domains) }
    func autofillCredential(id: UInt64) async throws -> FillCredential { try await inner.autofillCredential(id: id) }
    func credentialIdentities() async throws -> [CredentialIdentity] { try await inner.credentialIdentities() }
}
