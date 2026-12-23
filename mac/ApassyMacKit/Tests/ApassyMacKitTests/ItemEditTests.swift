import Foundation
import Testing
@testable import ApassyMacKit

@Test func sendsOnlyHexAndConsumesEachSecretInputOnce() throws {
    let source = "synthetic \"\\\né"
    let bytes = Array(source.utf8)
    let hex = bytes.map { String(format: "%02x", $0) }.joined()
    let secret = SecretInput(source)
    let request = ItemRequest(op: "item_create", draft: ItemDraft())
    let input = try request.bytes(secrets: [.token: secret], detailSecrets: [nil, SecretInput(source)])
    try input.consume { buffer in
        let data = Data(buffer.dropLast())
        let rawSecretFound = data.range(of: Data(bytes)) != nil
        #expect(!rawSecretFound)
        let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect((object["secrets"] as? [String: String])?["token"] == hex)
        let details = try #require(object["detail_secrets"] as? [Any])
        #expect(details.first is NSNull)
        #expect(details.last as? String == hex)
        #expect(buffer.last == 0)
    }
    #expect(throws: CoreError.self) { try request.bytes(secrets: [.token: secret]) }
    #expect(throws: CoreError.self) { try input.consume { _ in () } }
}

@Test func erasesItemBytesBeforeReleasingStorage() {
    var bytes = Array("synthetic erase check".utf8)
    zeroItemBytes(&bytes)
    #expect(bytes.count == 21)
    #expect(bytes.allSatisfy { $0 == 0 })
}

@Test func findsTheTopLevelOperationInAnErasableRequest() throws {
    let json = #"{"details":{"op":"item"},"query":"a \"quoted\" value","op":"sync_now"}"#
    let request = CoreRequestBytes(Array(json.utf8) + [0])
    #expect(request.operationName == "sync_now")
    try request.consume { bytes in
        #expect(bytes.elementsEqual(Array(json.utf8) + [0]))
    }
    #expect(request.operationName == nil)
}

@Test func deleteConfirmationHasNoReturnAction() {
    #expect(!ItemConfirmation.delete.allowsDefaultAction)
    #expect(ItemConfirmation.archive.allowsDefaultAction)
}

@MainActor
@Test func fakeOwnerCheckRevealsAndClearsOnTheClockAndLock() async throws {
    let clock = ItemTestClock()
    let transport = FakeTransport(state: .unlocked)
    let model = ItemEditModel(core: MacCore(transport: transport), sleep: { await clock.sleep($0) })
    model.start()
    defer { model.stop() }
    await model.select(id: 12, revision: 3)
    #expect(model.actions?.production == false)

    await model.reveal(id: 12, revision: 3)
    let check = try await waitForCheck(model)
    #expect(check.subject == "item")
    #expect(check.item == 12)
    #expect(model.status == .checking(check.attempt))
    await model.receive(CoreEvent(topics: ["session"]))?.value
    #expect(model.ownerCheck == check)
    #expect(model.status == .checking(check.attempt))
    let passphrase = VaultPassphrase(FakeTransport.fixturePassphrase)
    await model.submitOwnerCheck(passphrase: passphrase, checkID: check.checkID)
    #expect(throws: CoreError.self) {
        try passphrase.append(to: Data(#"{"op":"owner_check_finish"}"#.utf8))
    }
    let first = try #require(model.revealed)
    #expect(first.hasValue("secret"))
    await model.receive(CoreEvent(topics: ["session"]))?.value
    #expect(model.revealed === first)
    #expect(first.withValue("secret") { $0.elementsEqual("synthetic-only".utf8) } == true)
    #expect(await clock.advance() == .seconds(30))
    try await waitUntil { model.revealed == nil }
    #expect(!first.hasValue("secret"))

    await model.reveal(id: 12, revision: 3)
    let secondCheck = try await waitForCheck(model)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: secondCheck.checkID)
    let second = try #require(model.revealed)
    await transport.simulateAutoLock()
    await model.receive(CoreEvent(topics: ["session"]))?.value
    #expect(model.revealed == nil)
    #expect(!second.hasValue("secret"))
    _ = await clock.advance()
}

@MainActor
@Test func wipesRevealWhenLockArrivesDuringTheRead() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let gate = RevealGate()
    let model = ItemEditModel(core: core, readRevealed: { attempt in
        let value = try await core.itemRevealed(attempt)
        await gate.pause(value)
        return value
    })
    var outcomes = 0
    model.onOutcome = { _ in outcomes += 1 }
    model.start()
    defer {
        gate.resume()
        model.stop()
    }

    await model.select(id: 12, revision: 3)
    await model.reveal(id: 12, revision: 3)
    let check = try await waitForCheck(model)
    try await core.ownerCheckFinish(
        check.checkID, outcome: .passphrase, passphrase: VaultPassphrase(FakeTransport.fixturePassphrase)
    )
    let reading = await model.receive(CoreEvent(topics: ["items"]))
    try await waitUntil { gate.value != nil }
    let value = try #require(gate.value)
    #expect(value.hasValue("secret"))

    await fake.simulateAutoLock()
    await model.receive(CoreEvent(topics: ["session"]))
    gate.resume()
    await reading?.value

    #expect(model.revealed == nil)
    #expect(!value.hasValue("secret"))
    #expect(outcomes == 0)
}

@MainActor
@Test func aFieldRevealHasOnlyTheFieldOfItsOwnerCheck() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let model = ItemEditModel(core: core)
    model.start()
    defer { model.stop() }
    var draft = ItemDraft()
    draft.name = "Synthetic key"
    draft.details = [ItemDraftDetail(label: "PIN", hidden: true)]
    let saved = try await model.save(draft, secrets: [:], detailSecrets: [])
    let pin = "x_50494e"
    await model.select(id: saved.id, revision: saved.revision)
    #expect(model.actions?.copyable == ["token", pin])

    for (field, other) in [(pin, "token"), ("token", pin)] {
        await model.reveal(id: saved.id, revision: saved.revision, field: field)
        #expect(model.revealed == nil)
        let check = try await waitForCheck(model)
        await model.submitOwnerCheck(
            passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID
        )
        let shown = try #require(model.revealed)
        #expect(shown.hasValue(field))
        #expect(!shown.hasValue(other))
    }

    await model.reveal(id: saved.id, revision: saved.revision, field: "missing")
    #expect(model.status == .failed("This credential action is not available."))
    #expect(model.ownerCheck == nil)
    #expect(model.revealed == nil)
}

@Test func aRevealWithoutAUsableFieldNeverShowsAllFields() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    for request in [
        ItemRequest(op: "item_reveal_field", id: 12, revision: 3),
        ItemRequest(op: "item_reveal_field", id: 12, field: "secret"),
        ItemRequest(op: "item_reveal", id: 12, revision: 3, field: "secret"),
    ] {
        do {
            _ = try await core.itemStart(request)
            Issue.record("Expected a refused request")
        } catch let error as ItemEditFailure {
            #expect(error.code == "invalid_input")
        }
    }
}

@MainActor
@Test func aReplyWithoutTheRequestedFieldIsWipedAndFails() async throws {
    let other = try revealedReply(id: 12, field: "password", value: "synthetic-other")
    let model = ItemEditModel(core: MacCore(transport: FakeTransport(state: .unlocked)), readRevealed: { _ in other })
    model.start()
    defer { model.stop() }
    await model.select(id: 12, revision: 3)
    await model.reveal(id: 12, revision: 3, field: "secret")
    let check = try await waitForCheck(model)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID)
    try await waitUntil { !model.isWorking }
    #expect(model.status == .failed("Apassy could not complete the credential action."))
    #expect(model.revealed == nil)
    #expect(!other.hasValue("password"))
}

@Test func aFileNeedsOnlyTheRevealOfItsContents() throws {
    let contents = Data("synthetic file".utf8)
    let main = R9Template.file.mainName
    let item = ItemDetails(
        id: 31, name: "Synthetic file.txt", kind: .custom, service: R9Template.file.marker, project: "", notes: "",
        username: "", website: "", host: "", revision: 1, archived: false,
        secretFields: [SecretField(name: main, label: main)],
        details: [Detail(name: "x_46696c65206e616d65", label: R9TemplateFile.nameLabel, hidden: true)]
    )
    // The stored name is protected and was not revealed, so the file has the name of the item.
    let file = try R9TemplateFile(
        item, revealed: revealedReply(id: 31, field: main, value: contents.base64EncodedString())
    )
    #expect(file.name == "Synthetic file.txt")
    #expect(file.contents == contents)
    #expect(throws: R9TemplateError.self) {
        try R9TemplateFile(item, revealed: revealedReply(id: 31, field: "x_46696c65206e616d65", value: "name.txt"))
    }
}

private func revealedReply(id: Int64, field: String, value: String) throws -> RevealedSecrets {
    let hex = value.utf8.map { String(format: "%02x", $0) }.joined()
    let wire = #"{"ok":true,"result":{"id":\#(id),"seconds":30,"values":[{"field":"\#(field)","label":"Field","hex":"\#(hex)"}]}}"#
    return try RevealedSecrets.decode(SecretReply(Array(wire.utf8)))
}

@MainActor
private final class RevealGate {
    private(set) var value: RevealedSecrets?
    private var waiting: CheckedContinuation<Void, Never>?

    func pause(_ value: RevealedSecrets) async {
        await withCheckedContinuation {
            self.value = value
            waiting = $0
        }
    }

    func resume() {
        waiting?.resume()
        waiting = nil
    }
}

@MainActor
@Test func productionAsksForAnOwnerCheckOnlyWhenTurnedOff() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let model = ItemEditModel(core: core)
    model.start()
    defer { model.stop() }

    await model.select(id: 12, revision: 3)
    await model.changeEnvironment(id: 12, revision: 3, to: .production)
    guard case .done(let result) = model.status else { Issue.record("Expected a completed change"); return }
    #expect(result.outcome == .saved)
    #expect(model.ownerCheck == nil)
    #expect(try await core.itemActions(id: 12).production)

    await model.changeEnvironment(id: 12, revision: 3, to: .development)
    let check = try await waitForCheck(model)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID)
    #expect(try await !core.itemActions(id: 12).production)

    await fake.register(op: "item_attempt") { fake, _ in
        try fake.failure("not_found", "The credential action ended.")
    }
    await model.receive(CoreEvent(topics: ["session"]))?.value
    #expect(model.status == .idle)
}

@MainActor
@Test func cancelsItemCheckWithoutDeletingOrHandlingQuestionChecks() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let model = ItemEditModel(core: core)
    model.start()
    defer { model.stop() }

    await model.select(id: 12, revision: 3)
    await model.delete(id: 12, revision: 3)
    let check = try await waitForCheck(model)
    await fake.emitOwnerCheck(.check(OwnerCheck(
        checkID: "different-subject", attempt: check.attempt, question: 1, method: .touchID,
        title: "Test", reason: "Test", fresh: true, allowPassphrase: true, error: nil, subject: "question"
    )))
    await model.cancel(checkID: check.checkID)
    #expect(model.ownerCheck == nil)
    #expect(model.status == .idle)
    #expect(try await core.item(id: 12).id == 12)
}

private actor ItemTestClock {
    private var waits: [(Duration, CheckedContinuation<Void, Never>)] = []

    func sleep(_ duration: Duration) async {
        await withCheckedContinuation { waits.append((duration, $0)) }
    }

    func advance() async -> Duration? {
        let deadline = ContinuousClock.now + .seconds(2)
        while waits.isEmpty && ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
        guard !waits.isEmpty else { return nil }
        let (duration, next) = waits.removeFirst()
        next.resume()
        return duration
    }
}

@MainActor
private func waitForCheck(_ model: ItemEditModel) async throws -> OwnerCheck {
    try await waitUntil { model.ownerCheck != nil }
    return try #require(model.ownerCheck)
}

@MainActor
private func waitUntil(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now + .seconds(2)
    while !condition() && ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(5))
    }
    try #require(condition())
}

@MainActor
@Test func answersTightenWithoutACheckAndAlwaysAskNeedsACheckToTurnOff() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let model = ItemEditModel(core: core)
    model.start()
    defer { model.stop() }
    await model.select(id: 12, revision: 3)

    let answer = try #require(model.actions?.answers.first)
    await model.removeAnswer(id: 12, revision: 3, answer: answer.id)
    #expect(model.actions?.answers.contains(answer) == false)
    #expect(model.ownerCheck == nil)

    await model.setAlwaysAsk(id: 12, revision: 3, on: true)
    #expect(model.actions?.alwaysAsk == true)
    #expect(model.ownerCheck == nil)
    await model.setAlwaysAsk(id: 12, revision: 3, on: false)
    let check = try await waitForCheck(model)
    #expect(model.actions?.alwaysAsk == true)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID)
    #expect(model.actions?.alwaysAsk == false)
}

@MainActor
@Test func reviewListChangesOnlyAfterConfirmation() async throws {
    let transport = FakeTransport(state: .unlocked)
    let core = MacCore(transport: transport)
    let review = ReviewModel(core: core)
    let model = ItemEditModel(core: core)
    model.start()
    defer { model.stop(); review.stop() }
    await review.receive(CoreEvent(topics: ["session"]))?.value
    #expect(review.items.map(\.id) == [13])
    #expect(review.items.map(\.name) == ["Stripe live"])
    await model.select(id: 13, revision: 3)
    let settings = try #require(model.actions?.review)
    #expect(settings.connector == "https://api.stripe.com")
    await model.confirmReview(id: 13, revision: 3, digest: "old-digest")
    guard case .failed = model.status else { Issue.record("Expected a conflict"); return }
    #expect(model.actions?.review?.digest == settings.digest)
    await model.confirmReview(id: 13, revision: 3, digest: settings.digest)
    let check = try await waitForCheck(model)
    #expect(review.count == 1)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID)
    await review.receive(CoreEvent(topics: ["review"]))?.value
    #expect(model.actions?.review == nil)
    #expect(review.count == 0)
}


@MainActor
@Test func reviewListReloadsOnSyncAndClearsOnLockAndVaultChange() async throws {
    let transport = FakeTransport(state: .unlocked)
    let core = MacCore(transport: transport)
    let review = ReviewModel(core: core)
    defer { review.stop() }

    await review.refresh()?.value
    #expect(review.items.map(\.id) == [13])
    await transport.register(op: "review_items") { fake, _ in
        if fake.session.vault?.path == "/fake/Personal.apassy", fake.session.state == .unlocked {
            return try fake.success(ReviewItems(items: [ReviewItem(id: 101, name: "Synced key")]))
        }
        return try fake.success(ReviewItems(items: []))
    }
    await review.receive(CoreEvent(topics: ["sync"]))?.value
    #expect(review.items.map(\.name) == ["Synced key"])

    _ = try await core.lock()
    let locked = review.receive(CoreEvent(topics: ["session"]))
    #expect(review.items.isEmpty)
    await locked?.value
    #expect(review.items.isEmpty)
    _ = try await core.unlock(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase))
    await review.refresh()?.value
    #expect(review.items.map(\.id) == [101])
    _ = try await core.vaultOpen(path: "/fake/Family.apassy")
    _ = try await core.unlock(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase))
    let changed = review.receive(CoreEvent(topics: ["session"]))
    #expect(review.items.isEmpty)
    await changed?.value
    #expect(review.items.isEmpty)
}
