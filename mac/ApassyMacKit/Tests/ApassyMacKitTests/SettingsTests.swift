import Foundation
import Testing
@testable import ApassyMacKit

@Test func settingsContractFixtures() async throws {
    let file = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/settings.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: [String: Any]])
    #expect(cases.count == 14)
    for (name, fixture) in cases {
        let request = try #require(fixture["request"])
        let response = try #require(fixture["response"])
        let bytes = try JSONSerialization.data(withJSONObject: request)
        let core = MacCore(transport: FixtureTransport(
            request: bytes, response: String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
        ))
        let command = try JSONDecoder().decode(SettingsRequest.self, from: bytes)
        switch name {
        case "settings_unlocked", "settings_locked":
            let result: SettingsSnapshot = try await core.settingsReply(command)
            #expect(result.security.lockAfter.options.map(\.code) == ["never", "15m", "1h", "4h", "session"])
            #expect(result.security.askTouchID.options.map(\.code) == ["every_time", "1m", "5m", "15m", "1h", "until_lock"])
            #expect(result.notifications.text == "On")
            if name == "settings_unlocked" {
                #expect(result.vault?.canBackUp == true)
                #expect(result.approvals.today?.byApassy == 14)
                #expect(result.approvals.reasons?.first?.count == 2)
                #expect(result.approvals.learning?.active == 4)
            } else {
                #expect(result.vault == nil)
                #expect(result.approvals.today == nil)
                #expect(result.approvals.reasons == nil)
                #expect(result.approvals.learning == nil)
            }
        case "set_ask_touch_id":
            let result: SettingsValue = try await core.settingsReply(command)
            #expect(result.value == "until_lock")
        case "backup":
            let result: SettingsBackup = try await core.settingsReply(command)
            #expect(result.locked)
        case "restore":
            let result: RestoredVault = try await core.settingsReply(command, passphrase: VaultPassphrase("<secret>"))
            #expect(result.vault.name == "Restored")
            #expect(result.state == .locked)
        case "restore_wrong_passphrase":
            do {
                let _: RestoredVault = try await core.settingsReply(command, passphrase: VaultPassphrase("<secret>"))
                Issue.record("The fixture must return the passphrase error.")
            } catch let failure as SettingsFailure {
                #expect(failure.code == "wrong_passphrase")
            }
        case "touch_id_unlock_on":
            let _: EmptyResult = try await core.settingsReply(command, passphrase: VaultPassphrase("<secret>"))
        case "change_passphrase":
            let input = SettingsPassphrases(current: "<secret>", new: "<secret>", repeat: "<secret>")
            let _: EmptyResult = try await core.settingsReply(input.request)
        default:
            let _: EmptyResult = try await core.settingsReply(command)
        }
    }
}

@Test func settingsRoutesToTheNamedPaneOrLastPane() {
    #expect(SettingsSection(routerValue: "") == .security)
    #expect(SettingsSection(routerValue: "", last: .vault) == .vault)
    #expect(SettingsSection(routerValue: "approvals") == .approvals)
    #expect(SettingsSection(routerValue: "unknown", last: .vault) == .security)
    #expect(SettingsSection.vault.matches("  backup "))
    #expect(!SettingsSection.security.matches("backup"))
}

@MainActor
@Test func fakeSettingsFiltersChecksAndRestoresTheBackupPassphrase() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let model = SettingsModel(core: core)
    model.start()
    await model.show()
    defer { model.stop() }
    #expect(model.snapshot?.vault?.name == "Personal")
    await model.setLockAfter("1h")
    #expect(model.snapshot?.security.lockAfter.value == "1h")
    await model.notifications(.allow)
    #expect(model.snapshot?.notifications.text == "On")
    await model.setBouncer(false)
    #expect(model.snapshot?.approvals.state == .stopped)
    await model.setBouncer(true)
    #expect(model.snapshot?.approvals.state == .ready)

    let change = Task { await model.setAskTouchID("until_lock") }
    let check = try await awaitSettingsCheck(model)
    let foreign = OwnerCheck(
        checkID: "foreign", attempt: 0, question: nil, method: .touchID, title: "Test", reason: "Test",
        fresh: false, allowPassphrase: true, error: nil, subject: "history"
    )
    await fake.emitOwnerCheck(.check(foreign))
    await fake.emitOwnerCheck(.cancel(foreign.checkID))
    #expect(model.ownerCheck?.checkID == check.checkID)
    await model.usePassphrase(checkID: check.checkID)
    let passphraseCheck = try await awaitSettingsCheck(model, method: .passphrase)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: passphraseCheck.checkID)
    await change.value
    #expect(model.snapshot?.security.askTouchID.value == "until_lock")

    // The global window covers the backup and the backup then locks the vault.
    let path = "/synthetic/apassy.backup"
    #expect(await model.backup(path: path))
    #expect(model.ownerCheck == nil)
    #expect(model.snapshot?.vault == nil)
    #expect((try await core.session()).state == .locked)
    let current = FakeTransport.fixturePassphrase
    let next = "synthetic \"new\" 🔑\tpassphrase"
    _ = try await core.unlock(passphrase: VaultPassphrase(current))
    let passphrases = SettingsPassphrases(current: current, new: next, repeat: next)
    #expect(await model.changePassphrase(passphrases))
    #expect(model.snapshot?.security.touchIDUnlock.on == false)
    #expect(await model.setTouchID(true, passphrase: VaultPassphrase(next)))
    #expect(model.snapshot?.security.touchIDUnlock.on == true)

    #expect(!(await model.restore(path: path, name: "Restored", passphrase: VaultPassphrase(next))))
    #expect(model.failure?.code == "wrong_passphrase")
    #expect(await model.restore(path: path, name: "Restored", passphrase: VaultPassphrase(current)))
    #expect((try await core.session()).vault?.name == "Restored")
    #expect((try await core.session()).state == .locked)
    #expect((try await core.unlock(passphrase: VaultPassphrase(current))).state == .unlocked)
    await model.hide()
}

@MainActor
@Test(.timeLimit(.minutes(1)))
func settingsCombinesPendingEventsAndClearsOnSessionChange() async throws {
    let transport = FakeTransport(state: .unlocked)
    let model = SettingsModel(core: MacCore(transport: transport))
    #expect(model.receive(CoreEvent(topics: ["settings"])) == nil)
    await model.show()
    #expect(model.snapshot?.vault?.name == "Personal")

    let (reads, didRead) = AsyncStream<Void>.makeStream()
    let (release, allowReply) = AsyncStream<Void>.makeStream()
    defer {
        allowReply.finish()
        model.stop()
    }
    await transport.registerCallGate(op: "settings") { _, _ in
        didRead.yield(())
        var wait = release.makeAsyncIterator()
        _ = await wait.next()
        return nil
    }

    var requests = reads.makeAsyncIterator()
    let reload = try #require(model.receive(CoreEvent(topics: ["settings"])))
    _ = await requests.next()

    await transport.simulateAutoLock()
    model.receive(CoreEvent(topics: ["session"]))
    model.receive(CoreEvent(topics: ["history"]))
    model.receive(CoreEvent(topics: ["questions"]))
    #expect(model.snapshot == nil)

    allowReply.finish()
    await reload.value
    didRead.finish()
    #expect(await requests.next() != nil)
    #expect(await requests.next() == nil)
    #expect(model.snapshot != nil)
    #expect(model.snapshot?.vault == nil)
    #expect(model.snapshot?.approvals.today == nil)
}

@MainActor
@Test(.timeLimit(.minutes(1)))
func settingsReloadsAfterSessionChangeDuringAnActionRead() async throws {
    let transport = FakeTransport(state: .unlocked)
    let model = SettingsModel(core: MacCore(transport: transport))
    await model.show()
    let unlocked = try #require(model.snapshot)

    let (reads, didRead) = AsyncStream<Void>.makeStream()
    let (releaseOld, allowOldReply) = AsyncStream<Void>.makeStream()
    let (releaseNew, allowNewReply) = AsyncStream<Void>.makeStream()
    defer {
        allowOldReply.finish()
        allowNewReply.finish()
        model.stop()
    }
    await transport.registerCallGate(op: "settings") { fake, _ in
        let reply = try fake.success(unlocked)
        didRead.yield(())
        var wait = releaseOld.makeAsyncIterator()
        _ = await wait.next()
        return reply
    }
    var requests = reads.makeAsyncIterator()
    let action = Task { await model.setLockAfter("1h") }
    _ = await requests.next()

    await transport.simulateAutoLock()
    #expect(model.receive(CoreEvent(topics: ["session"])) == nil)
    #expect(model.snapshot == nil)
    await transport.registerCallGate(op: "settings") { _, _ in
        didRead.yield(())
        var wait = releaseNew.makeAsyncIterator()
        _ = await wait.next()
        return nil
    }
    allowOldReply.finish()
    await action.value
    _ = await requests.next()
    #expect(model.snapshot == nil)
}

@MainActor
@Test func settingsCancelsACheckWhenItsWindowCloses() async throws {
    let model = SettingsModel(core: MacCore(transport: FakeTransport(state: .unlocked)))
    await model.show()
    defer { model.stop() }
    let action = Task { await model.setAskTouchID("1h") }
    _ = try await awaitSettingsCheck(model)
    await model.hide()
    await action.value
    #expect(model.ownerCheck == nil)
    #expect(model.action == nil)
    #expect(model.snapshot?.security.askTouchID.value == "every_time")
}

@MainActor
private func awaitSettingsCheck(_ model: SettingsModel, method: OwnerCheck.Method = .touchID) async throws -> OwnerCheck {
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while ContinuousClock.now < deadline {
        if let check = model.ownerCheck, check.method == method { return check }
        try await Task.sleep(for: .milliseconds(5))
    }
    return try #require(model.ownerCheck)
}
