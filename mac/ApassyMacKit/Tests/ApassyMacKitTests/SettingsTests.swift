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

@MainActor
@Test func fakeSettingsModelInstallShowsSizeProgressAndCancel() async {
    let fake = FakeTransport(state: .unlocked)
    await fake.configureModelInstallPreview(.idle)
    let model = SettingsModel(core: MacCore(transport: fake))
    await model.show()
    let info = await model.modelInstallInfo()
    #expect(info?.canInstall == true)
    #expect(info?.downloadBytes == 800_000_000)
    #expect(info?.availableBytes == 32_000_000_000)
    await model.setModelInstall()
    #expect(model.snapshot?.approvals.install?.state == .installing)
    #expect(model.snapshot?.approvals.install?.step == 4)
    await model.setModelInstall(cancel: true)
    #expect(model.snapshot?.approvals.install?.state == .idle)
    await model.hide()
    model.stop()
}

@MainActor
@Test func settingsRestoreRequestOnlyOpensTheSheet() async {
    let fake = FakeTransport(state: .locked)
    let core = MacCore(transport: fake)
    var opened = 0
    let model = SettingsRestoreModel(core: core) { opened += 1 }
    await fake.queueRestorePreview(path: "relative-backup")
    await model.receive(CoreEvent(topics: ["tools"]))?.value
    #expect(model.take() == nil)
    #expect(opened == 0)

    let literal = "/fake/[Backup *one*](https://example.test)"
    await fake.queueRestorePreview(path: literal)
    await model.receive(CoreEvent(topics: ["tools"]))?.value
    #expect(model.take()?.path == literal)
    #expect(opened == 1)
    await model.receive(CoreEvent(topics: ["tools"]))?.value
    #expect(model.take() == nil)
    #expect(opened == 1)
    let session = SessionModel(core: core)
    await session.load()
    #expect(session.session?.state == .locked)
    model.stop()
}

@MainActor
@Test func settingsRestoreRequestStaysOpenAcrossSessionEventsUntilTheOwnerClosesIt() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let settings = SettingsModel(core: core)
    await settings.show()
    let requests = SettingsRestoreModel(core: core) {}
    let path = "/fake/backups/Personal.apassy-backup"
    await fake.queueRestorePreview(path: path)
    await requests.receive(CoreEvent(topics: ["tools"]))?.value
    #expect(requests.presentPending())
    let shown = try #require(requests.presented)
    #expect(shown.path == path)

    // The vault locks while the owner types the backup passphrase.
    await settings.receive(CoreEvent(topics: ["session"]))?.value
    #expect(requests.receive(CoreEvent(topics: ["session"])) == nil)
    #expect(requests.presented == shown)
    #expect(!requests.presentPending(), "one sheet at a time")

    requests.dismiss(shown)
    #expect(requests.presented == nil)
    #expect(!requests.presentPending())
    requests.stop()
    await settings.hide()
    settings.stop()
}

@MainActor
@Test func aLockClickPutsTheShownRestoreRequestBackUntilTheLockEnds() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let requests = SettingsRestoreModel(core: core) {}
    await fake.queueRestorePreview(path: "/fake/backups/Personal.apassy-backup")
    await requests.receive(CoreEvent(topics: ["tools"]))?.value
    #expect(requests.presentPending())
    let shown = try #require(requests.presented)

    // The sheet holds the backup passphrase: the Lock click closes it, and the request waits again.
    requests.withdraw(started: false)
    #expect(requests.presented == nil)
    #expect(requests.pending == shown)
    #expect(requests.presentPending())
    #expect(requests.presented == shown)

    // A newer request that already waits wins over the withdrawn one.
    await fake.queueRestorePreview(path: "/fake/backups/Work.apassy-backup")
    await requests.receive(CoreEvent(topics: ["tools"]))?.value
    let newer = try #require(requests.pending)
    requests.withdraw(started: false)
    #expect(requests.pending == newer)
    #expect(requests.presentPending())

    // A Restore that already started is not asked again.
    requests.withdraw(started: true)
    #expect(requests.presented == nil)
    #expect(requests.pending == nil)
    requests.stop()
}

@MainActor
@Test func fakeSettingsModelInstallNeedsFreeSpace() async {
    let fake = FakeTransport(state: .unlocked)
    await fake.configureModelInstallPreview(.idle, lowDisk: true)
    let model = SettingsModel(core: MacCore(transport: fake))
    await model.show()
    let info = await model.modelInstallInfo()
    #expect(info?.canInstall == false)
    #expect(info?.spaceProblem == "Apassy needs 4 GB of free space. This Mac has 1.2 GB.")
    #expect(info?.neededBytes == 4_000_000_000)
    await model.setModelInstall()
    #expect(model.failure?.message == "Apassy needs 4 GB of free space. This Mac has 1.2 GB.")
    #expect(model.snapshot?.approvals.install?.state == .idle)
    await model.hide()
    model.stop()
}

@MainActor
@Test func fakeSettingsCancelOfTheModelInstallDoesNotWaitForAnotherAction() async {
    let fake = FakeTransport(state: .unlocked)
    await fake.configureModelInstallPreview(.installing)
    let model = SettingsModel(core: MacCore(transport: fake))
    await model.show()
    #expect(model.snapshot?.approvals.install?.label == "Downloading the model weights")
    await model.cancelModelInstall()
    #expect(model.snapshot?.approvals.install?.state == .idle)
    #expect(SettingsDomain.readOperations.contains("bouncer_cancel_install"))
    let done = FakeTransport(state: .unlocked)
    await done.configureModelInstallPreview(.done)
    let installed = SettingsModel(core: MacCore(transport: done))
    await installed.show()
    #expect(await installed.modelInstallInfo()?.installed?.name == "Laya base model")
    await model.hide()
    model.stop()
    await installed.hide()
    installed.stop()
}

@Test func modelInstallSizesUseADotAndRoundFreeSpaceDown() {
    #expect(ModelInstallSize.text(4_000_000_000) == "4 GB")
    #expect(ModelInstallSize.text(1_050_000_001) == "1.1 GB")
    #expect(ModelInstallSize.text(3_999_000_000, roundDown: true) == "3.9 GB")
    #expect(ModelInstallSize.text(999_999_999, roundDown: true) == "0.9 GB")
    #expect(ModelInstallSize.text(1_000_000_000, roundDown: true) == "1 GB")
}
