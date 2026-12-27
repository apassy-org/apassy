import AppKit
import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct SyncTests {
    @Test func aFailedTurnOnKeepsTheOldPlace() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        await fake.register(op: "sync_on") { _, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            #expect(request.vault == "work")
            #expect(request.place == "connect")
            return #"{"ok":true,"result":{"attempt":1}}"#
        }
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_failed")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        #expect(model.selectedPlace == "icloud")
        await model.turnOn(.known("connect"))
        #expect(model.selectedPlace == "icloud")
        #expect(model.failure?.code == "unavailable")
        #expect(!model.busy)
    }

    @Test func aBackupThatIsNotConfirmedIsAFailureAndKeepsThePlace() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_on", key: "sync_on")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_backup_unconfirmed")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        await model.turnOn(.known("connect"))
        #expect(model.failure?.code == "backup_unconfirmed")
        #expect(model.selectedPlace == "icloud")
        #expect(!model.busy)
    }

    @Test func onlyAChangeFromAFolderToConnectWaitsForABackup() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        func row(_ kind: String) throws -> VaultSyncRow {
            try JSONDecoder().decode(VaultSyncRow.self, from: Data(
                #"{"id":"work","name":"Personal","kind":"\#(kind)","status":"up_to_date","tag":"","text":"","can_sync_now":true}"#.utf8
            ))
        }
        #expect(model.waitsForBackup(.known("connect"), from: try row("folder")))
        #expect(!model.waitsForBackup(.known("folder"), from: try row("folder")))
        #expect(!model.waitsForBackup(.folder("/tmp/synthetic-sync"), from: try row("folder")))
        #expect(!model.waitsForBackup(.known("connect"), from: try row("off")))
    }

    @Test func cancelWaitsForTheCoreAndKeepsThePlace() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_on", key: "sync_on")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_working")
        await fake.register(op: "sync_cancel") { fake, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            #expect(request.attempt == 1)
            fake.register(op: "sync_flow") { _, _ in
                #"{"ok":true,"result":{"attempt":1,"vault":"work","kind":"on","step":"failed","error":{"code":"cancelled","text":"The operation stopped."}}}"#
            }
            return #"{"ok":true,"result":{}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        await model.turnOn(.known("folder"))
        #expect(model.busy)
        await model.cancel()
        #expect(model.failure?.code == "cancelled")
        #expect(model.selectedPlace == "icloud")
        #expect(!model.busy && !model.cancelling)
    }

    @Test func reviewShowsCopiesAndOriginals() async throws {
        let fake = FakeTransport(state: .unlocked)
        try await registerFixture(fake, op: "sync_conflicts", key: "sync_conflicts")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.reload()
        #expect(model.conflicts.count == 2)
        #expect(model.conflicts.rows.map(\.id) == [2, 1, 3])
        #expect(model.conflicts.rows.map(\.isCopy) == [true, false, true])
        #expect(model.conflicts.copies[2]?.originalName == "Example")
        #expect(model.conflicts.copies[3]?.originalName == nil)
        model.prepareToLock()
        #expect(model.conflicts.rows.isEmpty)
    }

    @Test func reviewUsesOnlyTheCoreChoices() async {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        await fake.register(op: "sync_choice") { _, _ in
            #"{"ok":true,"result":{"kind":"departed","device":"Example Mac","token":"fake","options":["merge","a_future_option"]}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        #expect(model.safeReviewOptions == ["merge"])
    }

    @Test func aLockClickEndsTheSyncAndOpenFlowsAtOnce() async throws {
        let fake = FakeTransport(state: .unlocked)
        let calls = CallLog()
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_on", key: "sync_on")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_working")
        try await registerFixture(fake, op: "open_begin", key: "open_begin")
        try await registerFixture(fake, op: "open_status", key: "open_status_passphrase")
        await fake.register(op: "sync_cancel") { _, data in
            calls.add("sync_cancel", try JSONDecoder().decode(DevicesRequest.self, from: data).attempt)
            return #"{"ok":true,"result":{}}"#
        }
        await fake.register(op: "open_cancel") { _, data in
            calls.add("open_cancel", try JSONDecoder().decode(DevicesRequest.self, from: data).attempt)
            return #"{"ok":true,"result":{}}"#
        }
        let devices = DevicesModel(core: MacCore(transport: fake))
        await devices.syncControls.showControls()
        await devices.syncControls.turnOn(.known("folder"))
        #expect(devices.syncControls.busy)
        await devices.openVault.probe()
        devices.openVault.presentOpenVault(file: nil)
        let request = try #require(devices.openVault.presentation)
        await devices.openVault.begin(request)
        #expect(devices.openVault.status?.step == "passphrase")
        let revision = devices.syncControls.sessionRevision
        let secret = devices.openVault.secretRevision

        // The session is still unlocked: the cleanup runs before the Rust reply.
        devices.prepareToLock()

        #expect(devices.syncControls.sessionRevision > revision)
        #expect(!devices.syncControls.busy)
        #expect(devices.syncControls.options == nil)
        #expect(devices.openVault.presentation == nil)
        #expect(devices.openVault.status == nil)
        #expect(devices.openVault.secretRevision > secret)
        for _ in 0..<50 where calls.count < 2 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(calls.entries.contains { $0.op == "sync_cancel" && $0.attempt == 1 })
        #expect(calls.entries.contains { $0.op == "open_cancel" && $0.attempt == 1 })
    }

    @Test func anUnavailablePlaceWithAnyReasonStartsNothing() async throws {
        let fake = FakeTransport(state: .unlocked)
        let calls = CallLog()
        await setupSyncFixture(fake)
        await fake.register(op: "sync_options") { _, _ in
            #"{"ok":true,"result":{"places":[{"id":"relay","kind":"relay","name":"sync.example.test","available":true,"reason":null},{"id":"connect","kind":"connect","name":"Apassy Connect","available":false,"reason":"relay"},{"id":"other","kind":"folder","name":"Other","available":false,"reason":"a_future_reason"}],"current":"relay","can_change":true,"shared":false}}"#
        }
        await fake.register(op: "sync_on") { _, _ in
            calls.add("sync_on", nil)
            return #"{"ok":true,"result":{"attempt":1}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        #expect(model.options?.places.map(\.reason) == [nil, "relay", "a_future_reason"])
        await model.turnOn(.known("connect"))
        await model.turnOn(.known("other"))
        #expect(calls.count == 0)
        #expect(!model.busy && model.failure == nil)
        #expect(model.selectedPlace == "relay")
    }

    @Test func aDepartedCopyFromTheFirstReleaseOffersOnlyMerge() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        await fake.register(op: "sync_choice") { _, _ in
            #"{"ok":true,"result":{"kind":"refused","device":null,"at":1764875000,"token":"fake","options":["merge"]}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        #expect(model.safeReviewOptions == ["merge"])
        let row = try #require(model.vault.flatMap { id in
            VaultSyncRow.fixture(id: id)
        })
        #expect(model.action(for: row) == .review)
    }

    @Test(arguments: ["b", nil] as [String?])
    func theCurrentRowComesOnlyFromTheCoreID(current: String?) async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        let mark = current.map { "\"\($0)\"" } ?? "null"
        await fake.register(op: "sync") { _, _ in
            #"{"ok":true,"result":{"current":\#(mark),"vaults":[{"id":"a","name":"Personal","kind":"folder","status":"up_to_date","tag":"Up to date","text":"Up to date.","can_sync_now":true},{"id":"b","name":"Personal","kind":"connect","status":"up_to_date","tag":"Up to date","text":"Up to date.","can_sync_now":true}]}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        // The open vault of the fake core is named "Personal" too: the name never decides.
        #expect(model.vault == current)
        #expect((model.options != nil) == (current != nil))
    }

    @Test func checkingDevicesOffersTryAgainOnlyAfterTenMinutes() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        func row(since: String) throws -> VaultSyncRow {
            try JSONDecoder().decode(VaultSyncRow.self, from: Data(
                #"{"id":"work","name":"Personal","kind":"connect","status":"checking_devices","tag":"Checking","text":"Apassy still checks which devices can change this vault.","can_sync_now":false,"since":\#(since)}"#.utf8
            ))
        }
        let started = try row(since: "1764875000")
        #expect(started.since == 1_764_875_000)
        #expect(model.action(for: started, now: Date(timeIntervalSince1970: 1_764_875_000 + 599)) == nil)
        #expect(model.action(for: started, now: Date(timeIntervalSince1970: 1_764_875_000 + 600)) == .retry)
        #expect(model.action(for: try row(since: "null"), now: Date(timeIntervalSince1970: 0)) == .retry)
    }

    @Test(arguments: [true, false])
    func offlineOffersSyncNowOnlyWhenTheCoreAllowsIt(canSyncNow: Bool) async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        let row = try JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"work","name":"Personal","kind":"connect","status":"offline","tag":"Offline","text":"Apassy Connect cannot be reached.","can_sync_now":\#(canSyncNow)}"#.utf8
        ))
        #expect(model.action(for: row) == (canSyncNow ? .now : nil))
    }

    @Test(arguments: ["departed", "plan_needed"])
    func statusesThatTheCoreNeverSendsAreUnknown(status: String) throws {
        let row = try JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"work","name":"Personal","kind":"connect","status":"\#(status)","tag":"Review","text":"A sentence.","can_sync_now":false}"#.utf8
        ))
        #expect(row.status == .unknown)
    }

    @Test func unknownStatusKeepsItsText() throws {
        let value = try JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"work","name":"Personal","kind":"connect","status":"future","tag":"Waiting","text":"A new sync state.","can_sync_now":false}"#.utf8
        ))
        #expect(value.status == .unknown)
        let kind = try JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"work","name":"Personal","kind":"future","status":"up_to_date","tag":"Up to date","text":"Up to date.","can_sync_now":true}"#.utf8
        ))
        #expect(kind.kind == .unknown)
        #expect(value.text == "A new sync state.")
    }

    @Test func deviceRowsJoinOnlyByCoreIdentity() throws {
        let existing = try JSONDecoder().decode([DeviceRow].self, from: Data(
            #"[{"id":"local:one","name":"Mac mini","kind":"mac","answers":"Answers requests","state":"ready","removable":true},{"id":"account:second","name":"Same Device","kind":"linux","answers":"","state":"ready","removable":false}]"#.utf8
        ))
        let accountDevices = try JSONDecoder().decode([AccountDevice].self, from: Data(
            #"[{"id":"first","name":"Mac mini","this":false,"removable":true},{"id":"second","name":"Another name","this":false,"removable":true}]"#.utf8
        ))
        let account = FakeDevicesAccount(devices: accountDevices)
        let rows = AccountDeviceModel.rows(existing, account: account)
        #expect(rows.map(\.id) == ["local:one", "account:second", "account:first"])
        #expect(rows[0].account == nil)
        #expect(rows[1].account?.id == "second")
        #expect(rows[2].account?.id == "first")
        #expect(deviceDisplayText("Test\nMac\u{202e}") == "Test Mac")
    }

    // MARK: Owner checks of sync decisions

    @Test(arguments: [("sync_choice_move", "undo"), ("sync_choice_departed", "merge")])
    func aResolutionShowsItsOwnerCheckAndEnds(choice key: String, option: String) async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_choice", key: key)
        await fake.register(op: "sync_flow") { _, _ in syncFlow(2, step: "owner_check") }
        await fake.register(op: "sync_resolve") { fake, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            #expect(request.option == option)
            #expect(request.token == "example-token")
            fake.emitOwnerCheck(.check(syncCheck(attempt: 2)))
            return #"{"ok":true,"result":{"attempt":2}}"#
        }
        await fake.registerOwnerCheckFinish(subject: "sync") { fake, _ in
            fake.register(op: "sync_flow") { _, _ in syncFlow(2, step: "done") }
            fake.register(op: "sync_choice") { _, _ in #"{"ok":true,"result":null}"# }
            return #"{"ok":true,"result":{}}"#
        }
        let devices = DevicesModel(core: MacCore(transport: fake))
        devices.start()
        defer { devices.stop() }
        let model = devices.syncControls
        await model.showControls()
        // `start()` reads too; the later read wins and sets the choice.
        try await eventually { model.choice != nil }
        let choice = try #require(model.choice)
        await model.resolve(option, choice: choice)
        try await eventually { model.owner.ownerCheck?.attempt == 2 }
        #expect(model.busy)
        await model.owner.finishTouch("sync-check-2", outcome: .passed)
        await model.reload()
        #expect(model.flow?.step == "done")
        #expect(!model.busy && model.failure == nil)
        #expect(model.choice == nil)
        #expect(model.owner.ownerCheck == nil)
    }

    @Test func aCheckFromAnOlderAttemptIsRefused() async throws {
        let fake = FakeTransport(state: .unlocked)
        let finished = CallLog()
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_choice", key: "sync_choice_move")
        await fake.register(op: "sync_flow") { _, _ in syncFlow(2, step: "working") }
        await fake.register(op: "sync_resolve") { _, _ in #"{"ok":true,"result":{"attempt":2}}"# }
        await fake.registerOwnerCheckFinish(subject: "sync") { _, data in
            finished.add(String(decoding: data, as: UTF8.self).contains("cancelled") ? "cancelled" : "other", nil)
            return #"{"ok":true,"result":{}}"#
        }
        let devices = DevicesModel(core: MacCore(transport: fake))
        devices.start()
        defer { devices.stop() }
        let model = devices.syncControls
        await model.showControls()
        try await eventually { model.choice != nil }
        await model.resolve("undo", choice: try #require(model.choice))
        #expect(model.busy)
        await fake.emitOwnerCheck(.check(syncCheck(attempt: 1)))
        try await eventually { finished.count == 1 }
        #expect(finished.entries.map(\.op) == ["cancelled"])
        #expect(model.owner.ownerCheck == nil)
    }

    // MARK: Shared vaults

    @Test(arguments: [true, false])
    func aSharedVaultTurnsOffOnlyWithoutDeletion(shared: Bool) async throws {
        let fake = FakeTransport(state: .unlocked)
        let calls = CallLog()
        await setupSyncFixture(fake)
        await fake.register(op: "sync_options") { _, _ in
            #"{"ok":true,"result":{"places":[{"id":"connect","kind":"connect","name":"Apassy Connect","available":true},{"id":"icloud","kind":"icloud","name":"iCloud Drive","available":true}],"current":"connect","can_change":\#(!shared),"shared":\#(shared)}}"#
        }
        try await registerFixture(fake, op: "sync_off_check", key: "sync_off_check")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_done")
        await fake.register(op: "sync_on") { _, _ in
            calls.add("sync_on", nil)
            return #"{"ok":true,"result":{"attempt":3}}"#
        }
        await fake.register(op: "sync_off") { _, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            calls.add(request.delete_copy == true ? "sync_off_delete" : "sync_off", request.attempt)
            return #"{"ok":true,"result":{"attempt":2}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        // Rust sends `can_change: false` for a shared vault; Off stays possible.
        #expect(model.options?.canChange == !shared)
        #expect(model.canTurnOff)
        await model.turnOn(.known("icloud"))
        #expect(calls.entries.map(\.op) == (shared ? [] : ["sync_on"]))
        if !shared { return }
        await model.checkTurnOff()
        #expect(model.offCheck?.lastDevice == true && model.offCheck?.canDelete == true)
        #expect(!model.canDeleteCopy)
        await model.turnOff(delete: true)
        #expect(calls.count == 0)
        await model.turnOff(delete: false)
        #expect(calls.entries.map(\.op) == ["sync_off"])
        #expect(calls.entries.first?.attempt == 1)
    }

    @Test func offAfterAFailedTurnOnStartsTheCheck() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        await fake.register(op: "sync_on") { _, _ in #"{"ok":true,"result":{"attempt":1}}"# }
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_failed")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        await model.turnOn(.known("connect"))
        #expect(model.failure?.code == "unavailable")
        model.prepareTurnOff()
        #expect(model.failure == nil && model.offCheck == nil)
        try await registerFixture(fake, op: "sync_off_check", key: "sync_off_check")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_done")
        await model.checkTurnOff()
        #expect(model.offCheck?.vault == "work")
        #expect(model.failure == nil)
    }

    @Test func aRemovedMacCanTurnOffSync() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_off_check", key: "sync_off_check")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_done")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        let row = try JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"work","name":"Personal","kind":"connect","status":"removed","tag":"Removed","text":"This Mac was removed.","can_sync_now":false}"#.utf8
        ))
        #expect(model.action(for: row) == .off)
        // The sheet for `.off` starts the check; without it "Turn Off Sync" has nothing to send.
        await model.checkTurnOff()
        #expect(model.offCheck?.vault == "work")
        #expect(model.canDeleteCopy)
    }

    // MARK: Review of a copy

    @Test func aReviewSeesAChangedOrEndedCopy() async throws {
        let fake = FakeTransport(state: .unlocked)
        let calls = CallLog()
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_choice", key: "sync_choice_departed")
        await fake.register(op: "sync_resolve") { _, _ in
            calls.add("sync_resolve", nil)
            return #"{"ok":true,"result":{"attempt":2}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        let reviewed = try #require(model.choice)
        #expect(model.review(of: reviewed) == .current(reviewed))

        await fake.register(op: "sync_choice") { _, _ in
            #"{"ok":true,"result":{"kind":"departed","device":"Example Mac","at":1764876000,"token":"other-token","options":["merge"]}}"#
        }
        await model.reload()
        let live = try #require(model.choice)
        #expect(model.review(of: reviewed) == .changed(live))
        await model.resolve("merge", choice: reviewed)
        #expect(model.failure?.code == "changed")
        #expect(calls.count == 0)
        #expect(!model.busy)

        try await registerFixture(fake, op: "sync_choice", key: "sync_choice_none")
        await model.reload()
        #expect(model.review(of: live) == .gone)
    }

    // MARK: Account devices and an open payment page

    @Test func anOpenPaymentAsksFirstAndThenStartsTheAction() async throws {
        let device = try JSONDecoder().decode(AccountDevice.self, from: Data(
            #"{"id":"second","name":"Mac mini","this":false,"removable":true}"#.utf8
        ))
        let account = FakeDevicesAccount(devices: [device])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.paymentFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(
            #"{"attempt":4,"kind":"checkout","step":"waiting"}"#.utf8
        ))
        let model = AccountDeviceModel()

        model.startRemoval(device, using: account)
        #expect(model.paymentWait == .removal(device))
        #expect(account.calls.isEmpty)
        model.keepPayment()
        #expect(model.paymentWait == nil)
        #expect(account.calls.isEmpty)

        model.startRemoval(device, using: account)
        await model.closePaymentAndContinue(using: account)
        try await eventually { model.attempt == 7 }
        #expect(account.calls == ["endPayment", "remove:second"])
        model.close()

        account.paymentFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(
            #"{"attempt":5,"kind":"checkout","step":"waiting"}"#.utf8
        ))
        model.startLink(using: account)
        #expect(model.paymentWait == .link)
        model.close()
        #expect(model.paymentWait == nil)
    }

    @Test func aPaymentThatOpensDuringTheStartAsksTheSameQuestion() async throws {
        let device = try JSONDecoder().decode(AccountDevice.self, from: Data(
            #"{"id":"second","name":"Mac mini","this":false,"removable":true}"#.utf8
        ))
        let account = FakeDevicesAccount(devices: [device])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.paymentOpensBeforeNextCall = true
        let model = AccountDeviceModel()

        model.startRemoval(device, using: account)
        try await eventually { !model.busy }
        #expect(model.paymentWait == .removal(device))
        #expect(model.error == nil)
        #expect(account.calls == ["remove:second"])

        await model.closePaymentAndContinue(using: account)
        try await eventually { model.attempt == 7 }
        #expect(account.calls == ["remove:second", "endPayment", "remove:second"])
        #expect(model.paymentWait == nil)
        model.close()
    }

    @Test func aPaymentThatDoesNotStopKeepsTheQuestion() async throws {
        let account = FakeDevicesAccount(devices: [])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.paymentFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(
            #"{"attempt":4,"kind":"checkout","step":"waiting"}"#.utf8
        ))
        account.paymentStopFails = true
        let model = AccountDeviceModel()
        model.startLink(using: account)
        await model.closePaymentAndContinue(using: account)
        #expect(account.calls == ["endPayment"])
        #expect(model.paymentWait == .link)
        #expect(model.error == "Apassy could not stop waiting for the payment. Try again.")
        #expect(!model.busy)
    }

    @Test func theSheetShowsOnlyTheCheckOfItsOwnLink() async throws {
        let account = FakeDevicesAccount(devices: [])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.linkDelay = .milliseconds(300)
        let model = AccountDeviceModel()
        model.startLink(using: account)
        try await eventually { account.calls == ["link"] }
        #expect(model.busy && model.attempt == nil)
        // No device flow yet: a check of another account action is not this sheet's.
        #expect(!model.owns(deviceCheck(attempt: 9), account: account))
        account.deviceFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(#"{"attempt":9,"kind":"remove","step":"owner_check"}"#.utf8))
        #expect(!model.owns(deviceCheck(attempt: 9), account: account))
        account.deviceFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(#"{"attempt":9,"kind":"link","step":"owner_check"}"#.utf8))
        #expect(model.owns(deviceCheck(attempt: 9), account: account))
        #expect(!model.owns(deviceCheck(attempt: 8), account: account))
        try await eventually { model.attempt == 9 }
        #expect(model.owns(deviceCheck(attempt: 9), account: account))
        #expect(!model.owns(deviceCheck(attempt: 8), account: account))
        model.close()
    }

    @Test(arguments: [
        ("busy", "Another account action is running. Wait until it ends, then try again."),
        ("locked", "The vault is locked. Unlock it, then try again."),
        ("unavailable", "Account actions are not available now. Try again later."),
        ("network", "Apassy Connect cannot be reached. Nothing changed on this Mac. Try again when you are online."),
    ])
    func aRefusedDeviceStartSaysWhyByItsCode(_ code: String, _ text: String) async throws {
        let account = FakeDevicesAccount(devices: [])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.linkError = AccountSyncError(code: code, text: "Server <b>text</b>.")
        let model = AccountDeviceModel()
        model.startLink(using: account)
        try await eventually { !model.busy }
        #expect(model.errorCode == code)
        #expect(model.error == text)
        #expect(model.failureText(account, action: .link) == text)
        model.close()
        #expect(model.errorCode == nil)
    }

    @Test(arguments: [(CoreError.busy, "busy"), (.locked, "locked"), (.unavailable, "unavailable")])
    func aLocalRefusalOfTheAccountSaysWhyByItsCode(_ error: CoreError, _ code: String) async throws {
        let account = FakeDevicesAccount(devices: [])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.linkError = error
        let model = AccountDeviceModel()
        model.startLink(using: account)
        try await eventually { !model.busy }
        #expect(model.errorCode == code)
        #expect(model.error == AccountFailure.text(code: code, text: nil))
    }

    @Test(arguments: [
        ("link", "network", "Apassy Connect cannot be reached. Nothing changed on this Mac. Try again when you are online."),
        ("link", "busy", "Another account action is running. Wait until it ends, then try again."),
        ("link", "locked", "The vault is locked. Unlock it, then try again."),
        ("link", "unavailable", "Account actions are not available now. Try again later."),
        ("link", "expired", "The code expired. Get a new code."),
        ("remove", "network", "Apassy Connect cannot be reached. Nothing changed on this Mac. Try again when you are online."),
        ("remove", "invalid_input", "Apassy cannot remove this device here."),
    ])
    func aFailedDeviceFlowSaysWhyByItsCode(_ kind: String, _ code: String, _ text: String) async throws {
        let device = try JSONDecoder().decode(AccountDevice.self, from: Data(
            #"{"id":"second","name":"Mac mini","this":false,"removable":true}"#.utf8
        ))
        let account = FakeDevicesAccount(devices: [device])
        account.snapshot = try JSONDecoder().decode(AccountSnapshot.self, from: Data(syncOpenAccountSnapshot.utf8))
        account.linkDelay = .milliseconds(1)
        let model = AccountDeviceModel()
        let attempt: UInt64
        if kind == "link" {
            model.startLink(using: account)
            attempt = 9
        } else {
            model.startRemoval(device, using: account)
            attempt = 7
        }
        try await eventually { model.attempt == attempt }
        #expect(model.failureText(account, action: kind == "link" ? .link : .remove) == nil)
        account.deviceFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(
            #"{"attempt":\#(attempt),"kind":"\#(kind)","step":"failed","error":{"code":"\#(code)","text":"Server said no."}}"#.utf8
        ))
        #expect(model.failureText(account, action: kind == "link" ? .link : .remove) == text)
        model.close()
    }

    @Test func aPaymentOpenErrorHasItsOwnText() {
        let failure = DevicesFailure.from(AccountSyncError(code: "payment_open", text: ""))
        #expect(failure.code == "payment_open")
        #expect(failure.message == "A payment page is open. Stop waiting for the payment, then try again.")
        #expect(DevicesFailure.from(AccountSyncError(code: "other", text: "")).message
                == "Apassy could not finish this action. Try again.")
        // The account code stays: the device sheets decide by it, not by the text.
        let busy = DevicesFailure.from(AccountSyncError(code: "busy", text: "Core text."))
        #expect(busy.code == "busy")
        #expect(busy.message == "Another account action is running. Wait until it ends, then try again.")
    }

    // MARK: Clipboard

    @Test func theCodeCopyClearsOnlyItsOwnClipboardContent() throws {
        let board = NSPasteboard(name: NSPasteboard.Name("apassy-test-\(UUID().uuidString)"))
        defer { board.releaseGlobally() }
        let clipboard = ConcealedClipboard(board: board, limit: .seconds(60))
        clipboard.copy("SYNTHETIC-CODE")
        #expect(clipboard.holdsCopy)
        #expect(board.types?.contains(NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) == true)
        #expect(board.types?.contains(NSPasteboard.PasteboardType("org.nspasteboard.TransientType")) == true)
        clipboard.clear()
        #expect(board.string(forType: .string) == nil)

        clipboard.copy("SYNTHETIC-CODE")
        board.clearContents()
        board.setString("something else", forType: .string)
        #expect(!clipboard.holdsCopy)
        clipboard.clear()
        #expect(board.string(forType: .string) == "something else")
    }

    private func eventually(_ condition: () -> Bool) async throws {
        for _ in 0..<100 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(condition())
    }
}

private func syncFlow(_ attempt: UInt64, step: String) -> String {
    #"{"ok":true,"result":{"attempt":\#(attempt),"vault":"work","kind":"resolve","step":"\#(step)","text":null,"error":null}}"#
}

private func deviceCheck(attempt: UInt64) -> OwnerCheck {
    OwnerCheck(
        checkID: "device-check-\(attempt)", attempt: attempt, question: nil, method: .touchID,
        title: "Add “Mac mini” to the account", reason: "Add a device.",
        fresh: true, allowPassphrase: true, error: nil, subject: "account"
    )
}

private func syncCheck(attempt: UInt64) -> OwnerCheck {
    OwnerCheck(
        checkID: "sync-check-\(attempt)", attempt: attempt, question: nil, method: .touchID,
        title: "Confirm the sync change", reason: "Confirm the sync change.",
        fresh: true, allowPassphrase: true, error: nil, subject: "sync"
    )
}

private func setupSyncFixture(_ fake: FakeTransport) async {
    await fake.register(op: "sync") { _, _ in
        #"{"ok":true,"result":{"current":"work","vaults":[{"id":"work","name":"Personal","kind":"folder","status":"up_to_date","tag":"Up to date","text":"Up to date.","can_sync_now":true}]}}"#
    }
    await fake.register(op: "sync_options") { _, _ in
        #"{"ok":true,"result":{"places":[{"id":"icloud","kind":"icloud","name":"iCloud Drive","available":true},{"id":"folder","kind":"folder","name":"Test folder","available":true},{"id":"connect","kind":"connect","name":"Apassy Connect","available":true}],"current":"icloud","can_change":true,"shared":false}}"#
    }
}

func syncOpenFixture(_ key: String) throws -> String {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        .appending(path: "docs/contracts/mac-core-v1/fixtures/sync-open.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]])
    let response = try #require(cases[key]?["response"])
    return String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
}

func registerFixture(_ fake: FakeTransport, op: String, key: String) async throws {
    let response = try syncOpenFixture(key)
    await fake.register(op: op) { _, _ in response }
}

@MainActor
private final class FakeDevicesAccount: AccountDevices {
    let devices: [AccountDevice]
    var snapshot: AccountSnapshot?
    var deviceFlow: AccountFlow?
    var deviceErrorCode: String? { nil }
    var ownerCheck: OwnerCheck? { nil }
    var message: String? { nil }
    var isSending: Bool { false }

    init(devices: [AccountDevice]) { self.devices = devices }

    var paymentFlow: AccountFlow?
    private(set) var calls: [String] = []

    /// The core opened a payment page after the model looked: the next call refuses.
    var paymentOpensBeforeNextCall = false

    var linkDelay: Duration?
    var linkError: (any Error)?

    func link() async throws -> UInt64 {
        calls.append("link")
        try refuseWhilePaying()
        if let linkError { throw linkError }
        if let linkDelay {
            try await Task.sleep(for: linkDelay)
            return 9
        }
        throw CoreError.unavailable
    }
    func remove(device: String) async throws -> UInt64 {
        calls.append("remove:\(device)")
        try refuseWhilePaying()
        return 7
    }
    private func refuseWhilePaying() throws {
        if paymentOpensBeforeNextCall {
            paymentOpensBeforeNextCall = false
            paymentFlow = try JSONDecoder().decode(AccountFlow.self, from: Data(
                #"{"attempt":6,"kind":"checkout","step":"waiting"}"#.utf8
            ))
        }
        guard paymentFlow == nil else { throw AccountSyncError(code: "payment_open", text: "") }
    }
    var paymentStopFails = false

    func endPayment() async {
        calls.append("endPayment")
        if !paymentStopFails { paymentFlow = nil }
    }
    func confirmLink(attempt: UInt64, join: String) async {}
    func refuseLink(attempt: UInt64, join: String) async {}
    func secret(_ attempt: UInt64, kind: AccountSecretKind) async throws -> SecretReply { throw CoreError.unavailable }
    func endDeviceFlow(attempt: UInt64) {}
    func usePassphrase(checkID: String?) async {}
    func cancel(checkID: String?) async {}
    func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool { false }
    func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {}
    func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {}
}

private final class CallLog: @unchecked Sendable {
    struct Entry { let op: String; let attempt: UInt64? }
    private let lock = NSLock()
    private var values: [Entry] = []

    func add(_ op: String, _ attempt: UInt64?) { lock.withLock { values.append(Entry(op: op, attempt: attempt)) } }
    var entries: [Entry] { lock.withLock { values } }
    var count: Int { lock.withLock { values.count } }
}

private extension VaultSyncRow {
    static func fixture(id: String) -> VaultSyncRow? {
        try? JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"\#(id)","name":"Personal","kind":"connect","status":"refused","tag":"Needs review","text":"The copy is older.","can_sync_now":false}"#.utf8
        ))
    }
}

private let syncOpenAccountSnapshot = #"{"state":"open","devices":[],"recovery":"ok","shared_vaults":0,"synced_vaults":0,"only_device":false,"can_recover":false}"#
