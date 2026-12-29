import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

@MainActor
@Suite(.timeLimit(.minutes(1)))
struct DeviceRequestsTests {
    // MARK: Allow and refuse

    @Test func allowNeedsTheOwnerAndThenTheDeviceIsInTheList() async throws {
        let (model, _, calls) = await makeModel(.asks)
        defer { model.stop() }
        let ask = try #require(model.devices?.asks?.first)
        #expect(ask.fingerprint == "1a2b 3c4d 5e6f")
        model.requests.present(.allow(ask))
        #expect(model.requests.sheet == .allow(ask))
        #expect(!model.requests.isRunning)

        let step = Task { await model.requests.confirm() }
        let check = try await waitForCheck(model)
        #expect(check.fresh)
        #expect(model.ownerCheck == nil, "The check of the requests is not the check of a pairing.")
        // A paired device has the same name. It says nothing about this one.
        #expect(model.devices?.devices.contains { $0.name == ask.name } == true)
        #expect(model.devices?.devices.contains { $0.id == "q:fake:\(ask.id)" } == false)
        await model.requests.check.finishTouch(check.checkID, outcome: .passed)
        await step.value

        let sent = calls.ops("requests_allow")
        #expect(sent.map(\.ask) == [ask.id])
        #expect(sent.map(\.fingerprint) == [ask.fingerprint])
        #expect(sent.map(\.revision) == [ask.revision])
        #expect(model.requests.sheet == nil)
        #expect(!model.requests.isRunning)
        #expect(model.devices?.asks?.contains { $0.id == ask.id } == false)
        #expect(model.devices?.devices.contains { $0.id == "q:fake:\(ask.id)" && $0.requests == .on } == true)
    }

    /// The fingerprint alone does not show another relay key, answer key, or name.
    @Test(arguments: [("ffff ffff ffff", "same"), ("1a2b 3c4d 5e6f", "another-revision")])
    func aChangedAskIsNotAllowed(_ fingerprint: String, _ revision: String) async throws {
        let (model, fake, calls) = await makeModel(.asks)
        defer { model.stop() }
        let shown = try #require(model.devices?.asks?.first)
        model.requests.present(.allow(shown))
        // The same ask ID with other keys after the owner read it.
        let changed = DeviceAsk(
            id: shown.id, name: shown.name, kind: shown.kind, existing: false, fingerprint: fingerprint,
            revision: revision == "same" ? shown.revision : revision, accountDevice: shown.accountDevice
        )
        await fake.register(op: "devices") { fake, _ in
            try fake.success(DevicesSnapshot(devices: [], canAdd: true, addNote: nil, asks: [changed]))
        }
        await model.requests.confirm()
        #expect(model.requests.failure?.code == "changed")
        #expect(model.requests.failure?.requestsRecovery == .close)
        #expect(calls.ops("requests_allow").isEmpty)
        #expect(model.requests.sheet == .allow(shown))

        // Another try in the same sheet never takes the values of the new row.
        await model.requests.confirm()
        #expect(model.requests.failure?.code == "changed")
        #expect(calls.ops("requests_allow").isEmpty)
        // Only a new choice of the owner does.
        model.requests.dismiss()
        let row = try #require(model.devices?.asks?.first)
        #expect(row == changed)
        model.requests.present(.allow(row))
        #expect(model.requests.sheet == .allow(changed))
        #expect(model.requests.failure == nil)
    }

    /// The ask changes after the last read of the app: the core refuses the values that the owner saw.
    @Test func theCoreRefusesAnAskThatTheOwnerDidNotSee() async throws {
        let (model, fake, calls) = await makeModel(.asks)
        defer { model.stop() }
        let real = try #require(model.devices?.asks?.first)
        let shown = DeviceAsk(
            id: real.id, name: real.name, kind: real.kind, existing: false, fingerprint: real.fingerprint,
            revision: "an-earlier-revision"
        )
        await fake.register(op: "devices") { fake, _ in
            try fake.success(DevicesSnapshot(devices: [], canAdd: true, addNote: nil, asks: [shown]))
        }
        model.requests.present(.allow(shown))
        await model.requests.confirm()
        #expect(calls.ops("requests_allow").map(\.revision) == ["an-earlier-revision"])
        #expect(model.requests.failure?.code == "changed")
        #expect(model.requests.failure?.requestsRecovery == .close)
        #expect(model.requests.check.ownerCheck == nil)
    }

    @Test func aLaterAccountDeviceIsTheSameAsk() async throws {
        let (model, _, _) = await makeModel(.asks)
        defer { model.stop() }
        var early = try #require(model.devices?.asks?.first)
        let snapshot = try #require(model.devices)
        early.accountDevice = nil
        #expect(DeviceRequestsModel.isCurrent(.allow(early), in: snapshot))
    }

    @Test func aFailedReadIsNotAChange() async throws {
        let (model, fake, calls) = await makeModel(.asks)
        defer { model.stop() }
        let ask = try #require(model.devices?.asks?.first)
        model.requests.present(.allow(ask))
        await fake.register(op: "devices") { fake, _ in try fake.failure("io", "Apassy cannot read the vault.") }
        await model.requests.confirm()
        #expect(model.requests.failure?.code == "io")
        #expect(model.requests.failure?.requestsRecovery == .retry)
        #expect(!model.requests.isRunning)
        #expect(calls.ops("requests_allow").isEmpty)
    }

    @Test func refuseEndsTheAskWithoutACheck() async throws {
        let (model, _, calls) = await makeModel(.asks)
        defer { model.stop() }
        let ask = try #require(model.devices?.asks?.last)
        let before = model.devices?.devices
        await model.requests.refuse(ask)
        #expect(calls.ops("requests_refuse").map(\.ask) == [ask.id])
        #expect(model.requests.check.ownerCheck == nil)
        #expect(model.devices?.asks?.contains(ask) == false)
        #expect(model.devices?.devices == before)
        #expect(model.requests.pending.isEmpty)
    }

    // MARK: The switch

    @Test func offWorksAtOnceAndOnNeedsTheOwner() async throws {
        let (model, _, calls) = await makeModel(.both)
        defer { model.stop() }
        let phone = try #require(model.devices?.devices.first { $0.requests == .on })
        await model.requests.turnOff(phone)
        #expect(calls.ops("requests_set").map(\.on) == [false])
        #expect(model.requests.check.ownerCheck == nil)
        let off = try #require(model.devices?.devices.first { $0.id == phone.id })
        #expect(off.requests == .off)
        #expect(off.removable, "The device stays paired.")

        model.requests.present(.turnOn(off))
        let step = Task { await model.requests.confirm() }
        let check = try await waitForCheck(model)
        await model.requests.check.cancel(checkID: check.checkID)
        await step.value
        // The owner stopped the check: the sheet stays without an error, and nothing changed.
        #expect(model.requests.sheet == .turnOn(off))
        #expect(model.requests.failure == nil)
        #expect(model.devices?.devices.first { $0.id == phone.id }?.requests == .off)

        let again = Task { await model.requests.confirm() }
        let second = try await waitForCheck(model)
        await model.requests.check.finishTouch(second.checkID, outcome: .passed)
        await again.value
        #expect(model.devices?.devices.first { $0.id == phone.id }?.requests == .on)
    }

    @Test func aFailedOffIsShownAndTheSwitchStaysOn() async throws {
        let (model, fake, _) = await makeModel(.both)
        defer { model.stop() }
        let phone = try #require(model.devices?.devices.first { $0.requests == .on })
        await fake.registerCallGate(op: "requests_set") { fake, _ in try fake.failure("busy", "Busy.") }
        await model.requests.turnOff(phone)
        #expect(model.requests.listFailure?.code == "busy")
        #expect(model.devices?.devices.first { $0.id == phone.id }?.requests == .on)
        #expect(model.requests.pending.isEmpty)
    }

    // MARK: Cancel, lock, and sign-out

    @Test(arguments: ["cancel", "lock", "unlock"])
    func aStepThatWaitsEnds(_ ending: String) async throws {
        let (model, fake, calls) = await makeModel(.asks)
        defer { model.stop() }
        try await useSession(fake, model, unlockID: "first")
        let ask = try #require(model.devices?.asks?.first)
        model.requests.present(.allow(ask))
        let step = Task { await model.requests.confirm() }
        _ = try await waitForCheck(model)
        switch ending {
        case "cancel": model.requests.dismiss()
        case "lock": model.prepareToLock()
        // A lock and an unlock that came as one event.
        default: try await useSession(fake, model, unlockID: "second")
        }
        #expect(model.requests.sheet == nil)
        #expect(model.requests.check.ownerCheck == nil)
        await step.value
        try await waitUntil { !calls.ops("requests_cancel").isEmpty }
        #expect(!model.requests.isRunning)
        #expect(model.requests.failure == nil)
        await model.loadDevices()
        #expect(model.devices?.asks?.contains(ask) == true, "Nothing was allowed.")
    }

    /// The core sends `session` also for the Touch ID setting and to show the window.
    @Test func aSessionEventWithoutALockKeepsTheStep() async throws {
        let (model, fake, calls) = await makeModel(.asks)
        defer { model.stop() }
        try await useSession(fake, model, unlockID: "first")
        let ask = try #require(model.devices?.asks?.first)
        model.requests.present(.allow(ask))
        let step = Task { await model.requests.confirm() }
        let check = try await waitForCheck(model)
        try await useSession(fake, model, unlockID: "first")
        #expect(model.requests.sheet == .allow(ask))
        #expect(calls.ops("requests_cancel").isEmpty)
        await model.requests.check.finishTouch(check.checkID, outcome: .passed)
        await step.value
        #expect(model.requests.sheet == nil)
        #expect(model.devices?.asks?.contains(ask) == false, "The step ended with the allowance.")
    }

    /// The cancel can reach the core before the step. The step then still asks the owner.
    @Test func aCheckAfterTheCancelIsRefused() async throws {
        let (model, fake, _) = await makeModel(.asks)
        defer { model.stop() }
        let ask = try #require(model.devices?.asks?.first)
        let (starts, started) = AsyncStream<Void>.makeStream()
        let (release, allowReply) = AsyncStream<Void>.makeStream()
        await fake.registerCallGate(op: "requests_allow") { fake, _ in
            started.yield()
            var wait = release.makeAsyncIterator()
            _ = await wait.next()
            fake.emitOwnerCheck(.check(OwnerCheck(
                checkID: "late", attempt: 1, question: nil, method: .touchID, title: "Allow requests on a device",
                reason: "Test", fresh: true, allowPassphrase: true, error: nil, subject: "devices"
            )))
            return try fake.failure("cancelled", "The owner check was cancelled.")
        }
        let answers = OutcomeLog()
        await fake.registerOwnerCheckFinish(subject: "devices") { fake, data in
            let outcome = try JSONDecoder().decode(CoreRequest.self, from: data).outcome
            answers.add(outcome)
            return try fake.success(EmptyResult())
        }
        model.requests.present(.allow(ask))
        let step = Task { await model.requests.confirm() }
        var iterator = starts.makeAsyncIterator()
        _ = await iterator.next()
        model.requests.dismiss()
        #expect(model.requests.isRunning, "The core did not answer yet.")
        #expect(model.requests.isCancelling)
        allowReply.yield()
        await step.value
        try await waitUntil { !answers.all.isEmpty }
        #expect(answers.all == [.cancelled])
        #expect(model.requests.check.ownerCheck == nil)
    }

    @Test func aSignOutRemovesTheAskFromTheList() async throws {
        let (model, fake, _) = await makeModel(.asks)
        defer { model.stop() }
        await fake.register(op: "devices") { fake, _ in
            try fake.success(DevicesSnapshot(devices: [], canAdd: true, addNote: nil, asks: []))
        }
        model.receive(CoreEvent(topics: ["connect"]))
        try await waitUntil { model.devices?.asks?.isEmpty == true }
    }

    // MARK: The move

    @Test func theMoveStartsOnlyWhenEachDeviceIsReady() async throws {
        let (waits, _, calls) = await makeModel(.moveWaits)
        defer { waits.stop() }
        let blocked = try #require(waits.devices?.move)
        #expect(RequestsText.missing(blocked) == "Open the latest Apassy on “Apple Watch” and “iPhone 13 mini” first, or remove any you no longer use.")
        waits.requests.present(.move(blocked))
        #expect(waits.requests.sheet == nil)
        await waits.requests.confirm()
        #expect(calls.ops("requests_move").isEmpty)

        let (model, _, moves) = await makeModel(.moveReady)
        defer { model.stop() }
        let ready = try #require(model.devices?.move)
        #expect(RequestsText.missing(ready) == nil)
        let paired = model.devices?.devices.map(\.id)
        #expect(moves.ops("requests_move").isEmpty, "Only the owner starts the move.")
        model.requests.present(.move(ready))
        let step = Task { await model.requests.confirm() }
        let check = try await waitForCheck(model)
        await model.requests.check.finishTouch(check.checkID, outcome: .passed)
        await step.value
        #expect(model.requests.sheet == nil)
        #expect(model.devices?.move == nil)
        #expect(model.devices?.devices.map(\.id) == paired, "Each pairing stays.")
    }

    // MARK: This Mac asks

    @Test func thisMacAsksAndTakesTheAskBack() async throws {
        let (model, _, _) = await makeModel(.secondMac)
        defer { model.stop() }
        #expect(model.requests.here?.state == .off)
        model.requests.present(.askHere)
        let step = Task { await model.requests.confirm() }
        let check = try await waitForCheck(model)
        await model.requests.check.finishTouch(check.checkID, outcome: .passed)
        await step.value
        #expect(model.requests.here == RequestsHere(state: .waiting, waitingFor: .approval))
        #expect(model.requests.here?.canStopAsking == true)
        #expect(RequestsText.here(model.requests.here) == "Allow this Mac in Settings › Devices on your other Mac.")
        await model.requests.cancelAsk()
        #expect(model.requests.here?.state == .off)

        // An allowed Mac waits only for the sync: there is nothing to take back.
        let (allowed, _, _) = await makeModel(.secondMacAllowed)
        defer { allowed.stop() }
        #expect(allowed.requests.here == RequestsHere(state: .waiting, waitingFor: .sync))
        #expect(allowed.requests.here?.canStopAsking == false)
        #expect(RequestsText.here(allowed.requests.here) == "Allowed. The requests come after the next sync.")
    }

    /// The other Mac allowed this one before the cancel reached it. The core answers the cancel with an
    /// empty result, so only a new read says that the requests come here.
    @Test(arguments: [
        RequestsHere(state: .on), RequestsHere(state: .waiting, waitingFor: .sync),
    ])
    func anAllowanceThatCrossesTheCancelIsShown(_ allowed: RequestsHere) async throws {
        let (model, fake, _) = await makeModel(.secondMac)
        defer { model.stop() }
        await fake.register(op: "requests_here") { fake, _ in
            try fake.success(RequestsHere(state: .waiting, waitingFor: .approval))
        }
        await model.loadDevices()
        #expect(model.requests.here?.canStopAsking == true)
        await fake.registerCallGate(op: "requests_ask_cancel") { fake, _ in
            fake.register(op: "requests_here") { fake, _ in try fake.success(allowed) }
            return try fake.success(EmptyResult())
        }
        await model.requests.cancelAsk()
        #expect(model.requests.here == allowed)
        #expect(model.requests.here?.canStopAsking == false)
        #expect(model.requests.listFailure == nil)
        #expect(model.requests.pending.isEmpty)
    }

    /// A cancel that failed can have changed the vault too: the state is read again.
    @Test func aFailedCancelReadsTheStateAgain() async throws {
        let (model, fake, _) = await makeModel(.secondMac)
        defer { model.stop() }
        await fake.registerCallGate(op: "requests_ask_cancel") { fake, _ in
            fake.register(op: "requests_here") { fake, _ in try fake.success(RequestsHere(state: .on)) }
            return try fake.failure("io", "Apassy cannot write the vault.")
        }
        await model.requests.cancelAsk()
        #expect(model.requests.listFailure?.code == "io")
        #expect(model.requests.here?.state == .on)
        #expect(model.requests.pending.isEmpty)
    }

    // MARK: One row for one device

    @Test func onlyTheAccountDeviceJoinsRows() async throws {
        func row(_ id: String, _ kind: DeviceKind, _ device: String?) -> DeviceRow {
            DeviceRow(id: id, name: "Same Name", kind: kind, answers: "", state: .ready, lastSeen: nil,
                      removable: !id.hasPrefix("account:"), parent: nil, requests: id.hasPrefix("q:") ? .on : nil,
                      accountDevice: device)
        }
        func device(_ id: String) -> AccountDevice {
            .init(id: id, name: "Same Name", this: false, addedAt: nil, seenAt: nil, removable: true)
        }
        let account = AccountList(devices: ["dev_a", "dev_b", "dev_c", "dev_d"].map(device))
        let existing = [
            row("q:t:1", .iphone, "dev_a"), row("q:t:2", .iphone, nil), row("q:t:3", .watch, "dev_d"),
            row("account:dev_b", .iphone, "dev_b"), row("account:dev_c", .iphone, "dev_c"),
        ]
        let phone = DeviceAsk(id: "1", name: "Same Name", kind: .iphone, existing: false, fingerprint: "a", revision: "r",
                              accountDevice: "dev_c")
        let watch = DeviceAsk(id: "2", name: "Same Name", kind: .watch, existing: false, fingerprint: "a", revision: "s",
                              accountDevice: "dev_b")
        let rows = AccountDeviceModel.rows(existing, asks: [phone, watch], account: account)
        // The iPhone that asks shows as its ask. A watch hides and joins nothing.
        #expect(rows.map(\.id) == ["q:t:1", "q:t:2", "q:t:3", "account:dev_b", "account:dev_d"])
        #expect(rows.map(\.account?.id) == ["dev_a", nil, nil, "dev_b", "dev_d"])
        #expect(rows.map(\.isAccountOnly) == [false, false, false, true, true])

        #expect(AccountDeviceModel.device(of: phone, in: existing, account: account)?.id == "dev_c")
        #expect(AccountDeviceModel.device(of: watch, in: existing, account: account) == nil)
        // A paired row of the same device has the account removal already.
        let paired = [row("q:t:9", .iphone, "dev_c")]
        #expect(AccountDeviceModel.device(of: phone, in: paired, account: account) == nil)
    }

    @Test func anAllowedDeviceKeepsOneRow() async throws {
        let (model, _, _) = await makeModel(.asks)
        defer { model.stop() }
        let account = AccountList(devices: [
            .init(id: "dev_aaaaaaaaaa", name: "MacBook Pro", this: true, addedAt: nil, seenAt: nil, removable: false),
            .init(id: "dev_bbbbbbbbbb", name: "iPhone 17 Pro", this: false, addedAt: nil, seenAt: nil, removable: true),
        ])
        let before = try #require(model.devices)
        let ask = try #require(before.asks?.first)
        let asking = AccountDeviceModel.rows(before.devices, asks: before.asks ?? [], account: account)
        #expect(!asking.contains { $0.account?.id == ask.accountDevice })

        model.requests.present(.allow(ask))
        let step = Task { await model.requests.confirm() }
        let check = try await waitForCheck(model)
        await model.requests.check.finishTouch(check.checkID, outcome: .passed)
        await step.value
        let after = try #require(model.devices)
        let rows = AccountDeviceModel.rows(after.devices, asks: after.asks ?? [], account: account)
        #expect(rows.filter { $0.account?.id == ask.accountDevice }.map(\.id) == ["q:fake:\(ask.id)"])
    }

    // MARK: Earlier cores and pairings

    @Test func aSnapshotOfVersion0530StillDecodes() async throws {
        let snapshot = try JSONDecoder().decode(DevicesSnapshot.self, from: Data("""
        {"devices":[{"id":"q:t:7","name":"iPhone","kind":"iphone","answers":"Every answer.","state":"ready",
        "last_seen":1,"removable":true,"parent":null}],"can_add":true,"add_note":null}
        """.utf8))
        #expect(snapshot.devices.first?.requests == nil)
        #expect(snapshot.asks == nil)
        #expect(snapshot.move == nil)
        #expect(snapshot.devices.first.map { RequestsText.status($0) } == "Answers requests")

        let later = try JSONDecoder().decode(RequestsHere.self, from: Data(#"{"state":"later"}"#.utf8))
        #expect(later.state == .unknown)
        #expect(later.waitingFor == nil)
        #expect(RequestsText.here(later) == nil)
        let wait = try JSONDecoder().decode(
            RequestsHere.self, from: Data(#"{"state":"waiting","waiting_for":"later"}"#.utf8)
        )
        #expect(wait.waitingFor == .unknown)
        #expect(RequestsText.here(wait) == "Waiting for your other Mac")
        let reason = try JSONDecoder().decode(RouteReason.self, from: Data(#""later""#.utf8))
        #expect(reason == .failed)
        let word = try JSONDecoder().decode(RequestsSwitch.self, from: Data(#""later""#.utf8))
        #expect(word == .unknown)

        // Without the operation the state of this Mac is not known, and the list still shows.
        let fake = FakeTransport(state: .unlocked)
        await fake.registerCallGate(op: "requests_here") { fake, _ in
            try fake.failure("invalid_input", "Unknown operation.")
        }
        let model = DevicesModel(core: MacCore(transport: fake))
        defer { model.stop() }
        await model.showDevices()
        #expect(model.devices != nil)
        #expect(model.devicesFailure == nil)
        #expect(model.requests.here == nil)
    }

    // MARK: Words

    @Test func theAccountSelectsTheSetup() async throws {
        #expect(DeviceSetup.current(account: nil) == .connect)
        for state in ["open", "locked", "signed_out", "unreachable", "removed", "other_vault", "a_future_state"] {
            #expect(DeviceSetup.current(account: state) == .connect)
        }
        for state in ["none", "unsupported"] {
            #expect(DeviceSetup.current(account: state) == .selfHosted)
        }
        let (paired, _, _) = await makeModel(.macTeam)
        let (alone, _, _) = await makeModel(.tailscaleOnly)
        defer {
            paired.stop()
            alone.stop()
        }
        #expect(DeviceSetup.suggested(account: "none", devices: alone.devices) == .connect)
        #expect(DeviceSetup.suggested(account: "none", devices: paired.devices) == .selfHosted)
        #expect(DeviceSetup.suggested(account: "open", devices: paired.devices) == .connect)
        #expect(DeviceSetup.suggested(account: "unsupported", devices: alone.devices) == .selfHosted)
    }

    @Test func connectNeverNamesTheOtherSetup() {
        let core = "Turn on Tailscale. The relay https://relay.example.test does not answer."
        let codes = [
            "connect_setup", "signed_out", "connect_removed", "network", "no_route", "start_failed", "start_timeout",
            "changed", "move_first", "not_ready", "devices_unread", "other_mac", "removed_here", "removing", "busy",
            "locked",
        ]
        var texts = codes.map { RequestsText.failure(.init(code: $0, message: core)) }
        let reasons: [RouteReason] = [
            .noPlan, .signedOut, .offline, .tooManyMacs, .keyInOtherVault, .removed, .failed,
        ]
        texts += reasons.map { RequestsText.failure(.init(code: "no_route", message: core, reason: $0)) }
        #expect(Set(texts.suffix(reasons.count)).count == reasons.count, "Each reason has its own words.")
        func problem(_ code: String?, _ reason: RouteReason? = nil) -> DevicesSnapshot {
            DevicesSnapshot(devices: [], canAdd: true, addNote: nil, problem: core, problemCode: code,
                            problemReason: reason)
        }
        let general = "Your devices cannot reach this Mac now."
        for snapshot in [problem(nil), problem("io"), problem("changed"), problem("a_future_code")] {
            #expect(RequestsText.problem(snapshot, setup: .connect) == general)
        }
        #expect(RequestsText.problem(problem("no_route", .noPlan), setup: .connect)
            == "\(general) Your Apassy Connect plan has no remote access.")
        for code in ["connect_setup", "no_route", "start_failed", "start_timeout"] {
            texts.append(RequestsText.problem(problem(code, code == "no_route" ? .failed : nil), setup: .connect) ?? "")
            texts.append(RequestsText.list(.init(code: code, message: core), setup: .connect))
        }
        let waits: [RequestsHere.WaitsFor?] = [.approval, .sync, nil]
        texts += waits.compactMap { RequestsText.here(RequestsHere(state: .waiting, waitingFor: $0)) }
        texts.append(DeviceSetup.connect.summary)
        texts += [DeviceKind.iphone, .watch, .mac].map { RequestsText.scope($0) }
        for text in texts {
            #expect(!text.localizedCaseInsensitiveContains("tailscale"))
            #expect(!text.localizedCaseInsensitiveContains("relay"))
            #expect(!text.contains("://"))
        }
        // A self-hosted owner reads the reason of the core.
        #expect(RequestsText.problem(problem("no_route", .noPlan), setup: .selfHosted) == core)
        #expect(RequestsText.list(.init(code: "no_route", message: core), setup: .selfHosted) == core)
        #expect(RequestsText.problem(DevicesSnapshot(devices: [], canAdd: true, addNote: nil), setup: .connect) == nil)
    }

    /// Nothing moved, so the same sheet can try again. A device that is missing needs the list first.
    @Test func anUnreadListOfTheOldRelayCanBeTriedAgain() {
        let unread = DevicesFailure(code: "devices_unread", message: "The relay did not answer.")
        #expect(unread.requestsRecovery == .retry)
        #expect(RequestsText.failure(unread)
            == "Apassy could not read the list of your paired devices. Nothing moved. Try again.")
        #expect(DevicesFailure(code: "not_ready", message: "").requestsRecovery == .close)
    }

    @Test func theReasonSelectsTheWayOut() {
        func recovery(_ reason: RouteReason?) -> DevicesFailure.RequestsRecovery {
            DevicesFailure(code: "no_route", message: "", reason: reason).requestsRecovery
        }
        for reason in [RouteReason.offline, .failed] { #expect(recovery(reason) == .retry) }
        let account: [RouteReason?] = [nil, .noPlan, .signedOut, .tooManyMacs, .keyInOtherVault, .removed]
        for reason in account {
            #expect(recovery(reason) == .account)
        }
    }

    @Test func eachStateOfADeviceHasItsLine() {
        func row(_ kind: DeviceKind, _ state: DevicePresence, _ requests: RequestsSwitch?, id: String = "q:t:1") -> DeviceRow {
            DeviceRow(id: id, name: "Test", kind: kind, answers: "", state: state, lastSeen: nil, removable: true,
                      parent: nil, requests: requests)
        }
        #expect(RequestsText.status(row(.iphone, .ready, .on)) == "Answers requests")
        #expect(RequestsText.status(row(.watch, .ready, .on)) == "Requests only")
        #expect(RequestsText.status(row(.iphone, .offline, .on)) == "Answers requests · Not seen yet")
        #expect(RequestsText.status(row(.iphone, .ready, .off)) == "Requests off · Remove it if lost")
        #expect(RequestsText.status(row(.iphone, .removing, nil)) == "Removing…")
        #expect(RequestsText.status(row(.iphone, .notRemoved, nil)) == "Not removed yet")
        // A device of the account only: the vault does not trust it for requests.
        #expect(RequestsText.status(row(.iphone, .ready, nil, id: "account:dev_a")) == "In your account")
    }

    @Test func theBackupNoteFollowsTheSyncPlace() throws {
        func note(_ kind: String) throws -> String? {
            try JSONDecoder().decode(VaultSyncRow.self, from: Data("""
            {"id":"a","name":"Personal","kind":"\(kind)","place":"iCloud Drive","status":"up_to_date","tag":"","text":"",
            "at":1764875000,"can_sync_now":true}
            """.utf8)).backupNote
        }
        // iCloud Drive is a sync place only: a recent sync is no backup. Connect can still keep versions
        // from an earlier sync, so no text says that there are none.
        for kind in ["folder", "relay", "off"] {
            #expect(try note(kind)
                == "This Mac sends no new backups of this vault. Apassy Connect can still have earlier ones.")
        }
        #expect(try note("connect") == "Look for its backups in Settings › Apassy Connect.")
        #expect(try note("later") == nil)
    }

    // MARK: Helpers

    private func makeModel(_ state: FakeDevices.State) async -> (DevicesModel, FakeTransport, RequestsLog) {
        let fake = FakeTransport(state: .unlocked, devices: state)
        let calls = RequestsLog()
        // These operations have no gate of the fake. `logRequests` keeps the gates of the others.
        for op in ["requests_refuse", "requests_cancel"] {
            await fake.registerCallGate(op: op) { _, data in
                try calls.add(data)
                return nil
            }
        }
        await fake.logRequests(calls)
        let model = DevicesModel(core: MacCore(transport: fake))
        model.start()
        await model.showDevices()
        return (model, fake, calls)
    }

    /// A `session` event of the vault with this unlock, until the model read it and the list again.
    private func useSession(_ fake: FakeTransport, _ model: DevicesModel, unlockID: String) async throws {
        await fake.register(op: "session") { _, _ in
            """
            {"ok":true,"result":{"state":"unlocked","vault":{"name":"Personal","path":"/fake/Personal.apassy"},\
            "touch_id_unlock":false,"unlock_id":"\(unlockID)"}}
            """
        }
        model.receive(CoreEvent(topics: ["session"]))
        #expect(model.devices == nil)
        try await waitUntil { model.devices != nil }
    }

    private func waitForCheck(_ model: DevicesModel) async throws -> OwnerCheck {
        try await waitUntil { model.requests.check.ownerCheck != nil }
        return try #require(model.requests.check.ownerCheck)
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !condition(), ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(condition())
    }
}

@MainActor
private final class AccountList: AccountDevices {
    let devices: [AccountDevice]
    let snapshot: AccountSnapshot? = nil
    let deviceFlow: AccountFlow? = nil
    let deviceErrorCode: String? = nil
    let ownerCheck: OwnerCheck? = nil
    let message: String? = nil
    let isSending = false

    init(devices: [AccountDevice]) { self.devices = devices }

    func link() async throws -> UInt64 { throw CoreError.unavailable }
    func remove(device: String) async throws -> UInt64 { throw CoreError.unavailable }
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

private final class OutcomeLog: Sendable {
    private let entries = Mutex<[OwnerCheckOutcome?]>([])

    var all: [OwnerCheckOutcome?] { entries.withLock { $0 } }

    func add(_ outcome: OwnerCheckOutcome?) { entries.withLock { $0.append(outcome) } }
}

private final class RequestsLog: Sendable {
    private let entries = Mutex<[DevicesRequest]>([])

    func add(_ data: Data) throws {
        let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
        entries.withLock { $0.append(request) }
    }

    func ops(_ op: String) -> [DevicesRequest] { entries.withLock { $0.filter { $0.op == op } } }
}

private extension FakeTransport {
    /// Logs the steps that have an owner check of the fake, before that check.
    func logRequests(_ log: RequestsLog) {
        for op in ["requests_allow", "requests_set", "requests_move", "requests_ask"] {
            guard let gate = callGate(op: op) else { continue }
            registerCallGate(op: op) { fake, data in
                try log.add(data)
                return try await gate(fake, data)
            }
        }
    }
}
