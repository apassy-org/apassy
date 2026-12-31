import Foundation
import Synchronization

public enum FakeDevices {
    /// What Settings › Devices of one `FakeTransport` can pair, and how this Mac answers.
    public enum State: String, CaseIterable, Identifiable, Sendable {
        case both, tailscaleOnly, connectOnly, relayTeam, macTeam, otherMac, removing
        case noRoute, connectSetup, slowStart, startFailed, notServed
        /// Requests without a code: two devices ask, the move waits or can start, another Mac holds
        /// them, or allowed this Mac already.
        case asks, moveWaits, moveReady, secondMac, secondMacAllowed

        public var id: String { rawValue }

        /// The states of the requests without a code need an open account.
        var hasAccount: Bool { [.asks, .moveWaits, .moveReady, .secondMac, .secondMacAllowed].contains(self) }
    }
}

extension FakeTransport {
    /// As `failure(_:_:)`, with the reason of `no_route`.
    fileprivate func failure(_ failure: DevicesFailure) throws -> String {
        let envelope = CoreEnvelope<EmptyResult>(
            ok: false, result: nil,
            error: CoreFailure(code: failure.code, message: failure.message, reason: failure.reason?.rawValue)
        )
        return String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
    }

    static let openAccountHandler: Handler = { fake, _ in
        let state = fake.session.state == .unlocked ? "open" : "locked"
        return try fake.success(AccountSnapshot(
            state: state, text: nil, name: "Synthetic account", accountId: "acc_k7m2q4x3ca", checkedAt: nil,
            plan: nil,
            devices: [
                .init(id: "dev_aaaaaaaaaa", name: "MacBook Pro", this: true, addedAt: nil, seenAt: nil, removable: false),
                .init(id: "dev_bbbbbbbbbb", name: "iPhone 17 Pro", this: false, addedAt: nil, seenAt: nil, removable: true),
            ],
            recovery: "ok", group: nil, sharedVaults: 0, syncedVaults: 1, onlyDevice: false, canRecover: true,
            flow: nil
        ))
    }

    static func devicesDomain(
        _ scenario: FakeDevices.State
    ) -> (handlers: [String: Handler], gates: [String: CallGate]) {
        let state = FakeDevicesStorage(scenario)
        let ops = [
            "devices", "device_remove", "pair_start", "pair_status", "pair_confirm", "pair_refuse",
            "pair_cancel", "pair_new_code", "remote_retry", "sync", "sync_now", "sync_passphrase",
            "requests_here", "requests_allow", "requests_refuse", "requests_set", "requests_move",
            "requests_ask", "requests_ask_cancel", "requests_cancel",
        ]
        var handlers: [String: Handler] = [:]
        for op in ops {
            handlers[op] = { fake, data in
                let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
                if op == "pair_start" {
                    installPairHandlers(fake, state: state)
                }
                return try state.value.withLock { try $0.respond(fake, request, data: data) }
            }
        }
        var gates: [String: CallGate] = [:]
        for op in ["requests_allow", "requests_set", "requests_move", "requests_ask"] {
            gates[op] = { fake, data in try await requestsGate(fake, data: data, state: state) }
        }
        if scenario == .slowStart {
            gates["pair_start"] = { fake, data in try await slowStart(fake, data: data, state: state) }
        }
        return (handlers, gates)
    }

    /// The owner check of a step of the requests. Off needs none.
    private static func requestsGate(
        _ fake: isolated FakeTransport, data: Data, state: FakeDevicesStorage
    ) async throws -> String? {
        let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
        guard fake.session.state == .unlocked, request.on != false else { return nil }
        // As the core: another ask than the one that the owner saw ends before any owner check.
        if request.op == "requests_allow", let refused = state.value.withLock({ $0.refusedAllow(request) }) {
            return try fake.failure(refused)
        }
        let title = switch request.op {
        case "requests_allow": "Allow requests on a device"
        case "requests_set": "Turn on requests on a device"
        case "requests_move": "Move requests to this Mac"
        default: "Get requests on this Mac"
        }
        let revision = fake.syntheticSessionRevision
        let passed = try await devicesCheck(fake, title: title, reason: title, fresh: true, state: state)
        guard revision == fake.syntheticSessionRevision else {
            return try fake.failure("changed", "The vault changed.")
        }
        return passed ? nil : try fake.failure("cancelled", "The owner check was cancelled.")
    }

    /// This Mac needs five seconds, or until a `pair_cancel` without `pairing`.
    private static func slowStart(
        _ fake: isolated FakeTransport, data: Data, state: FakeDevicesStorage
    ) async throws -> String? {
        guard try JSONDecoder().decode(DevicesRequest.self, from: data).route == .thisMac else { return nil }
        let revision = fake.syntheticSessionRevision
        let (cancels, cancel) = AsyncStream<Bool>.makeStream()
        state.value.withLock { $0.waiting = cancel }
        let timer = Task {
            try? await Task.sleep(for: .seconds(5))
            cancel.finish()
        }
        defer { timer.cancel() }
        var iterator = cancels.makeAsyncIterator()
        if await iterator.next() == true { return try fake.failure("cancelled", "The pairing stopped.") }
        guard revision == fake.syntheticSessionRevision else {
            return try fake.failure("changed", "The vault changed.")
        }
        return nil
    }

    private static func installPairHandlers(_ fake: isolated FakeTransport, state: FakeDevicesStorage) {
        fake.registerSecret(op: "pair_code") { fake, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            guard let pair = state.value.withLock({ $0.current(request, revision: fake.syntheticSessionRevision) }),
                  pair.status.step == .code else {
                return SecretReply(Array(try fake.failure("changed", "The pairing code is no longer available.").utf8))
            }
            Task {
                try? await Task.sleep(for: .seconds(2))
                await fake.scanSyntheticCode(pair, state: state)
            }
            // This fixed input has no relay address or credentials.
            return SecretReply(Array(#"{"ok":true,"result":{"link":"apassy-pair-demo"}}"#.utf8))
        }
        fake.registerCallGate(op: "pair_confirm") { fake, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            let revision = fake.syntheticSessionRevision
            guard let pair = state.value.withLock({ $0.current(request, revision: revision) }),
                  pair.status.step == .words else {
                return try fake.failure("changed", "The pairing session changed.")
            }
            state.value.withLock { $0.pair?.set(.confirming) }
            fake.emit(topics: ["devices"])
            let passed = try await devicesCheck(
                fake, title: "Connect \(pair.device.name)", reason: "Confirm the six safety words.", fresh: false,
                state: state
            )
            guard revision == fake.syntheticSessionRevision else {
                return try fake.failure("changed", "The vault changed.")
            }
            state.value.withLock { $0.pair?.set(.words) }
            fake.emit(topics: ["devices"])
            return passed ? nil : try fake.failure("cancelled", "The owner check stopped.")
        }
    }

    private func scanSyntheticCode(_ pair: FakeDevicesFixture.Pair, state: FakeDevicesStorage) {
        guard syntheticSessionRevision == pair.revision else { return }
        let scanned = state.value.withLock { state in
            guard state.pair?.id == pair.id, state.pair?.status.step == .code else { return false }
            state.pair?.set(.words)
            return true
        }
        if scanned { emit(topics: ["devices"]) }
    }

    private static func devicesCheck(
        _ fake: isolated FakeTransport, title: String, reason: String, fresh: Bool, state: FakeDevicesStorage
    ) async throws -> Bool {
        defer { state.value.withLock { $0.check = nil } }
        var method = OwnerCheck.Method.touchID
        while !Task.isCancelled {
            let id = UUID().uuidString
            let (replies, reply) = AsyncStream<OwnerCheckOutcome>.makeStream()
            state.value.withLock { $0.check = reply }
            fake.registerOwnerCheckFinish(subject: "devices") { fake, data in
                let request = try JSONDecoder().decode(CoreRequest.self, from: data)
                guard request.checkID == id, let outcome = request.outcome else {
                    return try fake.failure("changed", "The owner check ended.")
                }
                if outcome == .passphrase {
                    reply.yield(request.passphrase.map { fake.syntheticVaultMatches($0) } == true ? .passed : .failed)
                } else {
                    reply.yield(outcome)
                }
                reply.finish()
                return try fake.success(EmptyResult())
            }
            let check = OwnerCheck(
                checkID: id, attempt: 0, question: nil, method: method, title: title,
                reason: reason, fresh: fresh, allowPassphrase: method == .touchID,
                error: nil, subject: "devices"
            )
            fake.emitOwnerCheck(.check(check))
            var iterator = replies.makeAsyncIterator()
            let outcome = await iterator.next()
            fake.emitOwnerCheck(.cancel(id))
            switch outcome {
            case .passed: return true
            case .usePassphrase, .unavailable, .failed:
                method = .passphrase
            default: return false
            }
        }
        return false
    }
}

private final class FakeDevicesStorage: Sendable {
    let value: Mutex<FakeDevicesFixture>

    init(_ state: FakeDevices.State) {
        value = Mutex(FakeDevicesFixture(state))
    }
}

private struct FakeDevicesFixture {
    struct Pair: Sendable {
        let id = UUID().uuidString
        let kind: PairKind
        let route: PairRoute
        let via: [PairVia]
        let revision: UInt64
        let expiresAt = FakeDevicesFixture.now + 600
        var step: PairStep = .code

        var device: PairDevice { .init(name: kind == .iphone ? "iPhone 16" : "Apple Watch SE", kind: kind) }

        var status: PairStatus {
            let visible = step == .code || step == .words
            let step = visible && FakeDevicesFixture.now >= expiresAt ? .expired : step
            let words = step == .words || step == .confirming
                ? ["harbor", "violet", "tundra", "copper", "meadow", "signal"] : []
            return .init(step: step, words: words, device: step == .code ? nil : device, expiresAt: expiresAt, error: nil,
                         via: via)
        }

        mutating func set(_ step: PairStep) { self.step = step }
    }

    static var now: UInt64 { UInt64(Date.now.timeIntervalSince1970) }

    var state: FakeDevices.State
    var pair: Pair?
    /// The `pair_start` that waits for this Mac.
    var waiting: AsyncStream<Bool>.Continuation?
    /// The owner check that waits. `requests_cancel` ends it.
    var check: AsyncStream<OwnerCheckOutcome>.Continuation?
    var asks: [DeviceAsk] = []
    var here = RequestsHere(state: .thisMac)
    var rows: [DeviceRow]
    var needsPassphrase = true
    /// Why this Mac does not serve its devices, until `remote_retry`.
    var problem: DevicesFailure?

    init(_ state: FakeDevices.State) {
        self.state = state
        // `both` also lists devices that answer, so the default fake shows the list and every route.
        rows = switch state {
        case .both, .relayTeam, .moveWaits, .moveReady: Self.fixtures
        case .macTeam, .notServed, .asks: Self.fixtures.filter { $0.kind != .watch }
        case .removing:
            [Self.fixtures[0], DeviceRow(
                id: "q:fake:7", name: "iPhone 17 Pro", kind: .iphone,
                answers: "Every answer, production and new credentials too.", state: .removing,
                lastSeen: Self.now, removable: true, parent: nil
            )]
        default: [Self.fixtures[0]]
        }
        problem = state == .notServed ? .init(
            code: "no_route", message: "Turn on Tailscale. Your Connect plan has no remote access.", reason: .noPlan
        ) : nil
        if state.hasAccount { rows[0].accountDevice = "dev_aaaaaaaaaa" }
        // The iPhone of these teams asked with its paired keys, so the core knows its account device.
        // In `asks` the paired iPhone has only the name of the one that asks.
        if [.moveWaits, .moveReady].contains(state), let phone = rows.firstIndex(where: { $0.id == "q:fake:7" }) {
            rows[phone].accountDevice = "dev_bbbbbbbbbb"
        }
        if state == .asks {
            asks = [
                .init(id: "3f9a1c0b7d24e685", name: "iPhone 17 Pro", kind: .iphone, existing: false,
                      fingerprint: "1a2b 3c4d 5e6f", revision: String(repeating: "9c56cc51", count: 8),
                      accountDevice: "dev_bbbbbbbbbb"),
                .init(id: "91c0b7d24e6853fa", name: "Apple Watch Ultra", kind: .watch, existing: false,
                      fingerprint: "1a2b 3c4d 5e6f", revision: String(repeating: "4b7de210", count: 8)),
            ]
        }
        if state == .secondMac { here = .init(state: .off) }
        if state == .secondMacAllowed { here = .init(state: .waiting, waitingFor: .sync) }
    }

    /// Why `requests_allow` ends before its owner check. Nil: it names exactly an open ask.
    func refusedAllow(_ request: DevicesRequest) -> DevicesFailure? {
        guard let id = request.ask, let fingerprint = request.fingerprint, let revision = request.revision else {
            return .init(code: "invalid_input", message: "The request is invalid.")
        }
        guard asks.contains(where: { $0.id == id && $0.fingerprint == fingerprint && $0.revision == revision }) else {
            return .init(code: "changed", message: "This device does not ask any more.")
        }
        return nil
    }

    var move: DeviceMove? {
        switch state {
        case .moveWaits: .init(ready: false, missing: ["Apple Watch", "iPhone 13 mini"])
        case .moveReady: .init(ready: true, missing: [])
        default: nil
        }
    }

    private static var fixtures: [DeviceRow] { [
        DeviceRow(id: "this", name: "MacBook Pro", kind: .mac, answers: "", state: .thisMac, lastSeen: nil, removable: false, parent: nil),
        DeviceRow(id: "q:fake:7", name: "iPhone 17 Pro", kind: .iphone,
                  answers: "Every answer, production and new credentials too.", state: .ready, lastSeen: now, removable: true, parent: nil, requests: .on),
        DeviceRow(id: "q:fake:8", name: "Apple Watch", kind: .watch,
                  answers: "Access requests: Allow Once and Deny.", state: .ready, lastSeen: now, removable: true, parent: "q:fake:7", requests: .on),
        DeviceRow(id: "q:fake:9", name: "iPhone 13 mini", kind: .iphone,
                  answers: "Every answer, production and new credentials too.", state: .offline, lastSeen: now - 259_200, removable: true, parent: nil, requests: .off),
    ] }

    var choices: PairChoices {
        switch state {
        case .relayTeam, .moveWaits, .moveReady:
            .init(team: .relay, routes: [.relay], watch: true, reason: .removeFirst,
                  text: "To change the route, remove the paired devices first.")
        case .macTeam, .notServed, .asks:
            .init(team: .thisMac, routes: [.thisMac], watch: false, reason: .removeFirst,
                  text: "To change the route, remove the paired devices first.")
        case .removing:
            .init(team: .relay, routes: [.relay], watch: true, reason: .removing,
                  text: "A device is still being removed. Try again soon.")
        case .otherMac, .secondMac, .secondMacAllowed:
            .init(team: nil, routes: [], watch: false, reason: .otherMac,
                  text: "Another computer holds these requests. Add the iPhone there.")
        default:
            .init(team: nil, routes: [.thisMac, .relay], watch: false)
        }
    }

    func current(_ request: DevicesRequest, revision: UInt64) -> Pair? {
        guard let pair, pair.id == request.pairing, pair.revision == revision else { return nil }
        return pair
    }

    mutating func respond(_ fake: isolated FakeTransport, _ request: DevicesRequest, data: Data) throws -> String {
        if request.op == "sync" { return try fake.success(syncRows(fake.session)) }
        if request.op == "pair_cancel", request.pairing == nil {
            waiting?.yield(true)
            waiting = nil
            return try fake.success(EmptyResult())
        }
        guard fake.session.state == .unlocked else {
            return try fake.failure("locked", "Unlock the vault first.")
        }
        let revision = fake.syntheticSessionRevision
        switch request.op {
        case "devices":
            let offered = choices
            return try fake.success(DevicesSnapshot(
                devices: rows, canAdd: !offered.routes.isEmpty,
                addNote: offered.routes.isEmpty ? offered.text : nil, pair: offered,
                problem: problem?.message, problemCode: problem?.code, problemReason: problem?.reason,
                asks: asks, move: move
            ))
        case "device_remove":
            guard let index = rows.firstIndex(where: { $0.id == request.id && $0.removable }) else {
                return try fake.failure("changed", "The device is no longer in the list.")
            }
            let row = rows.remove(at: index)
            rows.removeAll { $0.parent == row.id && request.watches?.contains($0.id) == true }
        case "remote_retry": problem = nil
        case "requests_here": return try fake.success(here)
        case "requests_cancel":
            check?.yield(.cancelled)
            check?.finish()
            return try fake.success(EmptyResult())
        case "requests_allow", "requests_refuse":
            // The ask can change while the owner reads the check.
            if request.op == "requests_allow", let refused = refusedAllow(request) { return try fake.failure(refused) }
            guard let index = asks.firstIndex(where: { $0.id == request.ask }) else {
                return try fake.failure("changed", "This device does not ask any more.")
            }
            let ask = asks.remove(at: index)
            if request.op == "requests_allow" {
                rows.append(DeviceRow(
                    id: "q:fake:\(ask.id)", name: ask.name, kind: ask.kind, answers: "", state: .offline,
                    lastSeen: nil, removable: true, parent: nil, requests: .on, accountDevice: ask.accountDevice
                ))
            }
        case "requests_set":
            guard let index = rows.firstIndex(where: { $0.id == request.id && $0.requests != nil }),
                  let on = request.on else {
                return try fake.failure("changed", "This device is no longer in the list.")
            }
            rows[index].requests = on ? .on : .off
        case "requests_move":
            guard state == .moveReady else {
                return try fake.failure("not_ready", "Open Apassy on your other paired devices first.")
            }
            state = .macTeam
        case "requests_ask": here = .init(state: .waiting, waitingFor: .approval)
        case "requests_ask_cancel": here = .init(state: .off)
        case "pair_start":
            guard let kind = request.kind else { return try fake.failure("invalid_input", "Select a device.") }
            let route: PairRoute = kind == .watch ? .relay : request.route ?? choices.team ?? .relay
            if let error = refusal(kind, route: route) {
                return try fake.failure(error)
            }
            return try start(kind, route: route, fake: fake)
        case "pair_status", "pair_new_code", "pair_cancel", "pair_confirm", "pair_refuse":
            guard let pair = current(request, revision: revision) else {
                return try fake.failure("changed", "The pairing session closed.")
            }
            switch request.op {
            case "pair_status": return try fake.success(pair.status)
            case "pair_new_code": return try start(pair.kind, route: pair.route, fake: fake)
            case "pair_cancel": self.pair = nil
            case "pair_refuse": self.pair?.set(.refused)
            case "pair_confirm":
                self.pair?.set(.done)
                rows.append(DeviceRow(
                    id: "q:fake:\(pair.id)", name: pair.device.name, kind: pair.kind == .iphone ? .iphone : .watch,
                    answers: pair.kind == .iphone ? "Every answer, production and new credentials too." : "Access requests: Allow Once and Deny.",
                    state: .ready, lastSeen: Self.now, removable: true, parent: nil, requests: .on
                ))
            default: break
            }
        case "sync_now", "sync_passphrase":
            guard request.vault == "personal", fake.session.vault?.name == "Personal" else {
                return try fake.failure("changed", "Open the Personal vault first.")
            }
            if request.op == "sync_passphrase" {
                struct Input: Decodable { let passphrase: String }
                let input = try JSONDecoder().decode(Input.self, from: data)
                guard input.passphrase == FakeTransport.fixturePassphrase else {
                    return try fake.failure("wrong_passphrase", "The passphrase is incorrect.")
                }
                needsPassphrase = false
            } else if needsPassphrase {
                return try fake.failure("needs_passphrase", "Enter the new sync passphrase.")
            }
            fake.emit(topics: ["sync"])
            return try fake.success(EmptyResult())
        default:
            return try fake.failure("unavailable", "This operation is unavailable.")
        }
        fake.emit(topics: ["devices"])
        return try fake.success(EmptyResult())
    }

    private func refusal(_ kind: PairKind, route: PairRoute) -> DevicesFailure? {
        if kind == .watch, state == .macTeam {
            return .init(code: "watch_needs_relay", message: "An Apple Watch needs the Apassy relay.")
        }
        if !choices.routes.contains(route), let reason = choices.reason, let text = choices.text {
            return .init(code: reason.rawValue, message: text)
        }
        guard route == .thisMac else { return nil }
        return switch state {
        case .noRoute: .init(code: "no_route", message: "Turn on Tailscale. Apassy Connect does not answer.", reason: .offline)
        case .connectSetup: .init(code: "connect_setup", message: "Turn on Tailscale, or set up Apassy Connect.")
        case .startFailed: .init(code: "start_failed", message: "Apassy’s agent service is off.")
        default: nil
        }
    }

    private mutating func start(_ kind: PairKind, route: PairRoute, fake: isolated FakeTransport) throws -> String {
        let via: [PairVia] = switch (route, state) {
        case (.thisMac, .tailscaleOnly): [.tailscale]
        case (.thisMac, .connectOnly): [.connect]
        case (.thisMac, _): [.tailscale, .connect]
        default: [.relay]
        }
        let pair = Pair(kind: kind, route: route, via: via, revision: fake.syntheticSessionRevision)
        self.pair = pair
        fake.emit(topics: ["devices"])
        return try fake.success(PairStarted(pairing: pair.id, step: .code, expiresAt: pair.expiresAt, via: via))
    }

    private func syncRows(_ session: Session) -> VaultSyncSnapshot {
        guard session.vault != nil else { return .init(vaults: []) }
        return .init(vaults: [
            .init(id: "personal", name: "Personal", kind: .folder, place: "iCloud Drive",
                  status: needsPassphrase ? .needsPassphrase : .upToDate,
                  tag: needsPassphrase ? "New Passphrase" : "Saved to sync folder",
                  text: needsPassphrase ? "Enter the new passphrase for this copy." : "Apassy saved a copy to iCloud Drive.",
                  at: needsPassphrase ? nil : Self.now,
                  canSyncNow: session.state == .unlocked && session.vault?.name == "Personal", since: nil),
            .init(id: "family", name: "Family", kind: .off, place: nil, status: .off,
                  tag: "Off", text: "Sync is off.", at: nil, canSyncNow: false, since: nil),
        ], current: session.vault?.name == "Personal" ? "personal" : nil)
    }
}
