import Foundation
import Synchronization

extension FakeTransport {
    static var devicesHandlers: [String: Handler] {
        let state = FakeDevicesStorage()
        let ops = [
            "devices", "device_remove", "pair_start", "pair_status", "pair_confirm", "pair_refuse",
            "pair_cancel", "pair_new_code", "sync", "sync_now", "sync_passphrase",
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
        return handlers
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
            let passed = try await devicesCheck(fake, device: pair.device)
            guard revision == fake.syntheticSessionRevision else {
                return try fake.failure("changed", "The vault changed.")
            }
            state.value.withLock { $0.pair?.set(.words) }
            fake.emit(topics: ["devices"])
            return passed ? nil : try fake.failure("cancelled", "The owner check stopped.")
        }
    }

    private func scanSyntheticCode(_ pair: FakeDevices.Pair, state: FakeDevicesStorage) {
        guard syntheticSessionRevision == pair.revision else { return }
        let scanned = state.value.withLock { state in
            guard state.pair?.id == pair.id, state.pair?.status.step == .code else { return false }
            state.pair?.set(.words)
            return true
        }
        if scanned { emit(topics: ["devices"]) }
    }

    private static func devicesCheck(_ fake: isolated FakeTransport, device: PairDevice) async throws -> Bool {
        var method = OwnerCheck.Method.touchID
        while !Task.isCancelled {
            let id = UUID().uuidString
            let (replies, reply) = AsyncStream<OwnerCheckOutcome>.makeStream()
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
                checkID: id, attempt: 0, question: nil, method: method, title: "Connect \(device.name)",
                reason: "Confirm the six safety words.", fresh: false, allowPassphrase: method == .touchID,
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
    let value = Mutex(FakeDevices())
}

private struct FakeDevices {
    struct Pair: Sendable {
        let id = UUID().uuidString
        let kind: PairKind
        let revision: UInt64
        let expiresAt = FakeDevices.now + 600
        var step: PairStep = .code

        var device: PairDevice { .init(name: kind == .iphone ? "iPhone 16" : "Apple Watch SE", kind: kind) }

        var status: PairStatus {
            let visible = step == .code || step == .words
            let step = visible && FakeDevices.now >= expiresAt ? .expired : step
            let words = step == .words || step == .confirming
                ? ["harbor", "violet", "tundra", "copper", "meadow", "signal"] : []
            return .init(step: step, words: words, device: step == .code ? nil : device, expiresAt: expiresAt, error: nil)
        }

        mutating func set(_ step: PairStep) { self.step = step }
    }

    static var now: UInt64 { UInt64(Date.now.timeIntervalSince1970) }

    var pair: Pair?
    var rows = [
        DeviceRow(id: "this", name: "MacBook Pro", kind: .mac, answers: "", state: .thisMac, lastSeen: nil, removable: false, parent: nil),
        DeviceRow(id: "q:fake:7", name: "iPhone 17 Pro", kind: .iphone,
                  answers: "Every answer, production and new credentials too.", state: .ready, lastSeen: now, removable: true, parent: nil),
        DeviceRow(id: "q:fake:8", name: "Apple Watch", kind: .watch,
                  answers: "Runs and access requests: Allow Once and Deny. Never deletes.", state: .ready, lastSeen: now, removable: true, parent: "q:fake:7"),
        DeviceRow(id: "q:fake:9", name: "iPhone 13 mini", kind: .iphone,
                  answers: "Every answer, production and new credentials too.", state: .offline, lastSeen: now - 259_200, removable: true, parent: nil),
    ]
    var needsPassphrase = true

    func current(_ request: DevicesRequest, revision: UInt64) -> Pair? {
        guard let pair, pair.id == request.pairing, pair.revision == revision else { return nil }
        return pair
    }

    mutating func respond(_ fake: isolated FakeTransport, _ request: DevicesRequest, data: Data) throws -> String {
        if request.op == "sync" { return try fake.success(syncRows(fake.session)) }
        guard fake.session.state == .unlocked else {
            return try fake.failure("locked", "Unlock the vault first.")
        }
        let revision = fake.syntheticSessionRevision
        switch request.op {
        case "devices":
            return try fake.success(DevicesSnapshot(devices: rows, canAdd: true, addNote: nil))
        case "device_remove":
            guard let index = rows.firstIndex(where: { $0.id == request.id && $0.removable }) else {
                return try fake.failure("changed", "The device is no longer in the list.")
            }
            let row = rows.remove(at: index)
            rows.removeAll { $0.parent == row.id && request.watches?.contains($0.id) == true }
        case "pair_start":
            guard let kind = request.kind else { return try fake.failure("invalid_input", "Select a device.") }
            return try start(kind, fake: fake)
        case "pair_status", "pair_new_code", "pair_cancel", "pair_confirm", "pair_refuse":
            guard let pair = current(request, revision: revision) else {
                return try fake.failure("changed", "The pairing session closed.")
            }
            switch request.op {
            case "pair_status": return try fake.success(pair.status)
            case "pair_new_code": return try start(pair.kind, fake: fake)
            case "pair_cancel": self.pair = nil
            case "pair_refuse": self.pair?.set(.refused)
            case "pair_confirm":
                self.pair?.set(.done)
                rows.append(DeviceRow(
                    id: "q:fake:\(pair.id)", name: pair.device.name, kind: pair.kind == .iphone ? .iphone : .watch,
                    answers: pair.kind == .iphone ? "Every answer, production and new credentials too." : "Runs and access requests: Allow Once and Deny. Never deletes.",
                    state: .ready, lastSeen: Self.now, removable: true, parent: nil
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

    private mutating func start(_ kind: PairKind, fake: isolated FakeTransport) throws -> String {
        let pair = Pair(kind: kind, revision: fake.syntheticSessionRevision)
        self.pair = pair
        fake.emit(topics: ["devices"])
        return try fake.success(PairStarted(pairing: pair.id, step: .code, expiresAt: pair.expiresAt))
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
