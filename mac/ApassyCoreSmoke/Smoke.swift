import ApassyMacKit
import Foundation

@main
struct Smoke {
    enum Failure: Error {
        case wrongSession(Session.State)
        case missingEvent(Session.State)
        case vaultNotEmpty
        case pairingDidNotAsk
        case sessionWaitedForOwnerCheck
        case pairingCancellationDidNotReportBusy
    }

    private struct PairStart: Encodable, Sendable {
        let op = "pair_start"
        let kind = "iphone"
    }

    private struct PairReply: Decodable, Sendable {}

    private struct PairCancel: Encodable, Sendable {
        let op = "pair_cancel"
        let pairing = "p-1"
    }

    @MainActor
    static func main() async throws {
        // Unix socket paths have a 104-byte limit on macOS.
        let directory = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appending(path: "apassy-smoke-\(UUID())", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: directory) }
        do {
            // A single pairing request fills the work queue during the owner check.
            let transport = try FFITransport(configuration: .directory(directory), workers: 1)
            defer { transport.close() }
            try await exerciseCore(MacCore(transport: transport))
        }
        print("FFI smoke test passed. Session reads and pairing cancellation complete while the work queue is full.")
    }

    @MainActor
    private static func exerciseCore(_ core: MacCore) async throws {
        let model = SessionModel(core: core)
        let reader = model.startEventReader()
        let result: Result<Void, any Error>
        do {
            try await exerciseVault(core: core, model: model)
            result = .success(())
        } catch {
            result = .failure(error)
        }
        reader.cancel()
        await reader.value
        try result.get()
    }

    @MainActor
    private static func exerciseVault(core: MacCore, model: SessionModel) async throws {
        await model.load()
        guard model.session?.state == .noVault else { throw Failure.wrongSession(.noVault) }

        let sample = "test \"passphrase\" \\ æ\n"
        let created = try await core.vaultCreate(name: "Smoke", passphrase: VaultPassphrase(sample), touchID: false)
        guard created.state == .unlocked else { throw Failure.wrongSession(.unlocked) }
        try await waitForEvent(.unlocked, in: model)

        let locked = try await core.lock()
        guard locked.state == .locked else { throw Failure.wrongSession(.locked) }
        try await waitForEvent(.locked, in: model)

        let unlocked = try await core.unlock(passphrase: VaultPassphrase(sample))
        guard unlocked.state == .unlocked else { throw Failure.wrongSession(.unlocked) }
        try await waitForEvent(.unlocked, in: model)

        guard try await core.items().isEmpty else { throw Failure.vaultNotEmpty }
        try await exerciseConcurrentCall(core)
    }

    @MainActor
    private static func exerciseConcurrentCall(_ core: MacCore) async throws {
        let checks = core.ownerChecks
        let pairing = Task { () -> PairReply in try await core.send(PairStart()) }
        let check = try await withThrowingTaskGroup(of: OwnerCheck.self) { group in
            group.addTask {
                for await json in checks {
                    if case .check(let check) = try JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) {
                        return check
                    }
                }
                throw Failure.pairingDidNotAsk
            }
            group.addTask {
                try await Task.sleep(for: .seconds(5))
                throw Failure.pairingDidNotAsk
            }
            defer { group.cancelAll() }
            guard let check = try await group.next() else { throw Failure.pairingDidNotAsk }
            return check
        }
        let watchdog = Task {
            do { try await Task.sleep(for: .seconds(2)) }
            catch { return false }
            try await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
            return true
        }
        let session = try? await core.session()
        let cancel: Result<PairReply, any Error>
        do {
            cancel = .success(try await core.send(PairCancel()))
        } catch {
            cancel = .failure(error)
        }
        watchdog.cancel()
        if try await watchdog.value { throw Failure.sessionWaitedForOwnerCheck }
        try await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
        do {
            _ = try await pairing.value
            throw Failure.pairingDidNotAsk
        } catch CoreError.cancelled {}
        let state = session?.state ?? .unknown
        guard state == .unlocked else { throw Failure.wrongSession(state) }
        guard case .failure(let error) = cancel, (error as? CoreError) == .busy else {
            throw Failure.pairingCancellationDidNotReportBusy
        }
    }

    @MainActor
    private static func waitForEvent(_ state: Session.State, in model: SessionModel) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while model.session?.state != state {
            guard ContinuousClock.now < deadline else { throw Failure.missingEvent(state) }
            try await Task.sleep(for: .milliseconds(20))
        }
    }
}
