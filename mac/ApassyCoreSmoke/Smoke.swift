import ApassyMacKit
import Foundation

@main
struct Smoke {
    enum Failure: Error {
        case wrongSession(Session.State)
        case missingEvent(Session.State)
        case vaultNotEmpty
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
        try await exerciseCore(in: directory)
        print("FFI smoke test passed. The core created, locked, and unlocked a vault, and returned an empty list.")
    }

    @MainActor
    private static func exerciseCore(in directory: URL) async throws {
        let core = MacCore(transport: try FFITransport(dataDirectory: directory))
        let model = SessionModel(core: core)
        model.startEventReader()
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
