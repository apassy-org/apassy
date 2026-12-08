import Foundation
import Synchronization

extension FakeTransport {
    static let updatesHandlers: [String: Handler] = updatesFixture(.disabled)

    /// Use one independent fake state for each preview or test.
    public func useUpdatesFixture(_ phase: UpdateStatus.Phase, blocked: Bool = false) {
        for (name, handler) in Self.updatesFixture(phase, blocked: blocked) {
            register(op: name, handler: handler)
        }
    }

    private static func updatesFixture(_ phase: UpdateStatus.Phase, blocked: Bool = false) -> [String: Handler] {
        let state = Mutex(UpdateStatus(
            enabled: phase != .disabled, version: "0.5.23", build: "abcdef0", buildDate: 1_798_000_000,
            state: phase, autoCheck: true, autoInstall: true,
            lastCheck: 1_798_000_100, lastResult: phase == .idle ? "Apassy 0.5.23 is up to date." : nil,
            lastInstall: nil, offeredVersion: "0.5.24",
            blocked: blocked ? "This copy of Apassy has no Developer ID signature." : nil,
            received: 38_000_000, total: 110_000_000,
            showBanner: phase == .ready || phase == .image, canRestart: phase == .ready,
            retryDownload: phase == .error, error: phase == .error ? "Apassy could not download the update." : nil,
            changelogURL: URL(string: "https://apassy.wyderka.cc/changelog")!,
            downloadURL: URL(string: "https://apassy.wyderka.cc/#download")!
        ))
        let change: Handler = { fake, data in
            let request = try JSONDecoder().decode(UpdatesRequest.self, from: data)
            guard state.withLock({ $0.enabled }) else {
                return try fake.failure("unavailable", "Updates are available in the installed app.")
            }
            state.withLock {
                switch request.op {
                case "updates_set":
                    if let value = request.autoCheck { $0.autoCheck = value }
                    if let value = request.autoInstall { $0.autoInstall = value }
                case "updates_later": $0.showBanner = false
                case "updates_check":
                    $0.state = .checking
                    $0.error = nil
                case "updates_download":
                    $0.state = .downloading
                    $0.error = nil
                default: break
                }
            }
            fake.emit(topics: ["updates"])
            return try fake.success(EmptyResult())
        }
        return [
            "updates": { fake, _ in try fake.success(state.withLock { $0 }) },
            "updates_check": change, "updates_download": change, "updates_set": change,
            "updates_open": change, "updates_later": change,
            "updates_busy": { fake, data in
                let request = try JSONDecoder().decode(UpdatesRequest.self, from: data)
                return try fake.success(UpdatePermission(
                    canRestart: request.busy == false && state.withLock { $0.canRestart && $0.autoInstall }
                ))
            },
            "updates_restart": { fake, data in
                let request = try JSONDecoder().decode(UpdatesRequest.self, from: data)
                if request.step == "prepare" {
                    guard state.withLock({ $0.canRestart }) else {
                        return try fake.failure("unavailable", "No update is ready.")
                    }
                    return try fake.success(UpdateTicket(ticket: 1))
                }
                if request.step == "commit" {
                    fake.simulateAutoLock()
                    state.withLock {
                        $0.state = .restarting
                        $0.showBanner = false
                        $0.canRestart = false
                    }
                    fake.emit(topics: ["updates"])
                }
                return try fake.success(EmptyResult())
            },
        ]
    }
}
