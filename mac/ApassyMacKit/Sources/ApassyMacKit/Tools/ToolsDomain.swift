import Foundation
import Observation

public enum ToolsDomain {
    public static let readOperations: Set<String> = ["tools_activity"]
    public static let isAvailable = true
}

public struct ToolsSnapshot: Codable, Equatable, Sendable {
    public struct CLI: Codable, Equatable, Sendable {
        public let installed: Bool
        public let path: String?
        public let canInstall: Bool
        public let conflict: String?

        enum CodingKeys: String, CodingKey {
            case installed, path, conflict
            case canInstall = "can_install"
        }
    }

    public struct Browser: Codable, Equatable, Identifiable, Sendable {
        public enum State: String, Codable, Sendable {
            case missing, connected, conflict, unavailable
            case notConnected = "not_connected"
        }

        public let id: String
        public let name: String
        public let state: State
        public let path: String?
    }

    public struct Profile: Codable, Equatable, Identifiable, Sendable {
        public struct Identity: Codable, Hashable, Sendable {
            let bundleID: String
            let teamID: String
            let profileDir: String
            let debugging: String
            let unsafeSwitches: [String]

            enum CodingKeys: String, CodingKey {
                case bundleID = "bundle_id"
                case teamID = "team_id"
                case profileDir = "profile_dir"
                case debugging
                case unsafeSwitches = "unsafe_switches"
            }
        }

        public let identity: Identity
        public let description: String
        public var id: Identity { identity }
    }

    public let cli: CLI
    public let browserSetup: String?
    public let browsers: [Browser]
    public let storeURL: URL
    public let profiles: [Profile]
    public let profilesUnavailable: Bool

    enum CodingKeys: String, CodingKey {
        case cli, browsers, profiles
        case browserSetup = "browser_setup"
        case storeURL = "store_url"
        case profilesUnavailable = "profiles_unavailable"
    }
}

public struct ToolsActivity: Codable, Equatable, Sendable {
    public let cliSessions: Int
    public let cliProblem: String?
    public let lastRequestSeconds: UInt64?
    public let untrusted: ToolsSnapshot.Profile?
    public let canTrust: Bool

    enum CodingKeys: String, CodingKey {
        case cliSessions = "cli_sessions"
        case cliProblem = "cli_problem"
        case lastRequestSeconds = "last_request_seconds"
        case untrusted
        case canTrust = "can_trust"
    }
}

public struct ToolsAutoFill: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case on, off, unknown, absent }

    public let state: State
    public let settingsURL: URL

    enum CodingKeys: String, CodingKey {
        case state
        case settingsURL = "settings_url"
    }
}

struct ToolsRequest: Encodable, Sendable {
    let op: String
    var id: String?
    var identity: ToolsSnapshot.Profile.Identity?
}

extension MacCore {
    func toolsReply<Result: Decodable & Sendable>(_ request: ToolsRequest) async throws -> Result {
        let data = try JSONEncoder().encode(request)
        return try await settingsReply(CoreRequestBytes(Array(data) + [0]))
    }
}

@MainActor @Observable
public final class ToolsModel {
    public private(set) var snapshot: ToolsSnapshot?
    public private(set) var activity: ToolsActivity?
    public private(set) var autofill: ToolsAutoFill?
    public private(set) var failure: SettingsFailure?
    public private(set) var busy = false

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let events = CoreEventReload()
    @ObservationIgnored private var active = false

    public init(core: MacCore) { self.core = core }

    public func show() async {
        active = true
        await load()
    }

    public func hide() {
        active = false
        events.cancel()
    }

    public func receive(_ event: CoreEvent) {
        guard active, !Set(["tools", "session"]).isDisjoint(with: event.topics) else { return }
        events.schedule(event) { [weak self] _ in await self?.loadActivity() }
    }

    public func load() async {
        do {
            let result: ToolsSnapshot = try await core.toolsReply(.init(op: "tools"))
            guard !Task.isCancelled else { return }
            snapshot = result
        } catch {
            if !Task.isCancelled { record(error) }
        }
        await loadActivity()
    }

    public func loadActivity() async {
        do {
            let result: ToolsActivity = try await core.toolsReply(.init(op: "tools_activity"))
            if !Task.isCancelled { activity = result }
        } catch {
            if !Task.isCancelled { record(error) }
        }
    }

    public func loadAutoFill() async {
        do {
            let result: ToolsAutoFill = try await core.toolsReply(.init(op: "tools_autofill"))
            if !Task.isCancelled { autofill = result }
        } catch {
            if !Task.isCancelled { record(error) }
        }
    }

    public func installLinks() async { await change(.init(op: "tools_install_links")) }
    public func endSessions() async { await change(.init(op: "tools_end_sessions")) }

    public func setConnected(_ connected: Bool, browser: String) async {
        await change(.init(op: connected ? "tools_browser_connect" : "tools_browser_disconnect", id: browser))
    }

    public func remove(_ profile: ToolsSnapshot.Profile) async {
        await change(.init(op: "tools_remove_trust", identity: profile.identity))
    }

    private func change(_ request: ToolsRequest) async {
        guard !busy else { return }
        busy = true
        failure = nil
        defer { busy = false }
        do {
            let _: EmptyResult = try await core.toolsReply(request)
        } catch {
            record(error)
        }
        await load()
    }

    private func record(_ error: any Error) {
        failure = (error as? SettingsFailure)
            ?? SettingsFailure(code: "internal", message: "Apassy could not read or change Tools settings.")
    }
}
