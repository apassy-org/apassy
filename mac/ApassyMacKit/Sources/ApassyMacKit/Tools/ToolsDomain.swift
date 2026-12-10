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

    /// The Chromium manifest of an older Apassy that the snapshot removed.
    public struct OldChromium: Codable, Equatable, Sendable {
        public let text: String
        public let path: String
        public let error: String?
    }

    public let cli: CLI
    public let browserSetup: String?
    public let browsers: [Browser]
    public let storeURL: URL
    /// Apassy opens the store page in a browser only from the installed app.
    public var canOpenStore: Bool? = nil
    public var oldChromium: OldChromium? = nil
    public let profiles: [Profile]
    public let profilesUnavailable: Bool

    enum CodingKeys: String, CodingKey {
        case cli, browsers, profiles
        case browserSetup = "browser_setup"
        case storeURL = "store_url"
        case canOpenStore = "can_open_store"
        case oldChromium = "old_chromium"
        case profilesUnavailable = "profiles_unavailable"
    }

    /// Browsers that are on this Mac. egui hides the others too.
    public var presentBrowsers: [Browser] {
        browsers.filter { $0.state != .missing && $0.state != .unavailable }
    }
}

public struct ToolsActivity: Codable, Equatable, Sendable {
    public let cliSessions: Int
    public let cliProblem: String?
    public let lastRequestSeconds: UInt64?
    /// Why the browser service cannot take requests.
    public var browserProblem: String? = nil
    public let untrusted: ToolsSnapshot.Profile?
    public let canTrust: Bool

    enum CodingKeys: String, CodingKey {
        case cliSessions = "cli_sessions"
        case cliProblem = "cli_problem"
        case lastRequestSeconds = "last_request_seconds"
        case browserProblem = "browser_problem"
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

struct ToolsConnected: Codable, Sendable {
    let storeOpened: Bool

    enum CodingKeys: String, CodingKey { case storeOpened = "store_opened" }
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
    /// What the owner does next after a change, such as "Click Add to Chrome".
    public private(set) var message: String?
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
            failure = nil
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
        let name = snapshot?.browsers.first { $0.id == browser }?.name ?? "The browser"
        let store = snapshot?.storeURL.absoluteString ?? "the Chrome Web Store page of Apassy"
        if !connected {
            await change(.init(op: "tools_browser_disconnect", id: browser)) {
                "\(name) is disconnected. Remove the Apassy extension on its extensions page too."
            }
            return
        }
        await change(.init(op: "tools_browser_connect", id: browser)) { (reply: ToolsConnected) in
            reply.storeOpened
                ? "Click Add to Chrome on the page that opened in \(name)."
                : "Open \(store) in \(name) and click Add to Chrome."
        }
    }

    /// Open the extension page of the Chrome Web Store in `browser`.
    public func openStore(browser: String) async {
        let name = snapshot?.browsers.first { $0.id == browser }?.name ?? "the browser"
        await change(.init(op: "tools_browser_open_store", id: browser)) {
            "Click Add to Chrome on the page that opened in \(name)."
        }
    }

    public func remove(_ profile: ToolsSnapshot.Profile) async {
        await change(.init(op: "tools_remove_trust", identity: profile.identity))
    }

    private func change(_ request: ToolsRequest, done: (() -> String)? = nil) async {
        await change(request) { (_: EmptyResult) in done?() }
    }

    private func change<Reply: Decodable & Sendable>(
        _ request: ToolsRequest, done: (Reply) -> String?
    ) async {
        guard !busy else { return }
        busy = true
        failure = nil
        message = nil
        defer { busy = false }
        var failed: (any Error)?
        do {
            let reply: Reply = try await core.toolsReply(request)
            message = done(reply)
        } catch {
            failed = error
        }
        await load()
        if let failed { record(failed) }
    }

    private func record(_ error: any Error) {
        failure = (error as? SettingsFailure)
            ?? SettingsFailure(code: "internal", message: "Apassy could not read or change Tools settings.")
    }
}
