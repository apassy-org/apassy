import Foundation
import Observation

public enum UpdatesDomain {
    public static let readOperations: Set<String> = ["updates", "updates_busy"]
    public static let isAvailable = true
    public static let startForInstalledApp = {
        #if DEBUG
        false
        #else
        true
        #endif
    }()
}

public struct UpdateStatus: Codable, Equatable, Sendable {
    public enum Phase: String, Codable, CaseIterable, Sendable {
        case disabled, idle, checking, available, downloading, verifying, ready, image, restarting, error
        case requiresMacos = "requires_macos"
    }

    public struct InstallReport: Codable, Equatable, Sendable {
        public let at: TimeInterval
        public let ok: Bool
        public let message: String
    }

    public var enabled: Bool
    public let version: String
    public let build: String?
    public let buildDate: TimeInterval?
    public var state: Phase
    public var autoCheck: Bool
    public var autoInstall: Bool
    public let lastCheck: TimeInterval?
    public let lastResult: String?
    public let lastInstall: InstallReport?
    public var showInstallReport: Bool
    public var restartProblem: String?
    public var showRestartProblem: Bool
    public let minimumMacos: String?
    public var offeredVersion: String?
    public let blocked: String?
    public let received: UInt64?
    public let total: UInt64?
    public var showBanner: Bool
    public var canRestart: Bool
    public var retryDownload: Bool
    public var error: String?
    public let changelogURL: URL
    public let downloadURL: URL

    enum CodingKeys: String, CodingKey {
        case enabled, version, build, state, blocked, received, total, error
        case buildDate = "build_date"
        case autoCheck = "auto_check"
        case autoInstall = "auto_install"
        case lastCheck = "last_check"
        case lastResult = "last_result"
        case lastInstall = "last_install"
        case showInstallReport = "show_install_report"
        case restartProblem = "restart_problem"
        case showRestartProblem = "show_restart_problem"
        case minimumMacos = "minimum_macos"
        case offeredVersion = "offered_version"
        case showBanner = "show_banner"
        case canRestart = "can_restart"
        case retryDownload = "retry_download"
        case changelogURL = "changelog_url"
        case downloadURL = "download_url"
    }

    public var inProgress: Bool {
        [.checking, .downloading, .verifying, .restarting].contains(state)
    }
}

struct UpdatesRequest: Codable, Sendable {
    let op: String
    var autoCheck: Bool?
    var autoInstall: Bool?
    var busy: Bool?
    var step: String?
    var automatic: Bool?
    var ticket: UInt64?

    enum CodingKeys: String, CodingKey {
        case op, busy, step, automatic, ticket
        case autoCheck = "auto_check"
        case autoInstall = "auto_install"
    }
}

struct UpdatePermission: Codable, Sendable {
    let canRestart: Bool
    enum CodingKeys: String, CodingKey { case canRestart = "can_restart" }
}

struct UpdateTicket: Codable, Sendable {
    let ticket: UInt64
}

extension MacCore {
    public func updates() async throws -> UpdateStatus {
        try await send(UpdatesRequest(op: "updates"))
    }

    func reportUpdateBusy(_ busy: Bool?) async throws -> Bool {
        let reply: UpdatePermission = try await send(UpdatesRequest(op: "updates_busy", busy: busy))
        return reply.canRestart
    }

    func prepareUpdate(automatic: Bool) async throws -> UInt64 {
        let reply: UpdateTicket = try await send(
            UpdatesRequest(op: "updates_restart", step: "prepare", automatic: automatic)
        )
        return reply.ticket
    }

    func finishUpdate(_ ticket: UInt64, commit: Bool) async throws {
        let _: EmptyResult = try await send(
            UpdatesRequest(op: "updates_restart", step: commit ? "commit" : "cancel", ticket: ticket)
        )
    }

    func changeUpdates(_ request: UpdatesRequest) async throws {
        let _: EmptyResult = try await send(request)
    }
}

/// Native work that a manual restart would end. The first one present gives the sentence.
public struct RestartBlockers: Equatable, Sendable {
    public var sheet: Bool
    public var request: Bool
    public var edit: Bool
    /// Typed text in the passphrase field of a locked vault. It is not an edit.
    public var passphrase: Bool

    public init(sheet: Bool = false, request: Bool = false, edit: Bool = false, passphrase: Bool = false) {
        self.sheet = sheet
        self.request = request
        self.edit = edit
        self.passphrase = passphrase
    }

    public var reason: String? {
        if sheet { return "Close the open sheet first. Then restart." }
        if request { return "Close the open request first. Then restart." }
        if edit { return "Save or close the open edit first. Then restart." }
        if passphrase { return "Clear the passphrase field first. Then restart." }
        return nil
    }
}

/// A window that has a typed edit, as the restart check sees it.
public struct EditedWindow: Equatable, Sendable {
    public var number: Int
    public var visible: Bool
    /// The window or the window of its sheet parent is in the Dock.
    public var minimized: Bool

    public init(number: Int, visible: Bool, minimized: Bool = false) {
        self.number = number
        self.visible = visible
        self.minimized = minimized
    }

    /// The edit flags that still count. A window that can still show its text keeps its flag: a visible or
    /// minimized window, or every window while Apassy is hidden. A closed sheet can stay in the window list
    /// but is no longer visible, so its flag goes.
    public static func kept(_ edited: Set<Int>, windows: [EditedWindow], appHidden: Bool) -> Set<Int> {
        let open = windows.filter { appHidden || $0.visible || $0.minimized }.map(\.number)
        return edited.intersection(open)
    }
}

@MainActor @Observable
public final class UpdatesModel {
    public private(set) var status: UpdateStatus?
    public private(set) var failure: String?
    public private(set) var working = false

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let quit: @MainActor () -> Void
    @ObservationIgnored private let restartBlock: @MainActor () -> String?
    @ObservationIgnored private let holdInput: @MainActor (Bool) -> Void
    @ObservationIgnored private var reloadTask: Task<Void, Never>?
    @ObservationIgnored private var read = 0
    @ObservationIgnored private var askedToQuit = false
    /// The sentence of a refused manual restart, while it is the shown failure.
    @ObservationIgnored private var blockedReason: String?

    public init(
        core: MacCore,
        quit: @escaping @MainActor () -> Void = { requestQuit() },
        restartBlock: @escaping @MainActor () -> String? = { nil },
        holdInput: @escaping @MainActor (Bool) -> Void = { _ in }
    ) {
        self.core = core
        self.quit = quit
        self.restartBlock = restartBlock
        self.holdInput = holdInput
    }

    public func receive(_ event: CoreEvent) {
        guard event.topics.contains("updates") else { return }
        reloadTask?.cancel()
        reloadTask = Task { [weak self] in await self?.load() }
    }

    public func stop() {
        read += 1
        reloadTask?.cancel()
        reloadTask = nil
    }

    public func load() async {
        read += 1
        let current = read
        do {
            let status = try await core.updates()
            guard current == read, !Task.isCancelled else { return }
            self.status = status
            if status.state == .restarting, !askedToQuit {
                askedToQuit = true
                quit()
            } else if status.state != .restarting {
                askedToQuit = false
            }
        } catch {
            if current == read, !Task.isCancelled, status == nil {
                failure = message(for: error)
            }
        }
    }

    public func check() async { await change(UpdatesRequest(op: "updates_check")) }
    public func download() async { await change(UpdatesRequest(op: "updates_download")) }
    public func open() async { await change(UpdatesRequest(op: "updates_open")) }
    public func later() async { await change(UpdatesRequest(op: "updates_later")) }

    public func set(autoCheck: Bool? = nil, autoInstall: Bool? = nil) async {
        await change(UpdatesRequest(op: "updates_set", autoCheck: autoCheck, autoInstall: autoInstall))
    }

    public func retry() async {
        failure = nil
        if status == nil { await load() }
        else if status?.retryDownload == true { await download() }
        else { await check() }
    }

    public func restart() async {
        await restart(automatic: false, sampleBusy: { nil }, holdInput: { holdInput($0) })
    }

    /// The caller samples on the main actor again after Rust verifies the staged app.
    /// Hold native input only for the final commit, after a fresh clear report.
    public func considerAutomaticRestart(
        sampleBusy: @MainActor () -> Bool?, holdInput: @MainActor (Bool) -> Void
    ) async {
        guard !working, !askedToQuit, let status, status.state == .ready,
              status.autoInstall, status.canRestart, status.restartProblem == nil else { return }
        await restart(automatic: true, sampleBusy: sampleBusy, holdInput: holdInput)
    }

    private func restart(
        automatic: Bool, sampleBusy: @MainActor () -> Bool?, holdInput: @MainActor (Bool) -> Void
    ) async {
        guard !working, !askedToQuit else { return }
        working = true
        failure = nil
        defer { working = false }
        if let reason = restartBlock() {
            if !automatic { refuse(reason) }
            return
        }
        do {
            if automatic {
                let allowed = try await core.reportUpdateBusy(sampleBusy())
                guard allowed, sampleBusy() == false else { return }
            }
            let ticket = try await core.prepareUpdate(automatic: automatic)
            let busy = sampleBusy()
            if automatic, busy != false {
                _ = try? await core.reportUpdateBusy(busy)
                try await core.finishUpdate(ticket, commit: false)
                return
            }
            holdInput(true)
            defer { holdInput(false) }
            do {
                if automatic {
                    let allowed = try await core.reportUpdateBusy(false)
                    guard allowed else {
                        try await core.finishUpdate(ticket, commit: false)
                        return
                    }
                }
                if let reason = restartBlock() {
                    try await core.finishUpdate(ticket, commit: false)
                    if !automatic { refuse(reason) }
                    return
                }
                try await core.finishUpdate(ticket, commit: true)
                await load()
            } catch {
                try? await core.finishUpdate(ticket, commit: false)
                throw error
            }
        } catch {
            await load()
            if !Task.isCancelled, !automatic, status?.restartProblem == nil {
                failure = message(for: error)
            }
        }
    }

    /// A refused manual restart keeps its sentence only while its block remains.
    public func refreshRestartBlock() {
        guard let reason = blockedReason else { return }
        guard failure == reason else {
            blockedReason = nil
            return
        }
        if restartBlock() == nil {
            blockedReason = nil
            failure = nil
        }
    }

    private func refuse(_ reason: String) {
        failure = reason
        blockedReason = reason
    }

    private func change(_ request: UpdatesRequest) async {
        guard !working else { return }
        working = true
        failure = nil
        defer { working = false }
        do {
            try await core.changeUpdates(request)
        } catch {
            if !Task.isCancelled { failure = message(for: error) }
        }
        await load()
    }

    private func message(for error: any Error) -> String {
        (error as? CoreError)?.userMessage ?? "Apassy could not complete the update operation."
    }
}
