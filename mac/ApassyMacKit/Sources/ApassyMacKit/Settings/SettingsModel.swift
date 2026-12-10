import Foundation
import Observation

@MainActor @Observable
public final class SettingsModel: OwnerCheckHandling {
    public enum Action: Equatable, Sendable {
        case lockAfter, askTouchID, touchID, changePassphrase, bouncer, modelInstall, backup, restore, notifications, trustBrowser

        var needsOwnerCheck: Bool { self == .askTouchID || self == .backup || self == .trustBrowser }
    }

    public enum NotificationAction: String, Sendable {
        case allow, open, refresh
    }

    public private(set) var snapshot: SettingsSnapshot?
    public private(set) var action: Action?
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var failure: SettingsFailure?
    public private(set) var message: String?
    public private(set) var isSending = false

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var checkReader: Task<Void, Never>?
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var waitingForMetrics = false
    @ObservationIgnored private var sessionReloadAfterAction = false
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var visible = false
    @ObservationIgnored private var read = 0

    public init(core: MacCore) {
        self.core = core
    }

    public func start() {
        guard checkReader == nil else { return }
        checkReader = Task { [weak self, checks = core.ownerChecks] in
            for await json in checks {
                guard let self, !Task.isCancelled else { return }
                if let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) {
                    await self.handle(event)
                }
            }
        }
    }

    public func stop() {
        visible = false
        read += 1
        cancelEventReload()
        checkReader?.cancel()
        checkReader = nil
        clearCheck()
    }

    public func show() async {
        start()
        visible = true
        let _: EmptyResult? = try? await core.settingsReply(SettingsRequest(op: "settings_visibility", visible: true))
        if visible { await load() }
    }

    public func hide() async {
        visible = false
        read += 1
        cancelEventReload()
        await cancel(checkID: ownerCheck?.checkID)
        if !visible {
            let _: EmptyResult? = try? await core.settingsReply(SettingsRequest(op: "settings_visibility", visible: false))
        }
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        let sessionChanged = event.topics.contains("session")
        if sessionChanged {
            read += 1
            snapshot = nil
            if action != nil { sessionReloadAfterAction = true }
        }
        let topics: Set<String> = ["session", "settings", "history", "questions"]
        guard visible, action == nil, !topics.isDisjoint(with: event.topics) else { return nil }
        // Restart the debounce, or cut it short for a Settings or session event.
        // An active read completes and the helper combines any pending topics.
        if waitingForMetrics { cancelEventReload() }
        return eventReload.schedule(event) { [weak self] pending in
            await self?.reload(pending)
        }
    }

    private func reload(_ event: CoreEvent) async {
        if !event.topics.contains("settings"), !event.topics.contains("session") {
            waitingForMetrics = true
            do { try await Task.sleep(for: .milliseconds(150)) }
            catch { return }
            waitingForMetrics = false
        }
        await load()
    }

    private func cancelEventReload() {
        eventReload.cancel()
        waitingForMetrics = false
    }

    public func load() async {
        read += 1
        let ticket = read
        do {
            let result: SettingsSnapshot = try await core.settingsReply(SettingsRequest(op: "settings"))
            if ticket == read, !Task.isCancelled { snapshot = result }
        } catch {
            if ticket == read, !Task.isCancelled { record(error) }
        }
    }

    public func clearFeedback() {
        failure = nil
        message = nil
    }

    public func setLockAfter(_ value: String) async {
        await run(.lockAfter) {
            let _: EmptyResult = try await core.settingsReply(SettingsRequest(op: "set_lock_after", value: value))
        }
    }

    public func setAskTouchID(_ value: String) async {
        guard let old = snapshot?.security.askTouchID.value, old != value else { return }
        await run(.askTouchID) {
            let _: SettingsValue = try await core.settingsReply(SettingsRequest(op: "set_ask_touch_id", value: value, old: old))
        }
    }

    @discardableResult
    public func setTouchID(_ on: Bool, passphrase: VaultPassphrase? = nil) async -> Bool {
        await run(.touchID) {
            let _: EmptyResult = try await core.settingsReply(
                SettingsRequest(op: on ? "touch_id_unlock_on" : "touch_id_unlock_off"), passphrase: passphrase
            )
        }
    }

    public func changePassphrase(_ input: SettingsPassphrases) async -> Bool {
        await run(.changePassphrase) {
            let _: EmptyResult = try await core.settingsReply(input.request)
            message = "The passphrase changed."
        }
    }

    public func setBouncer(_ on: Bool) async {
        await run(.bouncer) {
            let _: EmptyResult = try await core.settingsReply(SettingsRequest(op: on ? "bouncer_start" : "bouncer_stop"))
        }
    }

    public func modelInstallInfo() async -> ModelInstallInfo? {
        do {
            return try await core.settingsReply(SettingsRequest(op: "bouncer_install_info"))
        } catch {
            if !Task.isCancelled { record(error) }
            return nil
        }
    }

    public func setModelInstall(cancel: Bool = false) async {
        if cancel { return await cancelModelInstall() }
        _ = await run(.modelInstall) {
            let _: EmptyResult = try await core.settingsReply(SettingsRequest(op: "bouncer_install"))
        }
    }

    /// Cancel only asks the install to stop. It does not wait for another action, such
    /// as a backup or a restore.
    public func cancelModelInstall() async {
        do {
            let _: EmptyResult = try await core.settingsReply(SettingsRequest(op: "bouncer_cancel_install"))
        } catch {
            record(error)
        }
        if visible, action == nil { await load() }
    }

    public func trustBrowser(_ profile: ToolsSnapshot.Profile) async {
        _ = await run(.trustBrowser) {
            let _: EmptyResult = try await core.toolsReply(.init(op: "tools_trust", identity: profile.identity))
        }
    }

    public func backup(path: String) async -> Bool {
        await run(.backup) {
            let result: SettingsBackup = try await core.settingsReply(SettingsRequest(op: "backup", path: path))
            guard result.locked else {
                throw SettingsFailure(code: "internal", message: "Apassy could not confirm the backup.")
            }
            message = "Apassy saved the backup and locked the vault."
        }
    }

    public func restore(path: String, name: String, passphrase: VaultPassphrase) async -> Bool {
        await run(.restore) {
            let result: RestoredVault = try await core.settingsReply(
                SettingsRequest(op: "restore", backup: path, name: name), passphrase: passphrase
            )
            guard result.state == .locked else {
                throw SettingsFailure(code: "internal", message: "Apassy could not confirm the restore.")
            }
            message = "Apassy restored and locked the vault."
        }
    }

    public func notifications(_ action: NotificationAction) async {
        await run(.notifications) {
            let _: EmptyResult = try await core.settingsReply(SettingsRequest(op: "settings_notify", action: action.rawValue))
        }
    }

    @discardableResult
    private func run(_ action: Action, _ operation: () async throws -> Void) async -> Bool {
        guard self.action == nil else { return false }
        self.action = action
        cancelEventReload()
        clearFeedback()
        read += 1
        var succeeded = false
        do {
            try await operation()
            succeeded = true
        } catch {
            record(error)
        }
        clearCheck()
        sessionReloadAfterAction = false
        if visible { await load() }
        self.action = nil
        if sessionReloadAfterAction {
            sessionReloadAfterAction = false
            receive(CoreEvent(topics: ["session"]))
        }
        return succeeded
    }

    private func record(_ error: any Error) {
        if let failure = error as? SettingsFailure {
            if failure.code != "cancelled" { self.failure = failure }
        } else if (error as? CoreError) != .cancelled {
            failure = SettingsFailure(code: "internal", message: "Apassy could not complete the Settings request.")
        }
    }

    private func handle(_ event: OwnerCheckEvent) async {
        switch event {
        case .check(let check) where check.subject == "settings":
            guard visible, action?.needsOwnerCheck == true else {
                try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
                return
            }
            clearCheck()
            ownerCheck = check
        case .cancel(let id) where ownerCheck?.checkID == id:
            clearCheck()
        default:
            break
        }
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if touchLease !== lease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard let checkID else { return }
        await finish(checkID, outcome: .cancelled)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id else { return }
        clearCheck()
        isSending = true
        defer { isSending = false }
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
        } catch {
            record(error)
        }
    }

    private func clearCheck() {
        ownerCheck = nil
        touchLease?.invalidate()
        touchLease = nil
    }
}
