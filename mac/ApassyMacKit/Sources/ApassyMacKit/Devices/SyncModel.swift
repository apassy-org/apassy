import Foundation
import Observation

@MainActor @Observable
public final class SyncModel {
    public enum Action: Equatable {
        case now, retry, passphrase, review, replace, again, finish, off, choosePlace, account
    }

    public enum Place: Equatable, Sendable {
        case known(String), folder(String)
    }

    public private(set) var options: SyncOptions?
    public private(set) var vault: String?
    public private(set) var choice: SyncChoice?
    public private(set) var flow: SyncFlow?
    public private(set) var conflicts = ConflictReview([])
    public private(set) var failure: DevicesFailure?
    public private(set) var busy = false
    public private(set) var cancelling = false
    public private(set) var sessionRevision = 0
    public private(set) var offCheck: SyncFlow?
    public let owner: DeviceFlowCheck

    public var selectedPlace: String? { options?.current }

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var reloadTask: Task<Void, Never>?
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var attempt: UInt64?
    @ObservationIgnored private var pendingCheck: OwnerCheck?
    @ObservationIgnored private var snapshotRead = 0
    @ObservationIgnored private var expectsCheck = false
    @ObservationIgnored private var operation: String?
    @ObservationIgnored private var controlsVisible = false

    public init(core: MacCore) {
        self.core = core
        owner = DeviceFlowCheck(core: core)
    }

    func receive(_ event: CoreEvent) {
        let sessionChanged = event.topics.contains("session")
        guard sessionChanged || event.topics.contains("sync") || event.topics.contains("items") else { return }
        if sessionChanged {
            prepareToLock()
        }
        reloadTask?.cancel()
        reloadTask = Task { [weak self] in await self?.reload() }
    }

    func receiveCheck(_ event: OwnerCheckEvent) async {
        switch event {
        case .check(let check) where controlsVisible && expectsCheck && !cancelling:
            if let attempt {
                await owner.receive(event, accepts: check.attempt == attempt)
            } else {
                if let pendingCheck { await owner.receive(.check(pendingCheck), accepts: false) }
                pendingCheck = check
            }
        case .cancel(let id):
            if pendingCheck?.checkID == id { pendingCheck = nil }
            await owner.receive(event, accepts: false)
        default:
            await owner.receive(event, accepts: false)
        }
    }

    func prepareToLock() {
        sessionRevision += 1
        conflicts = ConflictReview([])
        hideControls(keepVisible: controlsVisible)
    }

    public func showControls() async {
        controlsVisible = true
        await reload()
    }

    public func hideControls() { hideControls(keepVisible: false) }

    private func hideControls(keepVisible: Bool) {
        controlsVisible = keepVisible
        generation += 1
        reloadTask?.cancel()
        options = nil
        vault = nil
        choice = nil
        resetAction()
    }

    public func closeSheet() {
        if busy {
            Task { await cancel() }
        } else {
            resetAction()
        }
    }

    public func cancel() async {
        guard busy, !cancelling else { return }
        cancelling = true
        stopOwnerChecks()
        if let attempt { await cancelAttempt(attempt); await refreshFlow() }
    }

    private func cancelAttempt(_ attempt: UInt64) async {
        let _: EmptyResult? = try? await core.devicesReply(.init(op: "sync_cancel", attempt: attempt))
    }

    private func stopOwnerChecks() {
        expectsCheck = false
        owner.end()
        if let pendingCheck {
            self.pendingCheck = nil
            Task { await owner.receive(.check(pendingCheck), accepts: false) }
        }
    }

    private func resetAction() {
        if let attempt { Task { await cancelAttempt(attempt) } }
        attempt = nil
        operation = nil
        offCheck = nil
        flow = nil
        failure = nil
        busy = false
        cancelling = false
        stopOwnerChecks()
    }

    public func clearFailure() { failure = nil }

    /// The device list check offers Try Again only after this time (spec 2b: "> 10 min").
    public static let deviceCheckPatience: UInt64 = 600

    public func action(for row: VaultSyncRow, now: Date = .now) -> Action? {
        guard row.id == vault else { return nil }
        switch choice?.kind {
        case "departed", "refused": return safeReviewOptions.isEmpty ? nil : .review
        case "damaged": return choice?.options.contains("replace") == true ? .replace : nil
        case "deleted": return choice?.options.contains("again") == true ? .again : nil
        case "move": return choice?.options.contains("finish") == true ? .finish : nil
        default: break
        }
        return switch row.status {
        case .upToDate: row.canSyncNow ? .now : nil
        case .offline: row.canSyncNow ? .now : nil
        case .problem: row.canSyncNow ? .now : nil
        case .folderUnavailable: .retry
        case .checkingDevices:
            row.since.map { UInt64(max(0, now.timeIntervalSince1970)) >= $0 + Self.deviceCheckPatience } ?? true
                ? .retry : nil
        case .needsPassphrase: .passphrase
        case .signedOut, .pastDue, .readOnly, .suspended: .account
        case .hostedEnded: .choosePlace
        case .removed: .off
        default: nil
        }
    }

    public var safeReviewOptions: [String] {
        choice?.options.filter { $0 == "merge" || $0 == "replace" } ?? []
    }

    public func turnOn(_ place: Place) async {
        guard let vault, let options, options.canChange, !options.shared else { return }
        switch place {
        case .known(let id):
            guard selectedPlace != id, options.places.contains(where: { $0.id == id && $0.available }) else { return }
            await start(.init(op: "sync_on", vault: vault, place: id))
        case .folder(let path):
            await start(.init(op: "sync_on", vault: vault, folder: path))
        }
    }

    /// A change from a folder to Apassy Connect: the core changes the place only after Connect
    /// confirms a backup of what it just sent.
    public func waitsForBackup(_ place: Place, from row: VaultSyncRow) -> Bool {
        guard row.kind == .folder, case .known(let id) = place else { return false }
        return options?.places.first { $0.id == id }?.kind == "connect"
    }

    /// Rust sends `can_change: false` for a shared vault, but it allows `sync_off_check` and
    /// `sync_off` without deletion for it. Other places stay closed for a shared vault.
    public var canTurnOff: Bool {
        guard let options else { return false }
        return options.canChange || options.shared
    }

    /// The owner chose Off: an old failure (for example of a turn-on) must not stand in for the check.
    public func prepareTurnOff() {
        guard !busy else { return }
        failure = nil
        offCheck = nil
    }

    public func checkTurnOff() async {
        guard let vault, canTurnOff else { return }
        offCheck = nil
        await start(.init(op: "sync_off_check", vault: vault))
    }

    public var canDeleteCopy: Bool {
        offCheck?.lastDevice == true && offCheck?.canDelete == true && options?.shared == false
    }

    public func turnOff(delete: Bool) async {
        guard let vault, let offCheck, offCheck.vault == vault, !delete || canDeleteCopy else { return }
        await start(.init(op: "sync_off", vault: vault, attempt: offCheck.attempt, delete_copy: delete), ownerCheck: delete)
    }

    public enum Review: Equatable {
        /// The copy that the owner reviews is still the one that Rust offers.
        case current(SyncChoice)
        /// Rust offers another copy or other options now. The owner must look again.
        case changed(SyncChoice)
        /// Nothing waits for a decision any more.
        case gone
    }

    public func review(of reviewed: SyncChoice) -> Review {
        guard let choice else { return .gone }
        return choice == reviewed ? .current(choice) : .changed(choice)
    }

    public func resolve(_ option: String, choice: SyncChoice) async {
        guard let vault, choice.options.contains(option) else { return }
        guard self.choice == choice else {
            failure = .init(code: "changed", message: "The copy changed. Review it again.")
            return
        }
        // Rust asks the owner for each resolution that needs it (departed, refused,
        // undo of a move). The check is accepted only for this attempt.
        await start(.init(op: "sync_resolve", vault: vault, token: choice.token, option: option), ownerCheck: true)
    }

    public func retry() async {
        guard let vault else { return }
        failure = nil
        do {
            let _: EmptyResult = try await core.devicesReply(.init(op: "sync_retry", vault: vault))
        } catch {
            if self.vault == vault { failure = .from(error) }
        }
        await reload()
    }

    public func reload() async {
        let revision = generation
        snapshotRead += 1
        let read = snapshotRead
        let result: SyncConflicts? = try? await core.devicesReply(.init(op: "sync_conflicts"))
        guard generation == revision, snapshotRead == read, !Task.isCancelled else { return }
        if let result {
            let review = ConflictReview(result.copies)
            if conflicts != review { conflicts = review }
        }
        guard controlsVisible else { return }

        let snapshot: VaultSyncSnapshot? = try? await core.devicesReply(.init(op: "sync"))
        let session = try? await core.session()
        guard controlsVisible, generation == revision, snapshotRead == read, !Task.isCancelled else { return }
        // Only the core's ID marks the open vault: names can repeat. Without it no row is current.
        let currentID = snapshot?.current
        guard session?.state == .unlocked, let currentID else {
            options = nil
            vault = nil
            choice = nil
            return
        }
        let next: SyncOptions? = try? await core.devicesReply(.init(op: "sync_options", vault: currentID))
        let nextChoice: SyncChoice? = try? await core.devicesSnapshot(.init(op: "sync_choice", vault: currentID))
        guard controlsVisible, generation == revision, snapshotRead == read, !Task.isCancelled else { return }
        if next != nil, vault == nil || vault == currentID {
            vault = currentID
            options = next
            choice = nextChoice
        } else {
            vault = nil
            options = nil
            choice = nil
        }
        await refreshFlow()
    }

    private func start(_ request: DevicesRequest, ownerCheck: Bool = false) async {
        guard !busy, controlsVisible else { return }
        failure = nil
        flow = nil
        busy = true
        cancelling = false
        expectsCheck = ownerCheck
        operation = request.op
        let revision = generation
        do {
            let reply: AccountSyncAttempt = try await core.devicesReply(request)
            guard generation == revision, operation == request.op, busy else {
                await cancelAttempt(reply.attempt)
                return
            }
            attempt = reply.attempt
            if cancelling { await cancelAttempt(reply.attempt) }
            if let pendingCheck {
                self.pendingCheck = nil
                await receiveCheck(.check(pendingCheck))
            }
            await refreshFlow()
        } catch {
            guard generation == revision, operation == request.op, busy else { return }
            failure = .from(error)
            busy = false
            cancelling = false
            stopOwnerChecks()
        }
    }

    private func refreshFlow() async {
        guard let attempt else { return }
        let revision = generation
        do {
            let value: SyncFlow? = try await core.devicesSnapshot(.init(op: "sync_flow"))
            guard generation == revision, !Task.isCancelled, self.attempt == attempt,
                  let value, value.attempt == attempt, value.vault == vault else { return }
            flow = value
            switch value.step {
            case "done", "failed":
                self.attempt = nil
                busy = false
                cancelling = false
                stopOwnerChecks()
                if value.step == "failed" {
                    failure = .init(code: value.error?.code ?? "internal",
                                    message: value.error?.text ?? "Apassy could not change sync.")
                } else if operation == "sync_off_check" {
                    offCheck = value
                } else {
                    offCheck = nil
                    await reload()
                }
            default: break
            }
        } catch {
            // An event can arrive before the operation returns. The next event
            // or the initial read after the operation returns updates the flow.
        }
    }
}

public struct ConflictReview: Equatable, Sendable {
    public struct Row: Identifiable, Equatable, Sendable {
        public let id: Int64
        public let name: String
        public let originalName: String?
        public let isCopy: Bool
    }

    public let count: Int
    public let rows: [Row]
    public let copies: [Int64: Row]

    public init(_ conflicts: [SyncConflict]) {
        var copies: [Int64: Row] = [:]
        for conflict in conflicts {
            guard let id = Int64(exactly: conflict.id) else { continue }
            copies[id] = Row(id: id, name: conflict.name, originalName: conflict.original?.name, isCopy: true)
        }
        var rows: [Row] = []
        var shown: Set<Int64> = []
        for conflict in conflicts {
            guard let id = Int64(exactly: conflict.id), let copy = copies[id] else { continue }
            if shown.insert(id).inserted { rows.append(copy) }
            if let original = conflict.original, let id = Int64(exactly: original.id),
               shown.insert(id).inserted {
                rows.append(copies[id] ?? Row(id: id, name: original.name, originalName: nil, isCopy: false))
            }
        }
        self.count = copies.count
        self.rows = rows
        self.copies = copies
    }
}
