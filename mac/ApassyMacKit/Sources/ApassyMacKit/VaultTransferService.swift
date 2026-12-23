import Foundation
import Observation

public enum VaultTransferDomain {
    /// Short operations for the interactive queue of the transport, so a cancel never waits for
    /// other work.
    public static let readOperations: Set<String> = [
        "multi_vault_transfer_attempt", "multi_vault_transfer_cancel", "multi_vault_transfer_sync",
    ]
}

/// One credential that moves to another vault. Take both vaults from the list that the owner sees:
/// each `unlockID` names that unlock, and the core refuses another one.
public struct VaultTransferRequest: Equatable, Sendable {
    /// One unlock of one vault.
    public struct Place: Equatable, Sendable {
        public let vault: String
        public let unlockID: String

        public init(vault: String, unlockID: String) {
            self.vault = vault
            self.unlockID = unlockID
        }

        /// Nil while the vault is locked.
        public init?(_ status: VaultStatus) {
            guard let unlockID = status.unlockID else { return nil }
            self.init(vault: status.id, unlockID: unlockID)
        }
    }

    public let source: Place
    public let destination: Place
    /// The number of the credential in the source vault.
    public let item: Int64
    public let revision: UInt64
    /// The ID of a folder of the destination vault. Nil: no folder.
    public let folder: String?

    public init(source: Place, destination: Place, item: Int64, revision: UInt64, folder: String?) {
        self.source = source
        self.destination = destination
        self.item = item
        self.revision = revision
        self.folder = folder
    }
}

/// A credential that an interrupted transfer left in both vaults. Transfer `item` again to finish it.
public struct VaultTransferPending: Decodable, Equatable, Identifiable, Sendable {
    /// The number of the credential in the source vault.
    public let item: Int64
    public let title: String
    public let revision: UInt64
    /// The number of its copy in the destination vault.
    public let copy: Int64

    public var id: Int64 { item }

    enum CodingKeys: String, CodingKey {
        case title, revision
        case item = "item_id"
        case copy = "copy_id"
    }
}

public enum VaultTransferError: LocalizedError, Equatable, Sendable {
    /// The transfer was refused, or its result is not known.
    case failed(VaultTransferFailure)
    /// The owner or the app stopped it. Nothing was moved.
    case cancelled
    /// The preview or the owner check is too old. Nothing was moved. Prepare again.
    case expired
    /// The bridge ended before the commit. Nothing was moved.
    case core(CoreError)

    /// `false` only when the vaults certainly did not change.
    public var mayHaveChangedVaults: Bool {
        if case .failed(let failure) = self { return failure.mayHaveChangedVaults }
        return false
    }

    /// The owner must see a new preview before another try.
    public var needsNewPreview: Bool {
        switch self {
        case .expired: true
        case .failed(let failure): failure.reason == .changed
        case .cancelled, .core: false
        }
    }

    public var errorDescription: String? {
        switch self {
        case .cancelled: "The move stopped. Nothing was moved."
        case .expired: "This took too long. Check the move again. Nothing was moved."
        case .core(let error): error.userMessage
        case .failed(let failure): Self.text(failure)
        }
    }

    private static func text(_ failure: VaultTransferFailure) -> String {
        func name(_ side: VaultTransferFailure.Side) -> String {
            side == .source ? "vault of this credential" : "destination vault"
        }
        return switch failure.reason {
        case .locked(let side): "Unlock the \(name(side)) and try again. Nothing was moved."
        case .sameVault: "Both are copies of the same vault. Choose another vault."
        case .folderGone: "The folder is not in the destination vault any more. Choose again."
        case .audience(let side):
            "Apassy could not check who has the \(name(side)). Nothing was moved. "
                + "A vault that syncs through a folder, or through a relay without Apassy Connect, cannot take part in a move. "
                + "For a vault in Apassy Connect, check your connection and sign-in, then try again."
        case .refused: "This credential cannot move as it is now."
        case .changed: "Something changed. Check the move again. Nothing was moved."
        case .unconfirmed, .unknown:
            "Apassy cannot tell if the move finished. The credential is in at least one of the vaults. Unlock both and check."
        case .vault: "Apassy could not move this credential. Nothing was moved."
        }
    }

    /// No readable answer after the confirmation: the commit may have run.
    static let unconfirmed = Self.failed(VaultTransferFailure(
        reason: .unconfirmed, message: "the result of the transfer is not known"
    ))
}

/// Moves one credential at a time between two unlocked vaults.
///
/// 1. `prepare` gives the preview. Show all of it.
/// 2. `confirm` with the digest of that preview starts the owner check. Show `ownerCheck` with the
///    views that every `OwnerCheckHandling` model uses, and wait for the outcome.
///
/// Each preview works once. After an error, prepare again. An outcome with `sourceRemains` is not a
/// complete move: offer to transfer the credential again.
///
/// An outcome is about this Mac only. `syncs` says what still waits to sync, also after `confirm` threw
/// an error with `mayHaveChangedVaults`.
@MainActor @Observable
public final class VaultTransferService: OwnerCheckHandling {
    public enum Phase: Equatable, Sendable {
        case idle, preparing
        /// The owner reads the preview.
        case ready
        /// The owner check is open.
        case checking
        /// The owner confirmed. The people of the vaults are read again.
        case verifying
        /// The commit runs. A cancel comes too late.
        case moving
    }

    public private(set) var phase = Phase.idle
    /// When the preview stops working. Set in `ready` only.
    public private(set) var expiresAt: Date?
    public private(set) var ownerCheck: OwnerCheck?
    /// Why the last reply to the owner check was not sent.
    public private(set) var message: String?
    public private(set) var isSending = false
    /// The sync of the moves that ended.
    public let syncs: VaultTransferSyncs

    public var isWorking: Bool { phase != .idle && phase != .ready }
    public var canCancel: Bool { phase != .idle && phase != .moving }

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let pause: @Sendable () async -> Void
    @ObservationIgnored private var number: UInt64?
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    /// Changes when a caller must not use an earlier answer any more.
    @ObservationIgnored private var generation = 0
    /// Who prepared the current attempt.
    @ObservationIgnored private weak var owner: AnyObject?
    /// The cancel of the confirmed attempt. The attempt goes on until the core answers `confirm`.
    @ObservationIgnored private var stopping: Task<Void, Never>?

    public convenience init(core: MacCore) {
        self.init(core: core) { try? await Task.sleep(for: .milliseconds(150)) }
    }

    init(core: MacCore, pause: @escaping @Sendable () async -> Void) {
        self.core = core
        self.pause = pause
        syncs = VaultTransferSyncs(core: core)
        let events = core.ownerChecks
        ownerReader = Task { [weak self] in
            for await event in events {
                guard let self, !Task.isCancelled else { return }
                self.receiveOwnerEvent(event)
            }
        }
    }

    isolated deinit {
        ownerReader?.cancel()
        touchLease?.invalidate()
    }

    /// Read who has access now and check the transfer. Nothing is written. It asks Apassy Connect
    /// when one of the vaults is shared. A preview that nobody confirmed ends. Only `owner` can end this
    /// attempt with `stop(for:)`.
    public func prepare(
        _ request: VaultTransferRequest, for owner: AnyObject? = nil
    ) async throws(VaultTransferError) -> VaultTransferPreview {
        guard phase == .idle || phase == .ready else { throw .core(.busy) }
        self.owner = owner
        stopping = nil
        generation += 1
        let current = generation
        phase = .preparing
        expiresAt = nil
        number = nil
        do throws(VaultTransferError) {
            var attempt: Attempt
            do {
                attempt = try await core.send(PrepareCall(request))
            } catch {
                throw Self.wrap(error)
            }
            guard current == generation else {
                stop(attempt.attempt)
                throw VaultTransferError.cancelled
            }
            number = attempt.attempt
            while attempt.state == .preparing {
                await pause()
                guard current == generation else { throw VaultTransferError.cancelled }
                do {
                    let call = NumberCall(op: "multi_vault_transfer_attempt", attempt: attempt.attempt)
                    attempt = try await core.send(call)
                } catch {
                    // `cancel` already stopped the attempt.
                    guard current == generation else { throw VaultTransferError.cancelled }
                    // Also a cancelled task, and a preview that this app cannot describe.
                    stop(attempt.attempt)
                    throw Self.wrap(error)
                }
                guard current == generation else { throw VaultTransferError.cancelled }
            }
            guard attempt.state == .ready, let preview = attempt.preview else { throw attempt.reason }
            phase = .ready
            expiresAt = attempt.expiresIn.map { Date(timeIntervalSinceNow: TimeInterval($0)) }
            return preview
        } catch {
            if current == generation { reset() }
            throw error
        }
    }

    /// Ask the owner for the preview with `digest`, and move the credential. It returns after the
    /// core said where the credential is. A cancelled task asks the core to stop and still waits for
    /// that answer, because the commit may have started.
    public func confirm(digest: String) async throws(VaultTransferError) -> VaultTransferOutcome {
        guard phase == .ready, let number else { throw .expired }
        let current = generation
        phase = .checking
        expiresAt = nil
        let work = Task { await self.run(number, digest: digest, generation: current) }
        let result = await withTaskCancellationHandler {
            await work.value
        } onCancel: {
            Task { await self.cancel(generation: current) }
        }
        if current == generation { reset() }
        return try result.get()
    }

    /// Stop the transfer. After the commit started this does nothing: wait for `confirm`.
    public func cancel() async {
        await stopCurrent()?.value
    }

    /// Stop the transfer that `owner` prepared, and no other. It takes effect before it returns, so it can
    /// never reach a later attempt. The task ends when the core answered. Nil: there is nothing to tell the core.
    @discardableResult
    public func stop(for owner: AnyObject) -> Task<Void, Never>? {
        self.owner === owner ? stopCurrent() : nil
    }

    /// A cancelled `confirm` can ask late, when another attempt already runs.
    private func cancel(generation expected: Int) async {
        guard expected == generation else { return }
        await cancel()
    }

    /// The state changes before the first suspension, so each attempt gets one cancel.
    private func stopCurrent() -> Task<Void, Never>? {
        guard canCancel else { return nil }
        if let stopping { return stopping }
        let current = generation
        guard phase == .checking || phase == .verifying, let number else {
            // Nobody confirmed. Without a number `prepare` stops the attempt when the core names it.
            let named = self.number
            generation += 1
            reset()
            guard let named else { return nil }
            let sent = stop(named)
            return Task { _ = await sent.value }
        }
        // The commit can start before the cancel arrives. `confirm` reads the result and resets.
        let sent = stop(number)
        let task = Task {
            // The core did not get it: the owner can try again.
            if await !sent.value, current == self.generation { self.stopping = nil }
        }
        stopping = task
        return task
    }

    /// The credentials that an interrupted transfer from `source` left in both vaults.
    public func pending(
        from source: VaultTransferRequest.Place, to destination: VaultTransferRequest.Place
    ) async throws(VaultTransferError) -> [VaultTransferPending] {
        let list: PendingList
        do {
            list = try await core.send(PendingCall(source: PlaceCall(source), destination: PlaceCall(destination)))
        } catch {
            throw Self.wrap(error)
        }
        if let failure = list.failure { throw .failed(failure) }
        return list.pending
    }

    private func run(
        _ number: UInt64, digest: String, generation current: Int
    ) async -> Result<VaultTransferOutcome, VaultTransferError> {
        var attempt: Attempt
        do {
            attempt = try await core.send(ConfirmCall(attempt: number, digest: digest))
        } catch let error as CoreError where error.provesNoCommit {
            if stopping == nil { stop(number) }
            return .failure(Self.wrap(error))
        } catch {
            // The request may have arrived. Ask for the state below.
            attempt = Attempt(number)
        }
        var misses = 0
        while true {
            switch attempt.state {
            case .done:
                syncs.record(number, attempt.sync)
                guard let outcome = attempt.outcome else { return .failure(.unconfirmed) }
                return .success(outcome)
            case .failed:
                let reason = attempt.reason
                if reason.mayHaveChangedVaults { syncs.record(number, attempt.sync) }
                return .failure(reason)
            // A confirmation that did not arrive leaves the preview unused.
            case .ready, .preparing:
                if stopping == nil { stop(number) }
                return .failure(.core(.unavailable))
            case .unknown:
                syncs.record(number, .unknown)
                return .failure(.unconfirmed)
            case .checking: show(.checking, current)
            case .verifying: show(.verifying, current)
            case .moving: show(.moving, current)
            }
            await pause()
            do {
                attempt = try await core.send(NumberCall(op: "multi_vault_transfer_attempt", attempt: number))
                misses = 0
            } catch {
                misses += 1
                if misses == 3 {
                    if stopping == nil { stop(number) }
                    syncs.record(number, .unknown)
                    return .failure(.unconfirmed)
                }
            }
        }
    }

    private func show(_ next: Phase, _ current: Int) {
        guard current == generation, phase != next else { return }
        phase = next
        if next != .checking { setCheck(nil) }
    }

    /// Its own task: a cancelled caller must still reach the core. False: no answer.
    @discardableResult
    private func stop(_ number: UInt64) -> Task<Bool, Never> {
        Task { [core] in
            do {
                let _: Attempt = try await core.send(NumberCall(op: "multi_vault_transfer_cancel", attempt: number))
                return true
            } catch {
                return false
            }
        }
    }

    private func reset() {
        phase = .idle
        expiresAt = nil
        number = nil
        stopping = nil
        setCheck(nil)
    }

    private static func wrap(_ error: any Error) -> VaultTransferError {
        guard let error = error as? CoreError else { return .core(.unavailable) }
        return error == .cancelled ? .cancelled : .core(error)
    }

    // MARK: The owner check

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.method == .touchID, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard checkID == nil || ownerCheck?.checkID == checkID else { return }
        await cancel()
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if lease !== touchLease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id, !isSending else { return }
        touchLease?.invalidate()
        touchLease = nil
        isSending = true
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
            if ownerCheck?.checkID == id { setCheck(nil) }
        } catch {
            if ownerCheck?.checkID == id {
                isSending = false
                message = Self.wrap(error).errorDescription
            }
        }
    }

    private func receiveOwnerEvent(_ json: String) {
        guard let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) else { return }
        switch event {
        case .check(let check):
            // `confirm` sets the phase before it calls, so a check never comes too early.
            guard check.subject == "transfer", check.attempt == number, phase == .checking else { return }
            setCheck(check)
        case .cancel(let id):
            if ownerCheck?.checkID == id { setCheck(nil) }
        }
    }

    private func setCheck(_ check: OwnerCheck?) {
        guard ownerCheck != check else { return }
        touchLease?.invalidate()
        touchLease = nil
        ownerCheck = check
        isSending = false
        message = nil
    }
}

private extension CoreError {
    /// The core refused `multi_vault_transfer_confirm` before it used the plan.
    var provesNoCommit: Bool {
        [.busy, .locked, .noVault, .notFound, .invalidInput].contains(self)
    }
}

// MARK: The messages of the bridge

private struct PlaceCall: Encodable, Sendable {
    let vault: String
    let unlockID: String

    init(_ place: VaultTransferRequest.Place) {
        vault = place.vault
        unlockID = place.unlockID
    }

    enum CodingKeys: String, CodingKey {
        case vault
        case unlockID = "unlock_id"
    }
}

private struct PrepareCall: Encodable, Sendable {
    let op = "multi_vault_transfer_prepare"
    let source: PlaceCall
    let destination: PlaceCall
    let item: Int64
    let revision: UInt64
    let folder: String?

    init(_ request: VaultTransferRequest) {
        source = PlaceCall(request.source)
        destination = PlaceCall(request.destination)
        item = request.item
        revision = request.revision
        folder = request.folder
    }
}

private struct ConfirmCall: Encodable, Sendable {
    let op = "multi_vault_transfer_confirm"
    let attempt: UInt64
    let digest: String
}

private struct NumberCall: Encodable, Sendable {
    let op: String
    let attempt: UInt64
}

private struct PendingCall: Encodable, Sendable {
    let op = "multi_vault_transfer_pending"
    let source: PlaceCall
    let destination: PlaceCall
}

private struct PendingList: Decodable, Sendable {
    let pending: [VaultTransferPending]
    let failure: VaultTransferFailure?
}

private struct Attempt: Decodable, Sendable {
    enum State: String, Decodable, Sendable {
        case preparing, ready, checking, verifying, moving, done, failed, unknown

        init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: value) ?? .unknown
        }
    }

    struct Failure: Decodable, Sendable {
        let code: String
        let message: String
    }

    let attempt: UInt64
    let state: State
    let expiresIn: UInt64?
    let preview: VaultTransferPreview?
    let outcome: VaultTransferOutcome?
    let failure: VaultTransferFailure?
    let error: Failure?
    let sync: VaultTransferSyncState

    enum CodingKeys: String, CodingKey {
        case attempt, state, preview, outcome, failure, error, sync
        case expiresIn = "expires_in"
    }

    init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        attempt = try values.decode(UInt64.self, forKey: .attempt)
        state = try values.decode(State.self, forKey: .state)
        expiresIn = try values.decodeIfPresent(UInt64.self, forKey: .expiresIn)
        preview = try values.decodeIfPresent(VaultTransferPreview.self, forKey: .preview)
        outcome = try values.decodeIfPresent(VaultTransferOutcome.self, forKey: .outcome)
        failure = try values.decodeIfPresent(VaultTransferFailure.self, forKey: .failure)
        error = try values.decodeIfPresent(Failure.self, forKey: .error)
        sync = VaultTransferSyncState(in: values, forKey: .sync)
    }

    /// A confirmation without an answer.
    init(_ number: UInt64) {
        attempt = number
        state = .checking
        expiresIn = nil
        preview = nil
        outcome = nil
        failure = nil
        error = nil
        sync = .unknown
    }

    var reason: VaultTransferError {
        if let failure { return .failed(failure) }
        return switch error?.code {
        case "cancelled": .cancelled
        case "expired": .expired
        case .some(let code): .core(CoreFailure(code: code, message: error?.message ?? "").error)
        case nil: .unconfirmed
        }
    }
}
