import ApassyVaultKit
import Foundation
import Observation

/// A credential and the vault that it goes to. The numbers are those of the source vault.
struct VaultTransferRequest: Equatable, Sendable {
    let sourceVaultID: String
    let sourceVaultName: String
    let destinationVaultID: String
    let destinationVaultName: String
    let itemID: UInt64
    /// The revision that the owner sees.
    let revision: UInt64
    /// A folder of the destination vault; nil: no folder.
    let folder: String?
}

/// The three calls of the core (`ios/ApassyCore/src/core/multi_vault/transfer.rs`).
/// `CoreVaultService` has them; a test has its own. An error of `vaultTransferPreview` means
/// that nothing changed.
protocol VaultTransferCore: Sendable {
    func vaultTransferPreview<Answer: Decodable & Sendable>(
        source: String, destination: String, itemID: UInt64, revision: UInt64, folder: String?
    ) async throws -> Answer
    func vaultTransferCommit<Answer: Decodable & Sendable>(digest: String) async throws -> Answer
    /// nil: any preview.
    func vaultTransferCancel(digest: String?) async throws
}

/// One transfer to another open vault: the preview, the owner check for exactly this preview, and
/// the move. A screen shows `state` and calls `prepare`, `confirm`, and `cancel`.
///
/// `confirm` always asks the owner again: it ends the Face ID window first, so an earlier match
/// does not count. The answer allows one try with the digest of the review on the screen. The core
/// reads the people and both vaults again and refuses a preview that is out of date.
@MainActor
@Observable
final class VaultTransferService {
    /// What the owner reads before the owner check. Show every entry of `access` and `warnings`.
    struct Review: Equatable, Sendable {
        let request: VaultTransferRequest
        let preview: VaultTransferPreview
    }

    enum Problem: Equatable, Sendable {
        /// The vaults did not change, except when `mayHaveChangedVaults`.
        case failure(VaultTransferFailure)
        /// The core did not start the step, for example without a connection. Nothing changed.
        case notStarted(message: String)
        /// The review was open for too long. Nothing changed.
        case expired
        /// The reply to the move could not be read. Unlock both vaults and look.
        case unconfirmed

        var mayHaveChangedVaults: Bool {
            switch self {
            case .failure(let failure): failure.mayHaveChangedVaults
            case .unconfirmed: true
            case .notStarted, .expired: false
            }
        }
    }

    /// Both states of `outcome` have the credential in the destination vault. With
    /// `sourceRemains` the move is not complete: say so, and offer it again.
    struct Finished: Equatable, Sendable {
        let request: VaultTransferRequest
        let outcome: VaultTransferOutcome
        /// Why the vaults did not sync after the move; nil: they did. The move itself is done.
        var syncMessage: String?
    }

    enum State: Equatable, Sendable {
        case idle
        case preparing(VaultTransferRequest)
        case review(Review)
        /// The owner check runs.
        case confirming(Review)
        /// The move runs. It cannot be taken back.
        case moving(Review)
        case finished(Finished)
        case failed(VaultTransferRequest, Problem)
    }

    /// The unlocked session of the app that a transfer belongs to.
    struct Session {
        /// Whether the vaults are still open in the foreground, in the same session.
        let isOpen: @MainActor () -> Bool
        /// The transfer is over: `onEnd` is not needed any more.
        let finish: @MainActor () -> Void
    }

    /// What the app does for this service. No part has a default: a missing one must not weaken
    /// the owner check or the order of the syncs.
    struct Hooks {
        /// End the Face ID window, so that the next check asks again: `FaceIDWindow.app.end()`.
        let endFaceIDWindow: @MainActor () -> Void
        /// The session now, or nil while the vaults are closed. It calls `onEnd` when it ends.
        let beginSession: @MainActor (_ onEnd: @escaping @MainActor () -> Void) -> Session?
        /// Ask iOS for time to finish the move in the background; returns the end of it.
        let beginBackgroundWork: @MainActor (String) -> @MainActor () -> Void
        /// Hold the normal syncs of the vaults, so that none sends the deletion of the source
        /// before the copy is saved; returns the end of it. It throws when it holds nothing.
        let pauseSync: @MainActor () async throws -> @MainActor () -> Void
        /// Keep the source from syncing until the destination did, also after the pause and a lock.
        /// Called in the pause, before the move. The answer ends the hold: call it only when the
        /// move changed nothing. It throws when the vaults cannot be held; nothing moves then.
        let holdSource: @MainActor (_ request: VaultTransferRequest) throws -> @MainActor () -> Void
        /// Sync the vault with this ID now, active or not. It throws when the vault did not sync.
        let sync: @MainActor (_ vaultID: String) async throws -> Void
        /// Read the rows of both vaults again.
        let reload: @MainActor () async -> Void
    }

    private(set) var state = State.idle
    /// The normal syncs are held: for the move, and then for the syncs after it. A finished move
    /// has its `syncMessage` when this is false.
    private(set) var isSettling = false

    @ObservationIgnored private let core: any VaultTransferCore
    @ObservationIgnored private let gate: OwnerGate
    @ObservationIgnored private let hooks: Hooks
    @ObservationIgnored private var session: Session?
    @ObservationIgnored private var expiry: Task<Void, Never>?
    /// Counts the transfers. A step that ends after its transfer was over changes nothing.
    @ObservationIgnored private var run = 0

    init(core: any VaultTransferCore, gate: OwnerGate, hooks: Hooks) {
        self.core = core
        self.gate = gate
        self.hooks = hooks
    }

    private struct PreviewAnswer: Decodable, Sendable {
        let preview: VaultTransferPreview?
        let expiresIn: Double?
        let failure: VaultTransferFailure?

        enum CodingKeys: String, CodingKey {
            case preview, failure
            case expiresIn = "expires_in"
        }
    }

    private struct CommitAnswer: Decodable, Sendable {
        let outcome: VaultTransferOutcome?
        let failure: VaultTransferFailure?
    }

    // MARK: The steps

    /// Check the transfer and show who has access before and after it. Nothing is written. An
    /// earlier review ends. It does nothing while a move runs.
    func prepare(_ request: VaultTransferRequest) async {
        if case .moving = state { return }
        await cancel()
        // Another call can have started one during the cancel.
        guard case .idle = state else { return }
        guard !isSettling else {
            state = .failed(
                request, .notStarted(message: "Apassy is still finishing the last move. Try again in a moment."))
            return
        }
        run += 1
        let current = run
        guard let session = hooks.beginSession({ [weak self] in self?.sessionEnded(current) }) else {
            state = .failed(request, .notStarted(message: "The vault is locked."))
            return
        }
        self.session = session
        state = .preparing(request)
        do {
            let answer: PreviewAnswer = try await core.vaultTransferPreview(
                source: request.sourceVaultID, destination: request.destinationVaultID,
                itemID: request.itemID, revision: request.revision, folder: request.folder)
            guard run == current, session.isOpen() else {
                // The owner left meanwhile: the core must not keep the plan.
                if let digest = answer.preview?.digest { try? await core.vaultTransferCancel(digest: digest) }
                if run == current { reset() }
                return
            }
            if let failure = answer.failure {
                fail(request, .failure(failure))
            } else if let preview = answer.preview, let seconds = answer.expiresIn {
                state = .review(Review(request: request, preview: preview))
                expire(after: seconds, digest: preview.digest, run: current)
            } else {
                fail(request, .notStarted(message: "The answer of the vault core is not valid."))
            }
        } catch {
            // Also a preview that this app cannot describe: the core can have kept its plan.
            guard run == current else { return }
            try? await core.vaultTransferCancel(digest: nil)
            guard run == current else { return }
            fail(request, .notStarted(message: error.localizedDescription))
        }
    }

    /// The owner read `review` and wants the move: ask the owner, then move. `review` must be the
    /// one on the screen. When the owner does not confirm, the review stays.
    func confirm(_ review: Review) async {
        guard state == .review(review), let session, session.isOpen(), !gate.isChecking else { return }
        let current = run
        let request = review.request
        state = .confirming(review)
        hooks.endFaceIDWindow()
        let confirmed = await gate.confirm(
            reason: "Move “\(review.preview.title)” from “\(request.sourceVaultName)” to “\(request.destinationVaultName)”")
        // A cancel, a lock, the background, or the end of the review came first.
        guard run == current, state == .confirming(review) else { return }
        guard session.isOpen() else {
            await cancel()
            return
        }
        guard confirmed else {
            state = .review(review)
            return
        }
        // Still `confirming`: a cancel, a lock, or the end of the review stops the move here too.
        isSettling = true
        defer { isSettling = false }
        let resumeSync: @MainActor () -> Void
        do {
            resumeSync = try await hooks.pauseSync()
        } catch {
            guard run == current, state == .confirming(review) else { return }
            fail(request, .notStarted(message: error.localizedDescription))
            try? await core.vaultTransferCancel(digest: review.preview.digest)
            return
        }
        defer { resumeSync() }
        guard run == current, state == .confirming(review) else { return }
        guard session.isOpen() else {
            await cancel()
            return
        }
        let dropHold: @MainActor () -> Void
        do {
            dropHold = try hooks.holdSource(request)
        } catch {
            fail(request, .notStarted(message: error.localizedDescription))
            try? await core.vaultTransferCancel(digest: review.preview.digest)
            return
        }
        await move(review, run: current, dropHold: dropHold)
    }

    private func move(_ review: Review, run current: Int, dropHold: @MainActor () -> Void) async {
        let request = review.request
        expiry?.cancel()
        expiry = nil
        state = .moving(review)
        let endBackgroundWork = hooks.beginBackgroundWork("Move the item")
        defer { endBackgroundWork() }
        let result: Result<VaultTransferOutcome, Problem>
        do {
            let answer: CommitAnswer = try await core.vaultTransferCommit(digest: review.preview.digest)
            if let outcome = answer.outcome {
                result = .success(outcome)
            } else {
                result = .failure(answer.failure.map(Problem.failure) ?? .unconfirmed)
            }
        } catch let error as VaultError where error.code != .internal {
            // The core answers its own errors only before the move starts.
            result = .failure(.notStarted(message: error.localizedDescription))
        } catch {
            result = .failure(.unconfirmed)
        }
        var finished: Finished?
        switch result {
        case .success(let outcome):
            let done = Finished(request: request, outcome: outcome, syncMessage: nil)
            finished = done
            if run == current { end(with: .finished(done)) }
        case .failure(let problem):
            if run == current { fail(request, problem) }
            guard problem.mayHaveChangedVaults else {
                dropHold()
                return
            }
        }
        // Also after a lock: the move is done, and each part fails by itself on a closed vault.
        await hooks.reload()
        // Without a known result nothing is pushed on purpose. The source stays held until the
        // normal sync of the destination succeeds.
        guard var finished else { return }
        do {
            // The copy first. Until it is saved, the other devices must keep the source.
            try await hooks.sync(request.destinationVaultID)
            try await hooks.sync(request.sourceVaultID)
        } catch {
            finished.syncMessage = error.localizedDescription
            if run == current, case .finished = state { state = .finished(finished) }
        }
    }

    /// End the transfer: the owner closed the screen. The core forgets its plan. A move that runs
    /// goes on, and its result still shows.
    func cancel() async {
        guard let digest = stop() else { return }
        try? await core.vaultTransferCancel(digest: digest)
    }

    // MARK: The end

    /// End everything but a move, at once. Returns the digest that the core still has.
    private func stop() -> String? {
        var digest: String?
        switch state {
        case .moving:
            return nil
        case .review(let review):
            digest = review.preview.digest
        case .confirming(let review):
            digest = review.preview.digest
            run += 1
            reset()
            // Its owner check has no transfer any more.
            gate.cancel()
            return digest
        case .idle, .preparing, .finished, .failed:
            break
        }
        run += 1
        reset()
        return digest
    }

    private func sessionEnded(_ ended: Int) {
        guard run == ended else { return }
        // The core forgot the plan with its vaults, or forgets it now.
        guard let digest = stop() else { return }
        Task { [core] in try? await core.vaultTransferCancel(digest: digest) }
    }

    private func expire(after seconds: Double, digest: String, run current: Int) {
        expiry = Task { [weak self, core] in
            try? await Task.sleep(for: .seconds(seconds), clock: .continuous)
            guard !Task.isCancelled else { return }
            self?.expired(current)
            try? await core.vaultTransferCancel(digest: digest)
        }
    }

    private func expired(_ current: Int) {
        guard run == current else { return }
        switch state {
        case .review(let review):
            fail(review.request, .expired)
        case .confirming(let review):
            fail(review.request, .expired)
            gate.cancel()
        case .idle, .preparing, .moving, .finished, .failed:
            break
        }
    }

    private func fail(_ request: VaultTransferRequest, _ problem: Problem) {
        end(with: .failed(request, problem))
    }

    private func reset() { end(with: .idle) }

    private func end(with state: State) {
        expiry?.cancel()
        expiry = nil
        session?.finish()
        session = nil
        self.state = state
    }
}

extension VaultTransferService.Problem: Error {}

extension VaultTransferService.Hooks {
    /// The hooks over the vault model, for `beginSession` and `holdSource`; the app gives the others.
    static func over(
        _ vault: VaultModel,
        endFaceIDWindow: @escaping @MainActor () -> Void,
        beginBackgroundWork: @escaping @MainActor (String) -> @MainActor () -> Void,
        pauseSync: @escaping @MainActor () async throws -> @MainActor () -> Void,
        sync: @escaping @MainActor (_ vaultID: String) async throws -> Void,
        reload: @escaping @MainActor () async -> Void
    ) -> Self {
        Self(
            endFaceIDWindow: endFaceIDWindow,
            beginSession: { [weak vault] onEnd in
                guard let vault, let session = vault.currentSession,
                    let work = vault.whenSessionEnds(session, onEnd)
                else { return nil }
                return VaultTransferService.Session(
                    isOpen: { [weak vault] in vault?.isOpen(session) == true },
                    finish: { [weak vault] in vault?.endSessionWork(work) })
            },
            beginBackgroundWork: beginBackgroundWork, pauseSync: pauseSync,
            holdSource: { [weak vault] request in
                guard let vault else { throw VaultError(.locked, "The vault is locked.") }
                return try vault.holdTransferSource(request.sourceVaultID, until: request.destinationVaultID)
            },
            sync: sync, reload: reload)
    }
}
