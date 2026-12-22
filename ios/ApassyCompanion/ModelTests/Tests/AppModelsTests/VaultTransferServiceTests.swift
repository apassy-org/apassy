import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The core of a test: scripted JSON answers, as the Rust core writes them.
@MainActor
private final class ScriptedTransferCore: VaultTransferCore {
    var previews: [String] = []
    var commit: Result<String, VaultError> = .success(#"{"outcome":{"state":"moved","item_id":9,"uuid":"ab"}}"#)
    var previewGate: VaultCallGate?
    private(set) var commits: [String] = []
    private(set) var cancels: [String?] = []

    private func decode<Answer: Decodable>(_ json: String) throws -> Answer {
        try JSONDecoder().decode(Answer.self, from: Data(json.utf8))
    }

    func vaultTransferPreview<Answer: Decodable & Sendable>(
        source: String, destination: String, itemID: UInt64, revision: UInt64, folder: String?
    ) async throws -> Answer {
        let answer = previews.removeFirst()
        await previewGate?.wait()
        return try decode(answer)
    }

    func vaultTransferCommit<Answer: Decodable & Sendable>(digest: String) async throws -> Answer {
        commits.append(digest)
        return try decode(commit.get())
    }

    func vaultTransferCancel(digest: String?) async throws { cancels.append(digest) }
}

@MainActor
@Suite("VaultTransferService")
struct VaultTransferServiceTests {
    @MainActor
    private final class World {
        let core = ScriptedTransferCore()
        let check: ScriptedOwnerCheck
        let gate: OwnerGate
        var isOpen = true
        var onEnd: (@MainActor () -> Void)?
        /// What happened, in order: "window", "pause", "hold …", "reload", "sync work", "resume".
        var events: [String] = []
        var syncError: VaultError?
        var pauseError: VaultError?
        var holdError: VaultError?
        var pauseGate: VaultCallGate?
        private(set) var service: VaultTransferService!

        init(answer: Bool = true) {
            check = ScriptedOwnerCheck(answer: answer)
            gate = OwnerGate(check: check, service: PreviewVaultService(unlocked: true))
            service = VaultTransferService(
                core: core, gate: gate,
                hooks: .init(
                    endFaceIDWindow: { [weak self] in self?.events.append("window") },
                    beginSession: { [weak self] onEnd in
                        guard let self, self.isOpen else { return nil }
                        self.onEnd = onEnd
                        return .init(isOpen: { [weak self] in self?.isOpen == true }, finish: {})
                    },
                    beginBackgroundWork: { _ in {} },
                    pauseSync: { [weak self] in
                        await self?.pauseGate?.wait()
                        if let error = self?.pauseError { throw error }
                        self?.events.append("pause")
                        return { [weak self] in self?.events.append("resume") }
                    },
                    holdSource: { [weak self] request in
                        if let error = self?.holdError { throw error }
                        self?.events.append("hold \(request.sourceVaultID) for \(request.destinationVaultID)")
                        return { [weak self] in self?.events.append("drop") }
                    },
                    sync: { [weak self] vault in
                        self?.events.append("sync \(vault)")
                        if let error = self?.syncError { throw error }
                    },
                    reload: { [weak self] in self?.events.append("reload") }))
        }

        /// Prepare a preview that must work, and return its review.
        func review(_ digest: String = "d1", expiresIn: Double = 300) async throws -> VaultTransferService.Review {
            core.previews.append(Self.preview(digest, expiresIn: expiresIn))
            await service.prepare(Self.request)
            guard case .review(let review) = service.state else {
                throw VaultError(.internal, "No review: \(service.state)")
            }
            return review
        }

        static let request = VaultTransferRequest(
            sourceVaultID: "personal", sourceVaultName: "Personal", destinationVaultID: "work",
            destinationVaultName: "Work", itemID: 7, revision: 3, folder: nil)

        static func preview(_ digest: String, expiresIn: Double = 300) -> String {
            """
            {"expires_in":\(expiresIn),"preview":{"digest":"\(digest)","item_id":7,"title":"Mail",
            "kind":"login","revision":3,"fields":[],"has_passkey":false,"archived":false,
            "always_ask":false,"folder":null,"folder_path":[],
            "access":{"gains":[],"keeps":[],"loses":[]},"warnings":[],"finishes_earlier":false}}
            """
        }
    }

    @Test("a confirmed review moves once and syncs the destination first")
    func moves() async throws {
        let world = World()
        let review = try await world.review()
        #expect(world.check.calls == 0)
        #expect(world.core.commits.isEmpty)

        await world.service.confirm(review)
        #expect(world.check.reasons == ["Move “Mail” from “Personal” to “Work”"])
        #expect(world.core.commits == ["d1"])
        #expect(world.events == [
                "window", "pause", "hold personal for work", "reload", "sync work", "sync personal", "resume",
            ])
        guard case .finished(let done) = world.service.state else {
            Issue.record("\(world.service.state)")
            return
        }
        #expect(done.outcome.state == .moved)
        #expect(done.syncMessage == nil)

        await world.service.confirm(review)
        #expect(world.core.commits == ["d1"])
    }

    @Test("the source does not sync when the destination did not")
    func syncOrder() async throws {
        let world = World()
        world.syncError = VaultError(.relayUnreachable, "No connection.")
        await world.service.confirm(try await world.review())
        #expect(world.events == ["window", "pause", "hold personal for work", "reload", "sync work", "resume"])
        guard case .finished(let done) = world.service.state else {
            Issue.record("\(world.service.state)")
            return
        }
        #expect(done.syncMessage != nil)
    }

    @Test("nothing moves while the normal syncs cannot be held")
    func pauseFails() async throws {
        let world = World()
        world.pauseError = VaultError(.busy, "A sync is still running.")
        await world.service.confirm(try await world.review())
        #expect(world.service.state == .failed(World.request, .notStarted(message: "A sync is still running.")))
        #expect(world.events == ["window"])
        #expect(world.core.commits.isEmpty)
        #expect(world.core.cancels == ["d1"])
        #expect(!world.service.isSettling)
    }

    @Test("nothing moves while the source cannot be held")
    func holdFails() async throws {
        let world = World()
        world.holdError = VaultError(.busy, "An earlier move is not synced.")
        await world.service.confirm(try await world.review())
        #expect(world.service.state == .failed(World.request, .notStarted(message: "An earlier move is not synced.")))
        #expect(world.events == ["window", "pause", "resume"])
        #expect(world.core.commits.isEmpty)
        #expect(world.core.cancels == ["d1"])
    }

    @Test("a lock while the syncs are being held stops the move and releases them")
    func lockDuringPause() async throws {
        let world = World()
        let pause = VaultCallGate()
        world.pauseGate = pause
        let review = try await world.review()
        let task = Task { await world.service.confirm(review) }
        #expect(await waitUntil { pause.isWaiting })
        #expect(world.service.isSettling)
        world.isOpen = false
        world.onEnd?()
        pause.release()
        await task.value
        #expect(world.service.state == .idle)
        #expect(world.core.commits.isEmpty)
        #expect(world.events == ["window", "pause", "resume"])
        #expect(!world.service.isSettling)
    }

    @Test("without the owner nothing moves, and the review stays")
    func notConfirmed() async throws {
        let world = World(answer: false)
        let review = try await world.review()
        let task = Task { await world.service.confirm(review) }
        #expect(await waitUntil { world.gate.prompt != nil })
        world.gate.cancel()
        await task.value
        #expect(world.service.state == .review(review))
        #expect(world.core.commits.isEmpty)
    }

    @Test("only the review on the screen can be confirmed")
    func staleReview() async throws {
        let world = World()
        let old = try await world.review("d1")
        let new = try await world.review("d2")
        #expect(world.core.cancels == ["d1"])
        await world.service.confirm(old)
        #expect(world.check.calls == 0)
        #expect(world.core.commits.isEmpty)
        #expect(world.service.state == .review(new))
    }

    @Test("a lock during the owner check ends the transfer")
    func lockDuringCheck() async throws {
        let world = World(answer: false)
        let review = try await world.review()
        let task = Task { await world.service.confirm(review) }
        #expect(await waitUntil { world.gate.prompt != nil })
        world.isOpen = false
        world.onEnd?()
        await task.value
        #expect(world.service.state == .idle)
        #expect(world.gate.prompt == nil)
        #expect(world.core.commits.isEmpty)
        #expect(await waitUntil { world.core.cancels == ["d1"] })
    }

    @Test("a preview that arrives after the cancel is dropped in the core")
    func lateCancel() async {
        let world = World()
        let pause = VaultCallGate()
        world.core.previewGate = pause
        world.core.previews = [World.preview("late")]
        let task = Task { await world.service.prepare(World.request) }
        #expect(await waitUntil { pause.isWaiting })
        await world.service.cancel()
        pause.release()
        await task.value
        #expect(world.service.state == .idle)
        #expect(world.core.cancels == ["late"])
    }

    @Test("a review ends after its time")
    func expires() async throws {
        let world = World()
        _ = try await world.review(expiresIn: 0.02)
        #expect(await waitUntil { world.service.state == .failed(World.request, .expired) })
        #expect(await waitUntil { world.core.cancels == ["d1"] })
    }

    @Test("a refused preview has its reason, and one with an unknown code is not shown")
    func refused() async {
        let world = World()
        world.core.previews = [#"{"failure":{"code":"audience","side":"source","message":"m"}}"#]
        await world.service.prepare(World.request)
        guard case .failed(_, .failure(let failure)) = world.service.state else {
            Issue.record("\(world.service.state)")
            return
        }
        #expect(failure.reason == .audience(.source))

        world.core.previews = [World.preview("d1").replacingOccurrences(of: "login", with: "new_kind")]
        await world.service.prepare(World.request)
        guard case .failed(_, .notStarted) = world.service.state else {
            Issue.record("\(world.service.state)")
            return
        }
        #expect(world.core.cancels == [nil])
    }

    @Test("an unreadable reply to the move is not a failure that changed nothing")
    func unconfirmed() async throws {
        let world = World()
        world.core.commit = .success("{}")
        await world.service.confirm(try await world.review())
        #expect(world.service.state == .failed(World.request, .unconfirmed))
        // The move can be done: the source stays held.
        #expect(world.events == ["window", "pause", "hold personal for work", "reload", "resume"])

        world.core.commit = .failure(VaultError(.internal, "The answer of the vault core is not valid."))
        await world.service.confirm(try await world.review("d2"))
        #expect(world.service.state == .failed(World.request, .unconfirmed))

        world.core.commit = .failure(VaultError(.relayUnreachable, "No connection."))
        world.events = []
        await world.service.confirm(try await world.review("d3"))
        // Nothing moved: the source syncs again.
        #expect(world.events == ["window", "pause", "hold personal for work", "drop", "resume"])
        #expect(world.service.state == .failed(World.request, .notStarted(message: "No connection.")))
    }
}
