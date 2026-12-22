import Foundation
import Observation

/// How far the two vaults of one move synced. The result of the move is on this Mac already.
public struct VaultTransferSync: Decodable, Equatable, Identifiable, Sendable {
    public enum State: String, Decodable, Sendable {
        /// The vault does not sync: only this Mac has the change.
        case local
        case waiting
        /// The sync service has the change. Another device gets it with its next sync.
        case synced
        /// A state that this app does not know. Never show it as synced.
        case unknown

        public init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: value) ?? .unknown
        }
    }

    public struct Side: Decodable, Equatable, Sendable {
        /// The ID in the vault list.
        public let vault: String
        public let state: State
    }

    public let attempt: UInt64
    /// It syncs first.
    public let destination: Side
    /// The core holds its sync until the destination synced, but only while the app runs.
    public let source: Side
    /// Why the vault whose turn it is waits, for the owner.
    public let message: String?

    public var id: UInt64 { attempt }

    public var isWaiting: Bool { destination.state == .waiting || source.state == .waiting }

    /// Nothing is left to do or to find out.
    public var isFinished: Bool {
        [destination.state, source.state].allSatisfy { $0 == .local || $0 == .synced }
    }

    /// The vault that syncs next. `message` is about it.
    public var turn: Side? {
        [destination, source].first { $0.state == .waiting }
    }
}

/// What the core said about the sync of one move.
public enum VaultTransferSyncState: Equatable, Sendable {
    /// The core did not say, or this app cannot read it. It is not a success.
    case unknown
    /// Neither vault syncs.
    case thisMacOnly
    case reported(VaultTransferSync)

    public var isFinished: Bool {
        switch self {
        case .unknown: false
        case .thisMacOnly: true
        case .reported(let sync): sync.isFinished
        }
    }

    /// Only an explicit `null` says that neither vault syncs. A missing or unreadable value must not
    /// hide the result of the move, so it is `unknown` and not an error.
    init<Key: CodingKey>(in values: KeyedDecodingContainer<Key>, forKey key: Key) {
        if !values.contains(key) {
            self = .unknown
        } else if (try? values.decodeNil(forKey: key)) == true {
            self = .thisMacOnly
        } else if let sync = try? values.decode(VaultTransferSync.self, forKey: key) {
            self = .reported(sync)
        } else {
            self = .unknown
        }
    }
}

/// Follows the sync of the moves between vaults. It only reads: the core does the syncs.
///
/// A lock does not clear it, because the core still holds the source then. It has no names of items.
@MainActor @Observable
public final class VaultTransferSyncs {
    public struct Report: Equatable, Sendable {
        public let attempt: UInt64
        public internal(set) var sync: VaultTransferSyncState
    }

    /// The last move that changed a vault, or that can have changed one.
    public private(set) var last: Report?
    /// Every move that still waits, as of the last read.
    public private(set) var waiting: [VaultTransferSync] = []
    /// The last read failed. The values are from an earlier one.
    public private(set) var readFailed = false
    /// `follow` reached its limit. The values can be old.
    public private(set) var isPaused = false
    /// Changes when `follow` must start again. Use it as the ID of the task that calls `follow`.
    public private(set) var round = 0

    /// The values can be older than the state of the core.
    public var isStale: Bool { needsReading && (readFailed || isPaused) }

    private var names: [String: String] = [:]
    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let limit: Int
    @ObservationIgnored private let pause: @Sendable () async -> Void
    @ObservationIgnored private var read = 0

    /// 200 reads with 3 seconds between them: about ten minutes.
    init(
        core: MacCore, limit: Int = 200,
        pause: @escaping @Sendable () async -> Void = { try? await Task.sleep(for: .seconds(3)) }
    ) {
        self.core = core
        self.limit = limit
        self.pause = pause
    }

    private var needsReading: Bool {
        !waiting.isEmpty || last.map { !$0.sync.isFinished } ?? false
    }

    /// The name at the time of the move. The vault list can be empty after a lock.
    public func name(of vault: String) -> String { names[vault] ?? "" }

    func remember(_ vaults: [VaultStatus]) {
        for vault in vaults { names[vault.id] = vault.name }
    }

    /// The move `attempt` ended, and a vault changed or can have changed.
    func record(_ attempt: UInt64, _ sync: VaultTransferSyncState) {
        // A read that started before this one does not know the move.
        read += 1
        last = Report(attempt: attempt, sync: sync)
        waiting.removeAll { $0.attempt == attempt }
        if case .reported(let row) = sync, row.isWaiting { waiting.append(row) }
        readFailed = false
        checkAgain()
    }

    /// Follow for another period.
    public func checkAgain() {
        isPaused = false
        round += 1
    }

    /// Read until nothing waits, for a limited time. The task of the view that shows the state calls it,
    /// so it ends with the view.
    public func follow() async {
        isPaused = false
        for _ in 0..<limit {
            guard needsReading else { return }
            await refresh()
            guard needsReading, !Task.isCancelled else { return }
            await pause()
            if Task.isCancelled { return }
        }
        isPaused = needsReading
    }

    /// One read. It asks nothing when no move waits.
    public func refresh() async {
        guard needsReading else { return }
        read += 1
        let current = read
        do {
            let list: WaitingList = try await core.send(WaitingCall())
            var report = last
            if let known = last, !known.sync.isFinished {
                if let row = list.waiting.first(where: { $0.attempt == known.attempt }) {
                    report?.sync = .reported(row)
                } else {
                    report?.sync = try await readAttempt(known)
                }
            }
            guard current == read, !Task.isCancelled else { return }
            last = report
            waiting = list.waiting
            readFailed = false
        } catch {
            guard current == read, !Task.isCancelled else { return }
            readFailed = true
        }
    }

    /// The list has only the moves that wait. A move that left it did not have to sync: its vault can have
    /// stopped to sync. Only the attempt itself says that, and a newer attempt replaces it.
    private func readAttempt(_ known: Report) async throws -> VaultTransferSyncState {
        let reply: AttemptSync
        do {
            reply = try await core.send(AttemptCall(attempt: known.attempt))
        } catch CoreError.notFound {
            return .unknown
        }
        guard reply.attempt == known.attempt else { return .unknown }
        if reply.sync == .thisMacOnly {
            // `null` also means that the move did not end, or that nothing was moved.
            guard reply.state == "done", case .unknown = known.sync else { return .unknown }
        }
        return reply.sync
    }
}

private struct WaitingCall: Encodable, Sendable {
    let op = "multi_vault_transfer_sync"
}

private struct WaitingList: Decodable, Sendable {
    let waiting: [VaultTransferSync]
}

private struct AttemptCall: Encodable, Sendable {
    let op = "multi_vault_transfer_attempt"
    let attempt: UInt64
}

private struct AttemptSync: Decodable, Sendable {
    let attempt: UInt64
    let state: String
    let sync: VaultTransferSyncState

    enum CodingKeys: String, CodingKey {
        case attempt, state, sync
    }

    init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        attempt = try values.decode(UInt64.self, forKey: .attempt)
        state = try values.decode(String.self, forKey: .state)
        sync = VaultTransferSyncState(in: values, forKey: .sync)
    }
}
