import Foundation

// Requests through Apassy Connect without a code (contract ios-core-v1 section 5.17).

/// The answer of the `requests_*` calls.
public struct ConnectRequestsState: Decodable, Equatable, Sendable {
    public enum State: String, Decodable, Sendable {
        case noAccount = "no_account"
        case off, waiting, on, removed
        /// A state of a newer core: nothing is offered.
        case unknown

        public init(from decoder: any Decoder) throws {
            self = State(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }

    /// What `waiting` waits for.
    public enum WaitingFor: String, Decodable, Sendable {
        /// The owner must allow this iPhone on the Mac.
        case approval
        /// A Mac allowed this iPhone, and the rest comes with a next sync.
        case sync
        /// A value of a newer core: nothing is offered.
        case unknown

        public init(from decoder: any Decoder) throws {
            self = WaitingFor(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }

    public var state: State
    /// Only with `waiting`.
    public var waitingFor: WaitingFor?
    /// A Mac allowed this iPhone: the switch works without a new ask.
    public var paired: Bool
    /// The requests use a hosted relay, and an ask lets a Mac move them.
    public var movable: Bool
    /// An ask of this iPhone waits for a Mac.
    public var asked: Bool

    public init(
        state: State, waitingFor: WaitingFor? = nil, paired: Bool = false, movable: Bool = false, asked: Bool = false
    ) {
        self.state = state
        self.waitingFor = waitingFor
        self.paired = paired
        self.movable = movable
        self.asked = asked
    }

    /// Whether the owner can take the ask back. Once a Mac allowed this iPhone there is nothing to take
    /// back, so it is not offered then: the switch turns the requests off.
    public var canCancelAsk: Bool { asked && (state != .waiting || waitingFor == .approval) }

    enum CodingKeys: String, CodingKey {
        case state, paired, movable, asked
        case waitingFor = "waiting_for"
    }
}

/// The calls for the requests of one vault. The service is bound to that vault, so the core refuses
/// a call after another vault became active.
public protocol ConnectRequestsCalling: Sendable {
    func requestsState() async throws -> ConnectRequestsState
    func requestsAsk(name: String?, answerKey: Data) async throws -> ConnectRequestsState
    /// The state after the cancel. The key of the ask stays, and a Mac that allowed this iPhone first
    /// wins: then the state is `on`, or `waiting` for `sync`.
    func requestsAskCancel() async throws -> ConnectRequestsState
    /// The core checks no owner: the app asks for Face ID before `on: true`.
    func requestsSet(on: Bool) async throws -> ConnectRequestsState
}

/// What the iPhone does for its paired Apple Watch. The texts pass through: the offer is signed by
/// the watch, and the handoff is sealed to the watch.
public protocol WatchRequestsCalling: Sendable {
    func requestsWatchAsk(offer: String) async throws
    /// Take back the ask that this iPhone sent for the keys of `offer`. False: no such ask is open; a Mac
    /// may have allowed the watch, and this never ends that. `notAllowed`: the open ask has other keys, or
    /// another iPhone sent it.
    func requestsWatchCancel(offer: String) async throws -> Bool
    /// `notReady` until a Mac allowed the watch and the vault synced.
    func requestsWatchHandoff(offer: String) async throws -> String
    /// One relay request of the watch. It holds a token of the watch: never store or log it. An error
    /// means that nothing was sent.
    func requestsForward(request: String) async throws -> String
    /// Changes when a handoff of now would tell the watch something else: a queue of a Mac came, moved, or
    /// left, or a device or the question key changed. Nil without a watch in the open vault.
    func requestsWatchRevision() async throws -> String?
}

public extension WatchRequestsCalling {
    func requestsWatchRevision() async throws -> String? { nil }
}

/// The key label of a watch that asked through its iPhone. An ask names no questions team, so the
/// label names the vault, and it stays after the Mac allowed the watch.
public enum WatchRequestsAsk {
    private static let prefix = "requests-ask."

    public static func team(vaultID: String) -> String { prefix + vaultID }

    public static func vaultID(team: String) -> String? {
        team.hasPrefix(prefix) ? String(team.dropFirst(prefix.count)) : nil
    }

    /// The form of a vault ID, before it becomes a part of a keychain name.
    public static func isVaultID(_ text: String) -> Bool {
        (1...64).contains(text.utf8.count)
            && text.utf8.allSatisfy { $0 == 45 || (48...57).contains($0) || (97...102).contains($0) }
    }
}
