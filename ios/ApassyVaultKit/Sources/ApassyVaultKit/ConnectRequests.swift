import CryptoKit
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

    // The switch of the Apple Watch (connect-requests-v1 sections 8.1 to 8.4).

    /// The exact text for Face ID on this iPhone. Nothing is written.
    func requestsWatchGrant(offer: String) async throws -> WatchSwitchGrant
    /// Write the ask and its grant. `signature`: of the answer key of this iPhone, DER.
    func requestsWatchOn(offer: String, body: String, signature: Data) async throws
    /// End the keys of the watch for good. Every Mac refuses them from its next sync on.
    func requestsWatchOff(key: String) async throws
    /// Take a watch that is turned off out of each Mac that answers now. No confirmation.
    func requestsWatchLeave() async throws
    /// True: this iPhone ended the watch, because it is another one now or no watch is paired.
    func requestsWatchSeen(paired: Bool, watch: WatchSwitchReport?) async throws -> Bool
    func requestsWatchState(watch: WatchSwitchReport?) async throws -> WatchSwitchState
}

public extension WatchRequestsCalling {
    private var noSwitch: VaultError { VaultError(.unsupported, "The watch switch is not available here.") }
    func requestsWatchRevision() async throws -> String? { nil }
    func requestsWatchGrant(offer: String) async throws -> WatchSwitchGrant { throw noSwitch }
    func requestsWatchOn(offer: String, body: String, signature: Data) async throws { throw noSwitch }
    func requestsWatchOff(key: String) async throws { throw noSwitch }
    func requestsWatchLeave() async throws {}
    func requestsWatchSeen(paired: Bool, watch: WatchSwitchReport?) async throws -> Bool { false }
    func requestsWatchState(watch: WatchSwitchReport?) async throws -> WatchSwitchState { throw noSwitch }
}

/// What the owner confirms with Face ID: `message` is signed as it is, and `body` goes back unchanged.
public struct WatchSwitchGrant: Decodable, Equatable, Sendable {
    public let body: String
    /// The bytes to sign, b64u.
    public let message: String
    public let watch: String
    public let mac: String

    public init(body: String, message: String, watch: String, mac: String) {
        self.body = body
        self.message = message
        self.watch = watch
        self.mac = mac
    }
}

/// What the paired watch says about itself, for the core.
public struct WatchSwitchReport: Equatable, Sendable {
    /// As `WatchIdentity.fingerprint`.
    public var identity: String?
    /// The watch has the keys of a vault.
    public var connected: Bool

    public init(identity: String?, connected: Bool) {
        self.identity = identity
        self.connected = connected
    }
}

/// The answer of `requests_watch_state`.
public struct WatchSwitchState: Decodable, Equatable, Sendable {
    public enum State: String, Decodable, Sendable {
        case off, asking, allowed, on, paused, away, registered, removing, refused, removed
        /// A state of a newer core: nothing is offered.
        case unknown

        public init(from decoder: any Decoder) throws {
            self = State(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }

    /// Why this vault cannot turn a watch on.
    public enum Unavailable: String, Decodable, Sendable {
        case localVault = "local_vault"
        case hosted
        case selfHosted = "self_hosted"
        case noAccount = "no_account"
        case notOn = "not_on"
        case unknown

        public init(from decoder: any Decoder) throws {
            self = Unavailable(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }

    /// Another watch that may answer requests, or that is not removed yet.
    public struct Other: Decodable, Equatable, Sendable, Identifiable {
        public var name: String
        /// `registered`, `paused`, or `removing`.
        public var state: State
        /// What `requestsWatchOff` ends; nil while it is removed.
        public var key: String?

        public var id: String { key ?? "\(state.rawValue) \(name)" }

        public init(name: String, state: State, key: String? = nil) {
            self.name = name
            self.state = state
            self.key = key
        }
    }

    public var state: State
    /// Every other watch: `state` never speaks for one of them.
    public var others: [Other]
    /// The Macs that did not confirm the removal yet.
    public var waitsFor: [String]
    public var name: String?
    /// What `requestsWatchOff` ends; nil when there is nothing to turn off.
    public var key: String?
    public var unavailable: Unavailable?
    /// When a Mac last answered the watch through this iPhone (seconds since 1970).
    public var lastContact: Int64?

    public init(
        state: State, waitsFor: [String] = [], name: String? = nil, key: String? = nil,
        others: [Other] = [], unavailable: Unavailable? = nil, lastContact: Int64? = nil
    ) {
        self.state = state
        self.others = others
        self.waitsFor = waitsFor
        self.name = name
        self.key = key
        self.unavailable = unavailable
        self.lastContact = lastContact
    }

    enum CodingKeys: String, CodingKey {
        case state, others, name, key, unavailable
        case waitsFor = "waits_for"
        case lastContact = "last_contact"
    }
}

/// The key label of a watch that asked through its iPhone. An ask names no questions team, so the
/// label names the vault, and it stays after the Mac allowed the watch.
public enum WatchRequestsAsk {
    private static let prefix = "requests-ask."

    public static func team(vaultID: String) -> String { prefix + vaultID }

    public static func vaultID(team: String) -> String? {
        team.hasPrefix(prefix) ? String(team.dropFirst(prefix.count)) : nil
    }

    /// The fingerprint of the relay key in the signed offer of a watch (`WatchIdentity`).
    public static func identity(offer: String) -> String? {
        struct Signed: Decodable { let offer: String }
        struct Body: Decodable { let sign_key: String }
        guard let signed = try? JSONDecoder().decode(Signed.self, from: Data(offer.utf8)),
            let body = try? JSONDecoder().decode(Body.self, from: Data(signed.offer.utf8)),
            let key = Base64URL.decode(body.sign_key)
        else { return nil }
        return SHA256.hash(data: key).map { String(format: "%02x", $0) }.joined()
    }

    /// The form of a vault ID, before it becomes a part of a keychain name.
    public static func isVaultID(_ text: String) -> Bool {
        (1...64).contains(text.utf8.count)
            && text.utf8.allSatisfy { $0 == 45 || (48...57).contains($0) || (97...102).contains($0) }
    }
}
