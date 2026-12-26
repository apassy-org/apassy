import ApassyCompanionKit
import Foundation

// Apassy Connect on this iPhone (contract ios-core-v1 section 5.14, plan s7 unit I1): the iPhone
// joins the account of a Mac and shows the plan of that account as text. The core gives no price,
// no currency, and no URL, and the iPhone never creates an account or starts a purchase (App
// Store Review Guideline 3.1, plan section 6).

/// A join of this iPhone to a Connect account: the words, while the Mac confirms.
public struct ConnectJoin: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable { case waiting, confirmed }

    public var state: State
    public var accountID: String
    /// The name of the Mac that made the code and confirms.
    public var confirmer: String
    /// The six safety words; the Mac shows the same words.
    public var words: [String]
    public var expiresAt: Int64

    public init(state: State, accountID: String, confirmer: String, words: [String], expiresAt: Int64) {
        self.state = state
        self.accountID = accountID
        self.confirmer = confirmer
        self.words = words
        self.expiresAt = expiresAt
    }

    enum CodingKeys: String, CodingKey {
        case state, confirmer, words
        case accountID = "account_id"
        case expiresAt = "expires_at"
    }
}

/// The plan of the account (connect-billing-v1 section 8): its name, its state, and its times.
/// It has no price and no currency.
public struct ConnectPlan: Codable, Sendable, Equatable {
    public enum Status: String, Codable, Sendable {
        case none, pending, active, trialing
        case pastDue = "past_due"
        case readOnly = "read_only"
        case suspended
        /// A state of a newer Connect: shown as "Not on Connect".
        case unknown

        public init(from decoder: any Decoder) throws {
            let text = try decoder.singleValueContainer().decode(String.self)
            self = Status(rawValue: text) ?? .unknown
        }
    }

    public struct Group: Codable, Sendable, Equatable {
        /// `family` or `team`.
        public var kind: String
        /// `owner`, `admin`, or `member`.
        public var role: String

        public init(kind: String, role: String) {
            self.kind = kind
            self.role = role
        }
    }

    /// For a Family: the active people and the people of the plan ("3 of 4 people").
    public struct People: Codable, Sendable, Equatable {
        public var active: Int
        public var of: Int

        public init(active: Int, of: Int) {
            self.active = active
            self.of = of
        }
    }

    /// `personal`, `family`, `team`, or nil.
    public var plan: String?
    public var status: Status
    public var entitled: Bool
    public var renewsAt: Int64?
    public var endsAt: Int64?
    public var graceUntil: Int64?
    public var readOnlyUntil: Int64?
    public var deleteAt: Int64?
    public var group: Group?
    public var people: People?

    public init(
        plan: String?, status: Status, entitled: Bool, renewsAt: Int64? = nil, endsAt: Int64? = nil,
        graceUntil: Int64? = nil, readOnlyUntil: Int64? = nil, deleteAt: Int64? = nil, group: Group? = nil,
        people: People? = nil
    ) {
        self.plan = plan
        self.status = status
        self.entitled = entitled
        self.renewsAt = renewsAt
        self.endsAt = endsAt
        self.graceUntil = graceUntil
        self.readOnlyUntil = readOnlyUntil
        self.deleteAt = deleteAt
        self.group = group
        self.people = people
    }

    enum CodingKeys: String, CodingKey {
        case plan, status, entitled, group, people
        case renewsAt = "renews_at"
        case endsAt = "ends_at"
        case graceUntil = "grace_until"
        case readOnlyUntil = "read_only_until"
        case deleteAt = "delete_at"
    }
}

/// A device of the Connect account, as `connect_status` lists it.
public struct ConnectDevice: Codable, Sendable, Equatable {
    public var deviceID: String
    public var name: String
    /// `mac`, `iphone`, or `linux`.
    public var platform: String
    /// True for this iPhone.
    public var isThisDevice: Bool
    /// True when the signed device list that the core verified holds this device. When
    /// false, the app shows "Not verified".
    public var verified: Bool

    public init(deviceID: String, name: String, platform: String, isThisDevice: Bool, verified: Bool) {
        self.deviceID = deviceID
        self.name = name
        self.platform = platform
        self.isThisDevice = isThisDevice
        self.verified = verified
    }

    enum CodingKeys: String, CodingKey {
        case name, platform, verified
        case deviceID = "device_id"
        case isThisDevice = "this"
    }

    /// A missing `verified` is "not verified": the app never vouches for a device that the core did
    /// not check.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        deviceID = try container.decode(String.self, forKey: .deviceID)
        name = try container.decode(String.self, forKey: .name)
        platform = (try? container.decodeIfPresent(String.self, forKey: .platform)) ?? ""
        isThisDevice = (try? container.decodeIfPresent(Bool.self, forKey: .isThisDevice)) ?? false
        verified = (try? container.decodeIfPresent(Bool.self, forKey: .verified)) ?? false
    }
}

/// The state of the Connect dial (contract ios-core-v1 section 5.15, `dial_state`). No state is an
/// error of its own, and none names a plan or a purchase: the app reads it only to say why a Mac
/// does not answer.
public enum ConnectDialState: String, Codable, Sendable, Equatable {
    /// No dial since the start or the last lock.
    case unused
    /// The last dial reached the Mac.
    case connected
    /// Connect refused the dial for the plan or the account, or this iPhone has no account.
    case notOnConnect = "not_on_connect"
    /// The Mac has no tunnel open.
    case macOffline = "mac_offline"
    case limit
    /// Connect did not answer.
    case unreachable
    case refused
    /// A state of a newer core: shown as nothing.
    case unknown

    public init(from decoder: any Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        self = ConnectDialState(rawValue: text) ?? .unknown
    }
}

/// `connect_status`: whether this iPhone is a device of a Connect account, and its plan.
public struct ConnectStatus: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable { case none, account }

    public var state: State
    /// True when Connect says this iPhone is no device of the account any more (a Mac removed it,
    /// or the account was deleted), or the Keychain lost the key. It comes with state `account`:
    /// the key and the account file stay until `connectForget`. A refused sign-in is no removal.
    public var removed: Bool
    /// True when the account file of this iPhone is from an earlier version of Apassy: this iPhone
    /// must join its account again. It comes with state `account` and no account details;
    /// `connectForget` deletes the file and the key, and then a join works.
    public var joinAgain: Bool
    public var accountID: String?
    public var deviceName: String?
    /// Nil when Connect did not answer and no earlier answer is known.
    public var plan: ConnectPlan?
    /// True when Connect did not answer: `plan` is the last answer of this session.
    public var stale: Bool
    /// True when the last connection to a Mac went through the Connect dial (plan s7 unit I2), since
    /// the last lock; false while the tailnet reaches the Mac.
    public var dialRoute: Bool
    /// The state of the dial (section 5.15). `unused` from a core that does not report it.
    public var dialState: ConnectDialState
    /// A join that waits for the Mac.
    public var join: ConnectJoin?
    /// The devices of the account, each with `verified`; empty when Connect did not answer.
    public var devices: [ConnectDevice]
    /// When Connect answered: whether the signed device list itself verified from the pinned root and
    /// the pinned version. False: no device is verified, and the core changed nothing. Nil when Connect
    /// did not answer, without an account, after a removal, or from a core that does not report it.
    public var listVerified: Bool?

    /// The devices of the account that this iPhone could not verify.
    public var unverifiedDevices: [ConnectDevice] { devices.filter { !$0.verified } }

    public init(
        state: State, removed: Bool = false, joinAgain: Bool = false, accountID: String? = nil,
        deviceName: String? = nil,
        plan: ConnectPlan? = nil, stale: Bool = false, dialRoute: Bool = false, dialState: ConnectDialState = .unused,
        join: ConnectJoin? = nil, devices: [ConnectDevice] = [], listVerified: Bool? = nil
    ) {
        self.state = state
        self.removed = removed
        self.joinAgain = joinAgain
        self.accountID = accountID
        self.deviceName = deviceName
        self.plan = plan
        self.stale = stale
        self.dialRoute = dialRoute
        self.dialState = dialState
        self.join = join
        self.devices = devices
        self.listVerified = listVerified
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        state = try container.decode(State.self, forKey: .state)
        removed = try container.decodeIfPresent(Bool.self, forKey: .removed) ?? false
        joinAgain = try container.decodeIfPresent(Bool.self, forKey: .joinAgain) ?? false
        accountID = try container.decodeIfPresent(String.self, forKey: .accountID)
        deviceName = try container.decodeIfPresent(String.self, forKey: .deviceName)
        plan = try container.decodeIfPresent(ConnectPlan.self, forKey: .plan)
        stale = try container.decodeIfPresent(Bool.self, forKey: .stale) ?? false
        dialRoute = try container.decodeIfPresent(Bool.self, forKey: .dialRoute) ?? false
        dialState = (try? container.decodeIfPresent(ConnectDialState.self, forKey: .dialState)) ?? .unused
        join = try container.decodeIfPresent(ConnectJoin.self, forKey: .join)
        // A device that this app cannot read is left out; the others still show.
        devices = (try? container.decodeIfPresent([Lossy<ConnectDevice>].self, forKey: .devices))?
            .compactMap(\.value) ?? []
        // Missing or unreadable: nil, and the app shows what it showed before.
        listVerified = try? container.decodeIfPresent(Bool.self, forKey: .listVerified)
    }

    /// One element of a list that decodes to nil when it cannot be read.
    private struct Lossy<Value: Decodable>: Decodable {
        var value: Value?
        init(from decoder: any Decoder) throws { value = try? Value(from: decoder) }
    }

    enum CodingKeys: String, CodingKey {
        case state, removed, plan, stale, join, devices
        case accountID = "account_id"
        case joinAgain = "join_again"
        case deviceName = "device_name"
        case dialRoute = "dial_route"
        case dialState = "dial_state"
        case listVerified = "list_verified"
    }
}

/// Whether `text` is the code of "Add Device…" of Apassy Connect on the Mac:
/// `apassy_alk_<account id>_<64 hex>_<32 hex>` (connect-account-v1 section 2). Returns the trimmed
/// code, or nil. The form is the one of `ApassyCode`, the classifier of every scanned code; the
/// core checks it again.
public func connectLinkCode(_ text: String) -> String? {
    ApassyCode.connectCode(text)
}
