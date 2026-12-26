import Foundation

public enum DeviceKind: String, Codable, Sendable {
    case mac, iphone, watch, linux
}

public enum DevicePresence: String, Codable, Sendable {
    case ready, offline, removing
    case thisMac = "this_mac"
    case notRemoved = "not_removed"
}

public struct DeviceRow: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let kind: DeviceKind
    public let answers: String
    public let state: DevicePresence
    public let lastSeen: UInt64?
    public let removable: Bool
    public let parent: String?

    enum CodingKeys: String, CodingKey {
        case id, name, kind, answers, state, removable, parent
        case lastSeen = "last_seen"
    }
}

/// How requests reach a paired iPhone.
public enum PairRoute: String, Codable, Identifiable, Sendable {
    case thisMac = "this_mac"
    case relay, unknown

    public var id: String { rawValue }

    // A word of a newer core must not fail the whole snapshot.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

/// A route that one pairing code carries.
public enum PairVia: String, Codable, Sendable {
    case tailscale, connect, relay, unknown

    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

/// Why the core offers fewer routes.
public enum PairReason: String, Codable, Sendable {
    case otherMac = "other_mac"
    case removedHere = "removed_here"
    case removeFirst = "remove_first"
    case removing, unknown

    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

/// What the owner can pair now, and through which routes.
public struct PairChoices: Codable, Equatable, Sendable {
    /// The route of the present team. Nil: there is none.
    public let team: PairRoute?
    public let routes: [PairRoute]
    public let watch: Bool
    public var reason: PairReason? = nil
    public var text: String? = nil

    /// The route that a new iPhone gets without a choice of the owner.
    public var defaultRoute: PairRoute? { routes.first { $0 == team } ?? routes.first }

    /// How the owner gets the route of this Mac while the team is on the relay. Nil: there is
    /// nothing to do first.
    public var macRouteNote: String? {
        guard team == .relay, !routes.contains(.thisMac) else { return nil }
        return switch reason {
        case .removeFirst: "To pair with this Mac, remove the paired devices first."
        case .removing: "To pair with this Mac, wait for the removal to finish."
        default: nil
        }
    }

    public static let macRouteHelp = "Requests then go directly to this Mac, through Tailscale or Apassy Connect."
}

public struct DevicesSnapshot: Codable, Equatable, Sendable {
    public let devices: [DeviceRow]
    public let canAdd: Bool
    public let addNote: String?
    public var pair: PairChoices? = nil
    /// Why the devices paired with this Mac cannot reach it now.
    public var problem: String? = nil

    /// The choices that the app can offer. A core without `pair` has only the relay.
    public var choices: PairChoices {
        guard let pair else {
            return PairChoices(team: nil, routes: canAdd ? [.relay] : [], watch: canAdd, text: addNote)
        }
        return PairChoices(
            team: pair.team, routes: pair.routes.filter { $0 != .unknown }, watch: pair.watch,
            reason: pair.reason, text: pair.text
        )
    }

    enum CodingKeys: String, CodingKey {
        case devices, pair, problem
        case canAdd = "can_add"
        case addNote = "add_note"
    }
}

public enum PairKind: String, Codable, Sendable {
    case iphone, watch
}

public enum PairStep: String, Codable, Sendable {
    case code, words, confirming, sending, done, expired, refused, failed
}

public struct PairStarted: Codable, Equatable, Sendable {
    public let pairing: String
    public let step: PairStep
    public let expiresAt: UInt64
    public var via: [PairVia]? = nil

    enum CodingKeys: String, CodingKey {
        case pairing, step, via
        case expiresAt = "expires_at"
    }
}

public struct PairDevice: Codable, Equatable, Sendable {
    public let name: String
    public let kind: PairKind
}

public struct PairStatus: Codable, Equatable, Sendable {
    public let step: PairStep
    public let words: [String]
    public let device: PairDevice?
    public let expiresAt: UInt64
    public let error: String?
    public var via: [PairVia]? = nil

    enum CodingKeys: String, CodingKey {
        case step, words, device, error, via
        case expiresAt = "expires_at"
    }
}

public enum VaultSyncKind: String, Codable, Sendable {
    case off, folder, relay, connect, unknown

    // A new Rust kind keeps the row and its text instead of failing the snapshot.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

public enum VaultSyncStatus: String, Codable, Sendable {
    case off, syncing, waiting, damaged, problem, suspended
    case upToDate = "up_to_date"
    case needsPassphrase = "needs_passphrase"
    case folderUnavailable = "folder_unavailable"
    case pastDue = "past_due"
    case readOnly = "read_only"
    case signedOut = "signed_out"
    case hostedEnded = "hosted_ended"
    case storeDeleted = "store_deleted"
    // The core never sends `departed` or `plan_needed` as a row status (a departed copy is a
    // `sync_choice`, a missing plan an error of `sync_on`); both decode as `unknown`.
    case offline, refused, removed, unknown
    case checkingDevices = "checking_devices"
    case waitingForDevice = "waiting_for_device"
    case unfinishedMove = "unfinished_move"

    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

public struct VaultSyncRow: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let kind: VaultSyncKind
    public let place: String?
    public let status: VaultSyncStatus
    public let tag: String
    public let text: String
    public let at: UInt64?
    public let canSyncNow: Bool
    /// Unix seconds since the core checks the device list (`checking_devices` only).
    public let since: UInt64?

    enum CodingKeys: String, CodingKey {
        case id, name, kind, place, status, tag, text, at, since
        case canSyncNow = "can_sync_now"
    }
}

public struct VaultSyncSnapshot: Codable, Equatable, Sendable {
    public let vaults: [VaultSyncRow]
    public let current: String?

    init(vaults: [VaultSyncRow], current: String? = nil) {
        self.vaults = vaults
        self.current = current
    }
}

public struct PairCodeRequest: Encodable, Sendable {
    private let op = "pair_code"
    public let pairing: String

    public init(pairing: String) {
        self.pairing = pairing
    }

    public func bytes() throws -> CoreRequestBytes {
        CoreRequestBytes(Array(try JSONEncoder().encode(self)) + [0])
    }
}

public struct PairCodeFailure: Error, Equatable, Sendable {
    public let code: String
    public let message: String
}

public enum PairCodeWire {
    /// Pass the link directly to the QR renderer. The response storage is erased when
    /// the closure returns.
    public static func withLinkBytes<Result: Sendable>(
        _ reply: SecretReply, _ use: (UnsafeBufferPointer<UInt8>) throws -> Result
    ) throws -> Result {
        try reply.consume { bytes in
            let prefix = #"{"ok":true,"result":{"link":""#.utf8
            let suffix = #""}}"#.utf8
            guard bytes.starts(with: prefix), bytes.suffix(suffix.count).elementsEqual(suffix) else {
                if !bytes.starts(with: #"{"ok":true"#.utf8),
                   let envelope = try? JSONDecoder().decode(CoreEnvelope<EmptyResult>.self, from: Data(bytes)),
                   !envelope.ok, let error = envelope.error {
                    throw PairCodeFailure(code: error.code, message: error.message)
                }
                throw PairCodeFailure(code: "internal", message: "Invalid pairing code response.")
            }
            let size = bytes.count - prefix.count - suffix.count
            let link = UnsafeBufferPointer(start: bytes.baseAddress?.advanced(by: prefix.count), count: size)
            guard size > 0, link.allSatisfy({ (32...126).contains($0) && $0 != 34 && $0 != 92 }) else {
                throw PairCodeFailure(code: "internal", message: "Invalid pairing code response.")
            }
            return try use(link)
        }
    }
}

public struct DevicesFailure: Error, Equatable, Sendable {
    public let code: String
    public let message: String

    /// The way out of a failed pairing. The code selects it; the sheet shows the message as it is.
    public enum PairRecovery: Equatable, Sendable {
        case retry, openSettings, close
    }

    public var pairRecovery: PairRecovery {
        switch code {
        case "connect_setup": .openSettings
        case "other_mac", "removed_here", "remove_first", "removing", "watch_needs_relay": .close
        default: .retry
        }
    }

    /// This Mac has no way to the iPhone now. The relay needs neither Tailscale nor an account.
    public var relayHelps: Bool { code == "connect_setup" || code == "no_route" }
}

struct DevicesRequest: Codable, Sendable {
    let op: String
    var kind: PairKind? = nil
    var route: PairRoute? = nil
    var pairing: String? = nil
    var id: String? = nil
    var watches: [String]? = nil
    var vault: String? = nil
    var place: String? = nil
    var folder: String? = nil
    var attempt: UInt64? = nil
    var delete_copy: Bool? = nil
    var token: String? = nil
    var option: String? = nil
    var file: String? = nil
    var path: String? = nil


    func bytes(passphrase: VaultPassphrase? = nil) throws -> CoreRequestBytes {
        let data = try JSONEncoder().encode(self)
        return try passphrase?.append(to: data) ?? CoreRequestBytes(Array(data) + [0])
    }
}

extension MacCore {
    func devicesReply<Result: Decodable & Sendable>(
        _ request: DevicesRequest, passphrase: VaultPassphrase? = nil
    ) async throws -> Result {
        guard let result: Result = try await devicesSnapshot(request, passphrase: passphrase) else {
            throw DevicesFailure(code: "internal", message: "Invalid Devices response.")
        }
        return result
    }

    func devicesSnapshot<Result: Decodable & Sendable>(
        _ request: DevicesRequest, passphrase: VaultPassphrase? = nil
    ) async throws -> Result? {
        let json = try await call(raw: request.bytes(passphrase: passphrase))
        let envelope = try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(json.utf8))
        if envelope.ok { return envelope.result }
        if !envelope.ok, let error = envelope.error {
            throw DevicesFailure(code: error.code, message: error.message)
        }
        throw DevicesFailure(code: "internal", message: "Invalid Devices response.")
    }
}
