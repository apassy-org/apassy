import Foundation

public enum SettingsSection: String, CaseIterable, Identifiable, Sendable {
    case general, security, approvals, devices, vault, updates, tools, connect

    public var id: String { rawValue }

    public var isAvailable: Bool {
        switch self {
        case .updates: UpdatesDomain.isAvailable
        case .tools: ToolsDomain.isAvailable
        case .connect: ConnectDomain.isAvailable
        default: true
        }
    }

    public var availableOrSecurity: Self { isAvailable ? self : .security }

    public init(routerValue: String, last: SettingsSection = .security) {
        self = routerValue.isEmpty ? last : Self(rawValue: routerValue) ?? .security
    }

    public var title: String {
        switch self {
        case .general: "General"
        case .security: "Security"
        case .approvals: "Approvals"
        case .devices: "Devices"
        case .vault: "Vault"
        case .updates: "Updates"
        case .tools: "Tools"
        case .connect: "Account"
        }
    }

    public var icon: String {
        switch self {
        case .general: "settings"
        case .security: "lock"
        case .approvals: "badge-check"
        case .devices: "smartphone"
        case .vault: "hard-drive"
        case .updates: "badge-check"
        case .tools: "square-terminal"
        case .connect: "user-round"
        }
    }

    public func matches(_ query: String) -> Bool {
        let terms = switch self {
        case .general: "notifications"
        case .security: "unlock lock Touch ID passphrase"
        case .approvals: "decisions requests history learning local model install"
        case .devices: "pair iPhone Watch"
        case .vault: "backup restore sync passphrase"
        case .updates: "version download install"
        case .tools: "command line browser AutoFill"
        case .connect: "Connect account plan sync"
        }
        let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty || ("\(title) \(terms)").localizedCaseInsensitiveContains(text)
    }
}

public struct SettingsSnapshot: Codable, Equatable, Sendable {
    public struct Option: Codable, Equatable, Identifiable, Sendable {
        public let code: String
        public let label: String
        public var id: String { code }
    }

    public struct Policy: Codable, Equatable, Sendable {
        public var value: String
        public let storable: Bool
        public let options: [Option]
    }

    public struct Security: Codable, Equatable, Sendable {
        public struct TouchID: Codable, Equatable, Sendable {
            public let available: Bool
            public var on: Bool
        }

        public var touchIDUnlock: TouchID
        public var lockAfter: Policy
        public var askTouchID: Policy

        enum CodingKeys: String, CodingKey {
            case touchIDUnlock = "touch_id_unlock"
            case lockAfter = "lock_after"
            case askTouchID = "ask_touch_id"
        }
    }

    public struct Approvals: Codable, Equatable, Sendable {
        public enum State: String, Codable, Sendable {
            case ready, starting, stopped, failed, none
            case notInstalled = "not_installed"
        }

        public struct Today: Codable, Equatable, Sendable {
            public let byApassy: Int
            public let asked: Int
            public let failed: Int

            enum CodingKeys: String, CodingKey {
                case byApassy = "by_apassy"
                case asked, failed
            }
        }

        public struct Reason: Codable, Equatable, Sendable {
            public let text: String
            public let count: Int
        }

        public struct Learning: Codable, Equatable, Sendable {
            public let active: Int
            public let learning: Int
        }

        public var state: State
        public var text: String
        public var canStop: Bool
        public var canStart: Bool
        public var today: Today?
        public var reasons: [Reason]?
        public var learning: Learning?
        public let alwaysAsks: String
        public var install: ModelInstallProgress? = nil

        enum CodingKeys: String, CodingKey {
            case state, text, today, reasons, learning, install
            case canStop = "can_stop"
            case canStart = "can_start"
            case alwaysAsks = "always_asks"
        }
    }

    public struct Vault: Codable, Equatable, Sendable {
        public let name: String
        public let canBackUp: Bool

        enum CodingKeys: String, CodingKey {
            case name
            case canBackUp = "can_back_up"
        }
    }

    public struct Notifications: Codable, Equatable, Sendable {
        public var text: String
        public var detail: String?
        public var canAllow: Bool
        public var canOpen: Bool
        public var canRefresh: Bool

        enum CodingKeys: String, CodingKey {
            case text, detail
            case canAllow = "can_allow"
            case canOpen = "can_open"
            case canRefresh = "can_refresh"
        }
    }

    public var security: Security
    public var approvals: Approvals
    public var vault: Vault?
    public var notifications: Notifications
}

public struct SettingsFailure: Error, Equatable, Sendable {
    public let code: String
    public let message: String
}

public struct RestoredVault: Codable, Equatable, Sendable {
    public struct Reference: Codable, Equatable, Sendable {
        public let id: String
        public let name: String
    }

    public let vault: Reference
    public let state: Session.State
}

struct SettingsRequest: Codable, Sendable {
    let op: String
    var value: String? = nil
    var old: String? = nil
    var path: String? = nil
    var backup: String? = nil
    var name: String? = nil
    var visible: Bool? = nil
    var action: String? = nil
}

struct SettingsValue: Codable, Sendable { let value: String }
struct SettingsBackup: Codable, Sendable { let locked: Bool }

/// Store the three SecureField values directly in an erasable request.
public struct SettingsPassphrases: Sendable {
    let request: CoreRequestBytes

    public init(current: String, new: String, repeat repeated: String) {
        let values = [current, new, repeated]
        var bytes = [UInt8]()
        bytes.reserveCapacity(80 + 6 * values.reduce(0) { $0 + $1.utf8.count })
        bytes.append(contentsOf: #"{"op":"change_passphrase""#.utf8)
        let hex = Array("0123456789abcdef".utf8)
        for (field, value) in zip(["current", "new", "repeat"], values) {
            bytes.append(contentsOf: ",\"\(field)\":\"".utf8)
            for byte in value.utf8 {
                switch byte {
                case 34, 92:
                    bytes.append(92)
                    bytes.append(byte)
                case 0...31:
                    bytes.append(contentsOf: [92, 117, 48, 48, hex[Int(byte >> 4)], hex[Int(byte & 15)]])
                default:
                    bytes.append(byte)
                }
            }
            bytes.append(34)
        }
        bytes.append(contentsOf: [125, 0])
        request = CoreRequestBytes(bytes)
    }
}

extension MacCore {
    func settingsReply<Result: Decodable & Sendable>(
        _ request: SettingsRequest, passphrase: VaultPassphrase? = nil
    ) async throws -> Result {
        let data = try JSONEncoder().encode(request)
        let bytes = try passphrase?.append(to: data) ?? CoreRequestBytes(Array(data) + [0])
        return try await settingsReply(bytes)
    }

    func settingsReply<Result: Decodable & Sendable>(_ bytes: CoreRequestBytes) async throws -> Result {
        let reply = try await call(raw: bytes)
        let envelope = try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(reply.utf8))
        if envelope.ok, let result = envelope.result { return result }
        if !envelope.ok, let error = envelope.error {
            throw SettingsFailure(code: error.code, message: error.message)
        }
        throw SettingsFailure(code: "internal", message: "Invalid Settings response.")
    }
}

/// Sizes as the Rust sentences write them: "800 MB", "4 GB", "1.2 GB", with a dot in
/// every locale. `roundDown` is for free space, so it never reads as more than it is.
public enum ModelInstallSize {
    public static func text(_ bytes: Int64, roundDown: Bool = false) -> String {
        // The same text as the host's space message (model_server::space_text).
        let bytes = max(bytes, 0)
        let tenths = roundDown ? bytes / 100_000_000 : (bytes + 99_999_999) / 100_000_000
        return tenths % 10 == 0 ? "\(tenths / 10) GB" : "\(tenths / 10).\(tenths % 10) GB"
    }
}

public struct ModelInstallProgress: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case idle, installing, cancelling, done, failed }

    public let state: State
    public var step: Int? = nil
    public var total: Int? = nil
    public var label: String? = nil
    public var reason: String? = nil
}

public struct ModelInstallInfo: Codable, Equatable, Sendable {
    public struct Installed: Codable, Equatable, Sendable {
        public let name: String
        public let bytes: Int64?
    }

    public let canInstall: Bool
    public let downloadBytes: Int64
    public var neededBytes: Int64? = nil
    /// The environment is ready: an install or retry downloads only the weights.
    public var weightsOnly: Bool? = nil
    public let availableBytes: Int64?
    /// "Apassy needs X GB of free space. This Mac has Y GB." Install is off while set.
    public var spaceProblem: String? = nil
    public let log: String?
    public let detail: String?
    public var installed: Installed? = nil

    enum CodingKeys: String, CodingKey {
        case log, detail, installed
        case canInstall = "can_install"
        case downloadBytes = "download_bytes"
        case neededBytes = "needed_bytes"
        case weightsOnly = "weights_only"
        case availableBytes = "available_bytes"
        case spaceProblem = "space_problem"
    }
}

struct SettingsRestorePath: Codable, Sendable { let path: String? }
