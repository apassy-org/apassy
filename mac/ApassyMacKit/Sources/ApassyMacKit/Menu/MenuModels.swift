import Foundation

public struct MenuSnapshot: Codable, Equatable, Sendable {
    public struct Vault: Codable, Equatable, Sendable {
        public let name: String
        public let state: Session.State
    }

    public let vault: Vault?
    public let credentials: Int?

    private enum CodingKeys: String, CodingKey { case vault, credentials }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(vault, forKey: .vault)
        try fields.encode(credentials, forKey: .credentials)
    }
}

public enum MenuPanelState: String, Codable, CaseIterable, Sendable {
    case shown, hidden, later
    case screenLocked = "screen_locked"
    case screenUnlocked = "screen_unlocked"

    public init(_ presence: PanelPresence) {
        switch presence {
        case .shown: self = .shown
        case .hidden: self = .hidden
        case .later: self = .later
        }
    }
}

public enum VaultSwitchNotice {
    public static func message(name: String, state: Session.State, waiting: Int) -> String? {
        switch state {
        case .unlocked where waiting > 0, .locked where waiting > 0:
            "Switching locks \(name). Its waiting requests are denied."
        case .unlocked:
            "Switching locks \(name)."
        default:
            nil
        }
    }
}
