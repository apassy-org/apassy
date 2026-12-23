import Foundation

/// The vault that a list or a route belongs to. Item and decision numbers repeat between vaults, and
/// so do vault names, so neither can identify a record on its own.
public struct VaultScope: Codable, Equatable, Sendable {
    /// The vault file, as in `Session.Vault`.
    public let path: String
    /// One unlock of this vault. The core always sends it. Nil only in a scope from `SessionModel`,
    /// which knows the vault but not the unlock.
    public let unlockID: String?

    enum CodingKeys: String, CodingKey {
        case path
        case unlockID = "unlock_id"
    }

    init(path: String, unlockID: String?) {
        self.path = path
        self.unlockID = unlockID
    }

    /// Whether `current`, the scope that the core has now, is the vault and the unlock of this one.
    func matches(_ current: VaultScope) -> Bool {
        path == current.path && (unlockID == nil || unlockID == current.unlockID)
    }
}

public struct MenuSnapshot: Codable, Equatable, Sendable {
    public struct Vault: Codable, Equatable, Sendable {
        public let name: String
        public let state: Session.State
    }

    public let vault: Vault?
    public let credentials: Int?
    public let today: [TodayEntry]
    /// Where `today` comes from. Nil while the vault is locked: then no entry can open.
    public internal(set) var scope: VaultScope? = nil

    private enum CodingKeys: String, CodingKey { case vault, credentials, today, scope }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(vault, forKey: .vault)
        try fields.encode(credentials, forKey: .credentials)
        try fields.encode(today, forKey: .today)
        try fields.encodeIfPresent(scope, forKey: .scope)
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

public struct TodayEntry: Codable, Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let at: TimeInterval
    public let agent: String?
    public let credentials: [String]
    public let outcome: HistoryOutcome
    public let device: String?
    public let production: Bool

    public var status: (label: String, tone: Tone) {
        HistoryPresentation.status(outcome, device: device)
    }
}

public struct QuickSearch: Codable, Equatable, Sendable {
    public let vault: String
    let session: String
    public let results: [QuickResult]
    let clipboardNote: String?
    /// Where `results` comes from. Without it, no result can open in the main window.
    let scope: VaultScope?

    enum CodingKeys: String, CodingKey {
        case vault, session, results, scope
        case clipboardNote = "clipboard_note"
    }

    init(
        vault: String, session: String, results: [QuickResult], clipboardNote: String? = nil,
        scope: VaultScope? = nil
    ) {
        self.vault = vault
        self.session = session
        self.results = results
        self.clipboardNote = clipboardNote
        self.scope = scope
    }
}

public struct QuickResult: Codable, Equatable, Identifiable, Sendable {
    public let id: Int64
    public let name: String
    public let kind: CredentialKind
    public let variable: String?
    public let username: String?
    public let production: Bool
    public let revision: UInt64
    /// The action that copies the one secret of the item. Nil for a file, which only opens in the app.
    public let copyLabel: String?

    enum CodingKeys: String, CodingKey {
        case id, name, kind, variable, username, production, revision
        case copyLabel = "copy_label"
    }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(id, forKey: .id)
        try fields.encode(name, forKey: .name)
        try fields.encode(kind, forKey: .kind)
        try fields.encode(variable, forKey: .variable)
        try fields.encode(username, forKey: .username)
        try fields.encode(production, forKey: .production)
        try fields.encode(revision, forKey: .revision)
        try fields.encodeIfPresent(copyLabel, forKey: .copyLabel)
    }
}
