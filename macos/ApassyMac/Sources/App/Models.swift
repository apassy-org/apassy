import Foundation

/// `state`: what every view needs at once (`src/desktop/headless/mod.rs`).
struct BackendState: Codable, Equatable, Sendable {
    struct Status: Codable, Equatable, Sendable {
        var seq: UInt64
        var text: String
        var kind: String
    }

    var hasVault: Bool
    var locked: Bool
    var vaultName: String?
    /// Grows with each change in the backend: a view reloads its data after one.
    var changes: UInt64
    var status: Status
    var ownerCheck: OwnerCheckState?
    /// Each area's summary (badges, counts), read by that area's model.
    var areas: JSONValue

    var isOpen: Bool { hasVault && !locked }
}

/// The open owner check ("Confirm that it is you"), `src/desktop/headless/owner.rs`.
struct OwnerCheckState: Codable, Equatable, Sendable {
    struct Variable: Codable, Equatable, Sendable, Hashable {
        var item: String
        var variable: String
    }

    struct Accounts: Codable, Equatable, Sendable {
        struct Row: Codable, Equatable, Sendable, Hashable {
            var item: String
            var who: String
            var added: String
        }

        var rpId: String
        var origin: String?
        var chosen: Int?
        var rows: [Row]
    }

    var action: String
    var notes: [String]
    var remoteControl: String?
    var variables: [Variable]
    var accounts: Accounts?
    var ready: Bool
    /// "touch_id", "passphrase", "system", "device", or nil.
    var running: String?
    var message: String?
    var touchId: Bool
    var touchIdNote: String?
    /// The floating question window shows this check (Decisions), not the main sheet.
    var question: Bool
}
