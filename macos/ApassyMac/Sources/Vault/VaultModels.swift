import Foundation

struct Folder: Codable, Hashable, Identifiable, Sendable {
    var uuid: String
    var parent: String?
    var name: String
    var position: Int64

    var id: String { uuid }
}

/// One row of the list (`items` in `src/desktop/headless/vault.rs`): metadata only.
struct ItemRow: Codable, Hashable, Identifiable, Sendable {
    var id: UInt64
    var name: String
    var kind: String
    var kindLabel: String
    var service: String
    var project: String
    var folders: [String]
    var archived: Bool
    /// An archived copy that sync kept after a conflict.
    var conflict: Bool
    /// The line under the name: the username or the kind, and the host or the folder of
    /// a look-alike.
    var subtitle: String
    /// The username of a login or a database: no secret, ⌘C copies it.
    var username: String
    var production: Bool
    var createdAt: UInt64?

    /// "Password" for a login, "Secret" for the others: the first secret field.
    var secretLabel: String { kind == "login" || kind == "database" ? "Password" : "Secret" }
}

struct ReviewItem: Codable, Hashable, Sendable {
    var id: UInt64
    var name: String
}

struct Listing: Codable, Sendable {
    var folders: [Folder]
    var items: [ItemRow]
    /// "newest" or "name".
    var order: String
    /// Credentials from a restored backup that wait for the owner review.
    var review: [ReviewItem]
    /// "Undo Move" while the last folder change can be undone.
    var undo: String?

    static let empty = Listing(folders: [], items: [], order: "newest", review: [], undo: nil)
}

/// One credential for the detail column. A secret value is here only while the owner
/// revealed it after the owner check.
struct ItemDetail: Codable, Equatable, Sendable {
    struct Secret: Codable, Hashable, Sendable {
        var name: String
        var label: String
        var value: String?
        var copyable: Bool
    }

    /// A one-time password: the code only while the owner shows it.
    struct Code: Codable, Hashable, Sendable {
        var name: String
        var label: String
        var code: String?
        var left: Int
        var period: Int
        var error: String?
    }

    struct Detail: Codable, Hashable, Sendable {
        var name: String
        var label: String
        var value: String?
        var hidden: Bool
        /// A visible detail that holds a setup key: never drawn.
        var setupKey: Bool
        var revealed: String?
        var copyable: Bool
        var imported: Bool
    }

    struct Link: Codable, Hashable, Sendable {
        var host: String
        var url: String
    }

    struct Cap: Codable, Hashable, Sendable {
        var label: String
        var production: Bool
    }

    struct Conflict: Codable, Hashable, Sendable {
        struct Link: Codable, Hashable, Sendable {
            var id: UInt64
            var name: String
        }

        var title: String
        var text: String
        var links: [Link]
    }

    struct Review: Codable, Hashable, Sendable {
        struct Row: Codable, Hashable, Sendable {
            var label: String
            var value: String
        }

        var note: String
        var rows: [Row]
    }

    struct Passkey: Codable, Hashable, Sendable {
        var website: String
        var account: String
        var displayName: String
        var credentialId: String
        var hasPassword: Bool
    }

    struct Use: Codable, Hashable, Sendable, Identifiable {
        var id: UInt64
        var who: String
        var command: String
        var outcome: String
        /// "allowed", "owner", "refused", "timed_out".
        var mark: String
        var when: String
    }

    struct Scope: Codable, Hashable, Sendable, Identifiable {
        var id: UInt64
        var title: String
        var line: String
        var exact: Bool
    }

    struct Rule: Codable, Hashable, Sendable {
        var title: String
        var line: String?
        /// Removing it gives authority back: it asks for the owner check.
        var checked: Bool
    }

    struct Access: Codable, Hashable, Sendable {
        var status: String
        var alwaysAsk: Bool
        var alwaysAskNote: String
        var environment: String
        var canChooseEnvironment: Bool
        var environmentNote: String?
        var hosts: [String]
        var hostsNote: String?
        var declaration: String?

        /// The line under Environment. Without an environment the backend's note ("Each
        /// run waits for you until you set it.") repeats the status under the section
        /// ("…until you set the environment.", or why agents cannot use it at all): the
        /// window says it once, in the status.
        var shownEnvironmentNote: String? { canChooseEnvironment ? environmentNote : nil }
    }

    struct History: Codable, Hashable, Sendable {
        struct Event: Codable, Hashable, Sendable, Identifiable {
            var id: UInt64
            var text: String
            var detail: String?
            var when: String
        }

        struct Request: Codable, Hashable, Sendable, Identifiable {
            var id: UInt64
            var agent: String
            var operation: String
            var decision: String
            var reason: String
            var when: String
        }

        var events: [Event]
        var requests: [Request]
    }

    var id: UInt64
    var revision: UInt64
    var name: String
    var kind: String
    var kindLabel: String
    var provider: String?
    var cap: Cap?
    var service: String
    var project: String
    var username: String
    var website: String
    var websiteLink: Link?
    var addWebsite: Bool
    var host: String
    var databaseName: String
    var publicLabel: String
    var variable: String?
    var notes: String
    var archived: Bool
    var secrets: [Secret]
    var codes: [Code]
    var details: [Detail]
    var revealed: Bool
    var note: String?
    var folders: [String]
    var folderLabel: String
    var canAddFolder: Bool
    var canAddDetail: Bool
    var conflict: Conflict?
    var review: Review?
    var environmentQuestion: String?
    var passkey: Passkey?
    var agentsUseIt: Bool
    var uses: [Use]
    var scopes: [Scope]
    var rules: [Rule]
    var access: Access?
    var history: History?
    var footer: String

    /// "Stripe · Secret key", or the kind alone.
    var subtitle: String { [provider ?? "", kindLabel].filter { !$0.isEmpty }.joined(separator: " · ") }
    var codeShown: Bool { codes.contains { $0.code != nil } }
}

/// The stored values of a credential for the edit sheet. Secret inputs start blank.
struct EditForm: Codable, Sendable, Identifiable {
    struct Field: Codable, Hashable, Sendable {
        var key: String
        var label: String
        var value: String
    }

    struct SecretField: Codable, Hashable, Sendable {
        var key: String
        var label: String
    }

    struct CustomDetail: Codable, Hashable, Sendable {
        var label: String
        var value: String
        var hidden: Bool
        /// The stored field of a hidden detail: a blank input keeps its value.
        var stored: String?
        /// A one-time password stays hidden.
        var locked: Bool
    }

    var id: UInt64
    var revision: UInt64
    var kind: String
    var kindLabel: String
    var name: String
    var fields: [Field]
    var secrets: [SecretField]
    var service: String
    var project: String
    var notes: String
    var details: [CustomDetail]
    var maxDetails: Int
    var otpLabel: String
    var passkeyOnly: Bool
}

/// The answer of a folder change: whether it changed, its Undo, and the new `state`
/// (the demo answers none: the window reads it).
struct FolderChangeResult: Codable, Sendable {
    var changed: Bool
    var undo: String?
    var state: BackendState?
}

struct SearchResult: Codable, Sendable {
    var ids: [UInt64]
}

struct UpdateResult: Codable, Sendable {
    var changed: Bool
}

struct Added: Codable, Sendable {
    var id: UInt64
}

struct Empty: Codable, Sendable {}

/// A folder of the sidebar with its subfolders, for `OutlineGroup`.
struct FolderNode: Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var children: [FolderNode]?
}
