import Foundation

struct BackendState: Codable, Equatable, Sendable {
    struct Status: Codable, Equatable, Sendable {
        var seq: UInt64
        var text: String
        var kind: String
    }

    var hasVault: Bool
    var locked: Bool
    var vaultName: String?
    var status: Status
}

struct Folder: Codable, Hashable, Identifiable, Sendable {
    var uuid: String
    var parent: String?
    var name: String
    var position: Int64

    var id: String { uuid }
}

struct ItemRow: Codable, Hashable, Identifiable, Sendable {
    var id: UInt64
    var name: String
    var kind: String
    var kindLabel: String
    var service: String
    var project: String
    var folders: [String]
    var archived: Bool

    /// The line under the name: the service, else the kind.
    var subtitle: String { service.isEmpty ? kindLabel : service }
}

struct Listing: Codable, Sendable {
    var folders: [Folder]
    var items: [ItemRow]
}

struct ItemDetail: Codable, Equatable, Sendable {
    struct Secret: Codable, Hashable, Sendable {
        var name: String
        var label: String
    }

    struct Detail: Codable, Hashable, Sendable {
        var label: String
        var value: String?
        var hidden: Bool
        var totp: Bool
    }

    var id: UInt64
    var name: String
    var kind: String
    var kindLabel: String
    var service: String
    var project: String
    var username: String
    var website: String
    var host: String
    var databaseName: String
    var notes: String
    var archived: Bool
    var secrets: [Secret]
    var details: [Detail]
}

struct Added: Codable, Sendable {
    var id: UInt64
}

/// A folder of the sidebar with its subfolders, for `OutlineGroup`.
struct FolderNode: Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var children: [FolderNode]?
}
