import Foundation

// The values of docs/contracts/vault-transfer.md. The Mac and the iPhone have the same file.
// No type here holds a field value or notes.

/// What the owner sees and confirms before a credential moves to another vault.
///
/// An unknown code in it is a decoding error on purpose: the owner must not confirm a
/// transfer that this app cannot describe in full.
public struct VaultTransferPreview: Codable, Equatable, Sendable {
    /// The raw values of the credential kinds of the vault.
    public enum Kind: String, Codable, Sendable {
        case apiKey = "api_key"
        case login
        case sshKey = "ssh_key"
        case database
        case custom
    }

    /// A field that moves, by name only.
    public struct Field: Codable, Equatable, Sendable {
        public let name: String
        public let secret: Bool
    }

    public enum PartyKind: String, Codable, Sendable {
        /// An account that shares the whole vault.
        case person
        /// Another device with a copy of the vault through sync.
        case device
        /// A trusted device that answers the questions of the vault.
        case approvalDevice = "approval_device"
        case agent
    }

    public enum PartyAccess: String, Codable, Sendable {
        case readsVault = "reads_vault"
        /// Reads every secret of the vault after it joins.
        case mayJoin = "may_join"
        case answersRequests = "answers_requests"
        case bouncerDecides = "bouncer_decides"
        case alwaysAsk = "always_ask"
        /// No use while the credential is archived.
        case archived
    }

    public struct Party: Codable, Equatable, Sendable {
        public let kind: PartyKind
        /// The account ID, the device ID, or the number of the agent in its vault. The same
        /// number in `gains` and in `loses` is two different agents.
        public let id: String
        /// Empty for a device that gave no name.
        public let name: String
        public let access: PartyAccess
    }

    public struct AccessChange: Codable, Equatable, Sendable {
        public let gains: [Party]
        /// In both vaults, with the access of the destination vault.
        public let keeps: [Party]
        /// These lose the credential. What they saw or copied stays theirs.
        public let loses: [Party]
    }

    public enum Warning: Equatable, Sendable {
        /// This many credentials of the destination vault have the same name.
        case sameTitle(count: Int)
        /// A public link to a folder can show an old copy until it ends, in Unix seconds.
        case folderLink(name: String, expiresAt: UInt64)
        /// The shares of the credential with these shared vaults end.
        case sharesEnd(vaults: [String])
        /// The value before the last replacement of this field is gone after the transfer.
        case previousValueLost(field: String)
    }

    /// The owner check binds exactly this text.
    public let digest: String
    /// The credential in the source vault.
    public let itemID: UInt64
    public let title: String
    public let kind: Kind
    public let revision: UInt64
    public let fields: [Field]
    public let hasPasskey: Bool
    public let archived: Bool
    public let alwaysAsk: Bool
    /// The ID of the folder in the destination vault. `nil`: no folder.
    public let folder: String?
    /// The folder names from the top level to `folder`.
    public let folderPath: [String]
    public let access: AccessChange
    public let warnings: [Warning]
    /// The copy of an interrupted transfer is in the destination vault already. This
    /// transfer only deletes the source.
    public let finishesEarlier: Bool

    enum CodingKeys: String, CodingKey {
        case digest, title, kind, revision, fields, archived, folder, access, warnings
        case itemID = "item_id"
        case hasPasskey = "has_passkey"
        case alwaysAsk = "always_ask"
        case folderPath = "folder_path"
        case finishesEarlier = "finishes_earlier"
    }
}

extension VaultTransferPreview.Warning: Codable {
    private enum Code: String, Codable {
        case sameTitle = "same_title"
        case folderLink = "folder_link"
        case sharesEnd = "shares_end"
        case previousValueLost = "previous_value_lost"
    }

    private enum CodingKeys: String, CodingKey {
        case code, count, name, vaults, field
        case expiresAt = "expires_at"
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        switch try values.decode(Code.self, forKey: .code) {
        case .sameTitle:
            self = .sameTitle(count: try values.decode(Int.self, forKey: .count))
        case .folderLink:
            self = .folderLink(
                name: try values.decode(String.self, forKey: .name),
                expiresAt: try values.decode(UInt64.self, forKey: .expiresAt)
            )
        case .sharesEnd:
            self = .sharesEnd(vaults: try values.decode([String].self, forKey: .vaults))
        case .previousValueLost:
            self = .previousValueLost(field: try values.decode(String.self, forKey: .field))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .sameTitle(let count):
            try values.encode(Code.sameTitle, forKey: .code)
            try values.encode(count, forKey: .count)
        case .folderLink(let name, let expiresAt):
            try values.encode(Code.folderLink, forKey: .code)
            try values.encode(name, forKey: .name)
            try values.encode(expiresAt, forKey: .expiresAt)
        case .sharesEnd(let vaults):
            try values.encode(Code.sharesEnd, forKey: .code)
            try values.encode(vaults, forKey: .vaults)
        case .previousValueLost(let field):
            try values.encode(Code.previousValueLost, forKey: .code)
            try values.encode(field, forKey: .field)
        }
    }
}

/// Where the credential is after a commit. It is in the destination vault in both states.
public struct VaultTransferOutcome: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable {
        /// The source is deleted.
        case moved
        /// The source is still there with its old access. Transfer it again to delete it.
        case sourceRemains = "source_remains"
    }

    public let state: State
    /// The credential in the destination vault.
    public let itemID: UInt64
    /// The sync ID of the credential in the destination vault.
    public let uuid: String

    enum CodingKeys: String, CodingKey {
        case state, uuid
        case itemID = "item_id"
    }
}

/// Why a transfer did not happen, or that its result is not known.
public struct VaultTransferFailure: Error, Equatable, Sendable {
    public enum Side: String, Codable, Sendable {
        case source, destination
    }

    /// Why the credential cannot move as it is.
    public enum Refusal: Equatable, Sendable {
        case unsupportedRecord
        case unreadablePasskey
        /// A read-only mirror of a credential of a shared vault.
        case mirror
        /// A key that a team host made for one member.
        case memberKey
        /// Keys of members come from this credential.
        case hasMemberKeys
        /// Its agent settings wait for a review after a restored backup.
        case needsReview
        case conflictCopy
        case hasConflictCopies
        /// These public links to the credential are open. The owner revokes them first.
        case publicLinks(names: [String])
        /// Another credential of the destination vault has this variable name.
        case variableTaken(name: String)
        /// This credential of the destination vault has the same passkey.
        case passkeyTaken(title: String)
        /// The copy of an earlier transfer and the source are not the same any more.
        case copyDiffers
        /// The credential is a file, and the files of the destination vault have no room for it.
        case filesFull
        /// A code that this app does not know.
        case unknown(code: String)
    }

    public enum VaultError: String, Codable, Sendable {
        case locked
        case alreadyExists = "already_exists"
        case notFound = "not_found"
        case conflict
        case invalidInput = "invalid_input"
        case wrongKeyOrCorrupt = "wrong_key_or_corrupt"
        case unsupportedSchema = "unsupported_schema"
        case busy
        case io
        case storage
        case expired
        case damaged
        case otherVault = "other_vault"
        case unknown

        public init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: value) ?? .unknown
        }
    }

    public enum Reason: Equatable, Sendable {
        case locked(Side)
        case sameVault
        case folderGone
        /// The list of the people of this vault is not complete.
        case audience(Side)
        case refused([Refusal])
        /// The preview is out of date. Prepare again and show the new one.
        case changed
        /// The credential is in at least one of the vaults. Unlock both again and look.
        case unconfirmed
        case vault(VaultError)
        /// A code that this app does not know. Handle it as `unconfirmed`.
        case unknown(code: String)
    }

    public let reason: Reason
    /// A fixed English text without private data. The app shows its own text.
    public let message: String

    /// `false` only when the vaults certainly did not change.
    public var mayHaveChangedVaults: Bool {
        switch reason {
        case .unconfirmed, .unknown: true
        case .locked, .sameVault, .folderGone, .audience, .refused, .changed, .vault: false
        }
    }
}

extension VaultTransferFailure: Codable {
    private enum CodingKeys: String, CodingKey {
        case code, message, side, refusals
        case vaultError = "vault_error"
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        message = try values.decode(String.self, forKey: .message)
        let code = try values.decode(String.self, forKey: .code)
        reason = switch code {
        case "locked": .locked(try values.decode(Side.self, forKey: .side))
        case "same_vault": .sameVault
        case "folder_gone": .folderGone
        case "audience": .audience(try values.decode(Side.self, forKey: .side))
        case "refused": .refused(try values.decode([Refusal].self, forKey: .refusals))
        case "changed": .changed
        case "unconfirmed": .unconfirmed
        case "vault": .vault(try values.decode(VaultError.self, forKey: .vaultError))
        default: .unknown(code: code)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(message, forKey: .message)
        switch reason {
        case .locked(let side):
            try values.encode("locked", forKey: .code)
            try values.encode(side, forKey: .side)
        case .sameVault:
            try values.encode("same_vault", forKey: .code)
        case .folderGone:
            try values.encode("folder_gone", forKey: .code)
        case .audience(let side):
            try values.encode("audience", forKey: .code)
            try values.encode(side, forKey: .side)
        case .refused(let refusals):
            try values.encode("refused", forKey: .code)
            try values.encode(refusals, forKey: .refusals)
        case .changed:
            try values.encode("changed", forKey: .code)
        case .unconfirmed:
            try values.encode("unconfirmed", forKey: .code)
        case .vault(let error):
            try values.encode("vault", forKey: .code)
            try values.encode(error, forKey: .vaultError)
        case .unknown(let code):
            try values.encode(code, forKey: .code)
        }
    }
}

extension VaultTransferFailure.Refusal: Codable {
    private enum CodingKeys: String, CodingKey {
        case code, names, name, title
    }

    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let code = try values.decode(String.self, forKey: .code)
        self = switch code {
        case "unsupported_record": .unsupportedRecord
        case "unreadable_passkey": .unreadablePasskey
        case "mirror": .mirror
        case "member_key": .memberKey
        case "has_member_keys": .hasMemberKeys
        case "needs_review": .needsReview
        case "conflict_copy": .conflictCopy
        case "has_conflict_copies": .hasConflictCopies
        case "public_links": .publicLinks(names: try values.decode([String].self, forKey: .names))
        case "variable_taken": .variableTaken(name: try values.decode(String.self, forKey: .name))
        case "passkey_taken": .passkeyTaken(title: try values.decode(String.self, forKey: .title))
        case "copy_differs": .copyDiffers
        case "files_full": .filesFull
        default: .unknown(code: code)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .unsupportedRecord: try values.encode("unsupported_record", forKey: .code)
        case .unreadablePasskey: try values.encode("unreadable_passkey", forKey: .code)
        case .mirror: try values.encode("mirror", forKey: .code)
        case .memberKey: try values.encode("member_key", forKey: .code)
        case .hasMemberKeys: try values.encode("has_member_keys", forKey: .code)
        case .needsReview: try values.encode("needs_review", forKey: .code)
        case .conflictCopy: try values.encode("conflict_copy", forKey: .code)
        case .hasConflictCopies: try values.encode("has_conflict_copies", forKey: .code)
        case .publicLinks(let names):
            try values.encode("public_links", forKey: .code)
            try values.encode(names, forKey: .names)
        case .variableTaken(let name):
            try values.encode("variable_taken", forKey: .code)
            try values.encode(name, forKey: .name)
        case .passkeyTaken(let title):
            try values.encode("passkey_taken", forKey: .code)
            try values.encode(title, forKey: .title)
        case .copyDiffers: try values.encode("copy_differs", forKey: .code)
        case .filesFull: try values.encode("files_full", forKey: .code)
        case .unknown(let code): try values.encode(code, forKey: .code)
        }
    }
}
