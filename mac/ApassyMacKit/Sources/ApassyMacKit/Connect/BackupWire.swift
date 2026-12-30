import Foundation

/// The reply of `backups`: the last list and the restore that the core works on.
/// The wire names no signer: a claim of Apassy Connect must not look like a verified device.
public struct BackupSnapshot: Codable, Equatable, Sendable {
    public let state: String
    public let load: BackupLoad?
    public let restore: BackupRestore?
}

public struct BackupLoad: Codable, Equatable, Sendable {
    public let attempt: UInt64
    public let step: String
    public let vaults: [BackupVault]?
    public let history: BackupHistory?
    public let error: AccountSyncError?
}

/// A vault of the account that has backups. It can be missing on this Mac.
public struct BackupVault: Codable, Equatable, Sendable, Identifiable {
    public let vaultID: String
    public let name: String
    public let versions: UInt64
    public let bytes: UInt64
    public let newestAt: UInt64

    public var id: String { vaultID }

    enum CodingKeys: String, CodingKey {
        case vaultID = "vault_id"
        case name, versions, bytes
        case newestAt = "newest_at"
    }
}

public struct BackupHistory: Codable, Equatable, Sendable {
    public let vaultID: String
    /// Newest first.
    public let versions: [BackupVersion]
    /// How many versions failed a check of this Mac and are left out.
    public let refused: UInt64

    enum CodingKeys: String, CodingKey {
        case vaultID = "vault_id"
        case versions, refused
    }
}

public struct BackupVersion: Codable, Equatable, Sendable, Identifiable {
    public let backupID: String
    public let name: String
    public let size: UInt64
    public let pushedAt: UInt64

    public var id: String { backupID }

    enum CodingKeys: String, CodingKey {
        case backupID = "backup_id"
        case name, size
        case pushedAt = "pushed_at"
    }
}

public struct BackupRestore: Codable, Equatable, Sendable {
    public let attempt: UInt64
    public let vaultID: String
    public let backupID: String
    public let step: String
    /// The new vault in the vault list of this Mac.
    public let restored: RestoredVault.Reference?
    public let error: AccountSyncError?

    enum CodingKeys: String, CodingKey {
        case attempt
        case vaultID = "vault_id"
        case backupID = "backup_id"
        case step, restored, error
    }
}

/// `restored` is set when the restore was done before the cancel arrived.
struct BackupCancelled: Codable, Sendable {
    let restored: RestoredVault.Reference?
}

struct BackupRequest: Encodable, Sendable {
    let op: String
    var vaultID: String?
    var backupID: String?
    var attempt: UInt64?

    enum CodingKeys: String, CodingKey {
        case op
        case vaultID = "vault_id"
        case backupID = "backup_id"
        case attempt
    }
}

extension MacCore {
    /// The passphrase goes only into the erasable buffer of the request.
    func backup<Result: Decodable & Sendable>(
        _ request: BackupRequest, passphrase: VaultPassphrase? = nil
    ) async throws -> Result {
        let data = try JSONEncoder().encode(request)
        let bytes = try passphrase?.append(to: data) ?? CoreRequestBytes(Array(data) + [0])
        let json = try await call(raw: bytes)
        let envelope = try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(json.utf8))
        guard envelope.ok, let result = envelope.result else {
            // The codes of the backups are more than those of `CoreError`.
            throw AccountSyncError(code: envelope.error?.code ?? "internal", text: envelope.error?.message ?? "")
        }
        return result
    }
}

/// The words for the backups. Swift decides by the code; only an unknown code shows the core's text.
public enum BackupText {
    public static func text(_ error: AccountSyncError) -> String {
        switch error.code {
        case "not_supported": "This Apassy Connect server keeps no backups yet."
        case "plan_required", "plan_needed": "Backups need an Apassy Connect plan. Choose a plan in Account first."
        case "gone": "Apassy Connect no longer keeps this backup. Choose another one."
        case "busy": "Apassy Connect is busy. Try again in a minute."
        case "limit": "Too many tries. Wait a few minutes, then try again."
        case "unreadable": "Apassy Connect cannot read this backup. Choose another one."
        case "damaged": "This backup is damaged. Nothing was restored. Choose another one."
        case "newer_app": "A newer version of Apassy made this backup. Update Apassy, then try again."
        case "wrong_passphrase": "This passphrase does not open the backup. Use the one the vault had at that time."
        case "local": "Apassy could not restore the backup. Check the free disk space, then try again."
        case "already_exists", "io": "Apassy could not add the vault on this Mac. Nothing was changed. Try again."
        case "vaults_full": "This Mac has the most vaults that Apassy can list. Remove one from the list, then try again."
        case "network": "Apassy Connect cannot be reached. Try again when you are online."
        case "locked": "The vault was locked. Unlock it, then try again."
        case "signed_out": "This Mac is not signed in to the account."
        case "removed": "This Mac was removed from the account."
        case "changed", "not_found", "cancelled": "The account or the vault changed. Nothing was restored."
        default: known(error.text) ?? "Apassy could not finish this action. Try again."
        }
    }

    /// Another try cannot help before something else changes.
    public static func isFinal(_ error: AccountSyncError) -> Bool {
        ["not_supported", "plan_required", "plan_needed", "removed", "signed_out"].contains(error.code)
    }

    /// The versions that a check of this Mac left out.
    public static func refused(_ count: UInt64) -> String? {
        switch count {
        case 0: nil
        case 1: "1 backup failed a check and is not shown."
        default: "\(count) backups failed a check and are not shown."
        }
    }

    public static func date(_ seconds: UInt64) -> String {
        Date(timeIntervalSince1970: Double(seconds))
            .formatted(.dateTime.day().month(.abbreviated).year().hour().minute())
    }

    public static func size(_ bytes: UInt64) -> String {
        Int64(clamping: bytes).formatted(.byteCount(style: .file))
    }

    public static func summary(_ vault: BackupVault) -> String {
        let count = vault.versions == 1 ? "1 backup" : "\(vault.versions) backups"
        return "\(count), newest \(date(vault.newestAt))"
    }

    private static func known(_ text: String) -> String? {
        let plain = AccountText.plain(text)
        return plain.isEmpty ? nil : plain
    }
}
