import Foundation

/// Which vaults of this iPhone are open now (design R9).
///
/// The **home** vault is the one that the owner selected: the lock screen opens it, `resume` opens
/// it again, and AutoFill reads it. The **active** vault is the one that sync, iCloud, and the join
/// for questions work with; it is the home vault until `activateVault` makes another open one
/// active, in memory only. Every lock and every suspend closes all of them.
public struct OpenVaults: Codable, Sendable, Equatable {
    public var home: String?
    public var active: String?
    /// Every open vault, the active one too.
    public var open: [String]

    public init(home: String?, active: String?, open: [String]) {
        self.home = home
        self.active = active
        self.open = open
    }
}

/// What the sync of an open vault that is not the active one did.
public struct OpenVaultSync: Codable, Sendable, Equatable {
    /// False when the vault cannot sync beside the active one: it has no relay. A vault in iCloud
    /// Drive syncs once it is active.
    public var synced: Bool
    /// The sync changed the vault on this iPhone: read its rows again.
    public var changed: Bool

    public init(synced: Bool, changed: Bool) {
        self.synced = synced
        self.changed = changed
    }
}

/// The service of an older core, of the AutoFill extension, and of the demo: one open vault.
public extension VaultService {
    func openVaults() async throws -> OpenVaults {
        let info = try await info()
        return OpenVaults(
            home: info.selected, active: info.selected,
            open: info.unlocked ? [info.selected].compactMap { $0 } : [])
    }

    func openAdditionalVault(id: String, passphrase: String) async throws {
        throw VaultError(.unsupported, "This version of Apassy opens one vault at a time.")
    }

    func activateVault(id: String) async throws {
        guard try await info().selected == id else {
            throw VaultError(.unsupported, "This version of Apassy opens one vault at a time.")
        }
    }

    func closeAdditionalVaults(id: String?) async throws {}

    func syncOpenVault(id: String) async throws -> OpenVaultSync { OpenVaultSync(synced: false, changed: false) }

    func bound(to vaultID: String) -> any VaultService { self }
}
