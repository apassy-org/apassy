import ApassyVaultKit
import Foundation

/// Which open vaults the library lists. It changes only what shows: every vault stays open, and
/// the active one stays active.
enum VaultFilter: Hashable, Sendable {
    case all
    case vault(String)
}

/// How an unlock of another vault ended (`VaultModel.openVault`).
enum VaultOpening: Equatable, Sendable {
    case opened
    /// The owner cancelled, or a lock or the background came first: nothing to show.
    case cancelled
    /// Face ID cannot open it: ask for its passphrase.
    case needsPassphrase
    /// The message for the owner, for example after a wrong passphrase.
    case failed(String)
}

/// The source of a transfer waits for its destination (`VaultModel.holdTransferSource`).
struct TransferHold {
    let number: Int
    let sourceID: String
    let destinationID: String
    /// Why the last sync of the destination failed.
    var reason: String?
}

/// A vault of a transfer whose changes did not leave this iPhone. They are saved in the vault here.
struct TransferSyncFailure: Equatable, Sendable {
    let vaultID: String
    let vaultName: String
    /// The source vault that does not sync before this one did.
    let waitingVaultName: String?
    /// The vault is closed: it syncs once the owner unlocks it.
    let needsUnlock: Bool
    /// The message of the sync, when there is one.
    let reason: String?

    var message: String {
        var parts = ["“\(vaultName)” is not synced yet."]
        if needsUnlock {
            parts.append("Unlock it to sync the moved item.")
        } else if let reason, !reason.isEmpty {
            parts.append(reason)
        }
        parts.append("The change is saved on this iPhone.")
        if let waitingVaultName {
            parts.append("“\(waitingVaultName)” waits and does not sync until “\(vaultName)” has synced.")
        } else {
            parts.append("Other devices get it with the next sync of this vault.")
        }
        return parts.joined(separator: " ")
    }
}

/// The open vaults together: rows only, no secret, and no call to the core.
extension VaultModel {
    /// Every open vault with its rows and folders, in the order of the vault list.
    var openVaults: [LibraryVault] {
        guard isUnlocked else { return [] }
        return vaults.compactMap { entry in
            guard entry.id == vault?.id else { return others[entry.id] }
            return LibraryVault(id: entry.id, name: entry.name, items: items, folders: folders)
        }
    }

    /// The open vaults that `vaultFilter` leaves.
    var visibleVaults: [LibraryVault] {
        switch vaultFilter {
        case .all: openVaults
        case .vault(let id): openVaults.filter { $0.id == id }
        }
    }

    func isVaultOpen(_ vaultID: String) -> Bool {
        isUnlocked && (vault?.id == vaultID || others[vaultID] != nil)
    }

    /// An open vault that closes alone (`closeVault`). The home vault closes with a lock.
    func canCloseVault(_ vaultID: String) -> Bool {
        isVaultOpen(vaultID) && vaultID != homeVaultID
    }

    /// The row of an item in any open vault.
    func item(_ record: LibraryID) -> ItemRow? {
        guard case .item(let id) = record.record else { return nil }
        return openVaults.first { $0.id == record.vault }?.items.first { $0.id == id }
    }

    /// Whether an item of any open vault is a favorite. Each vault has its own favorites.
    func isFavorite(_ record: LibraryID) -> Bool {
        guard case .item(let id) = record.record else { return false }
        return settings.isFavorite(id, vaultID: record.vault)
    }

    func toggleFavorite(_ record: LibraryID) {
        guard case .item(let id) = record.record, isVaultOpen(record.vault) else { return }
        settings.toggleFavorite(id, vaultID: record.vault)
    }

    /// Archive or restore an item, then say so. nil when its vault does not show the change: then it
    /// failed, or the vault closed, and nothing may claim it.
    func archiveNote(_ item: ItemRow, archived: Bool, in vaultID: String) async -> String? {
        let record = LibraryID.item(item.id, in: vaultID)
        let wasThere = self.item(record)?.archived == archived
        await setArchived(item, archived, in: vaultID)
        guard !wasThere, self.item(record)?.archived == archived else { return nil }
        let open = openVaults
        let place = open.count > 1 ? open.first { $0.id == vaultID }.map { " in \($0.name)" } ?? "" : ""
        return archived
            ? "“\(item.title)” archived\(place). Find it in Folders and tools."
            : "“\(item.title)” restored\(place)."
    }
}
