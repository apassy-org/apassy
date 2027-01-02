#if DEBUG
    import Foundation

    extension PreviewVaultService {
        /// Test support: the sync of the vault stays in `state`, with a message of the core. Only `error`
        /// and `damaged` leave the vault in iCloud Drive; the others make it a vault of a synthetic relay.
        public func setSyncState(_ state: SyncStatus.State) {
            guard let index = store.vaults.firstIndex(where: { $0.id == selected }) else { return }
            if state != .error, state != .damaged {
                store.vaults[index].syncSource = nil
                store.vaults[index].relayURL = "https://relay.example.test"
                store.vaults[index].teamID = "t_7k2m5q4x3c"
                store.vaults[index].deviceID = 3
            }
            status.state = state
            status.message =
                switch state {
                case .offline: "The relay is not reachable. Apassy syncs when it is back."
                case .needsPassphrase: "The passphrase of this vault changed on a Mac. Type the new passphrase."
                case .removed: "A Mac removed this iPhone from the vault. The vault on this iPhone stays as it is."
                case .damaged: "The copy of the vault fails a check."
                case .staleCopy: "The relay has an older copy than this iPhone saw."
                case .forkedCopy: "The relay served a copy that does not include this iPhone's last change."
                case .error: "Select the iCloud vault file again to connect it."
                default: "Up to date."
                }
        }
    }
#endif
