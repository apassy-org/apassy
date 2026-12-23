import ApassyVaultKit
import SwiftUI

/// "Move item", as a sheet: inside its vault, or to another unlocked vault. The second way is there
/// only when another vault is open and the app has the vault core.
struct R9MoveDestinationView: View {
    let vault: VaultModel
    let item: UInt64
    let from: String?
    /// The vault that the item is in. The item number means nothing in another one.
    @State private var sourceID: String?
    /// The other vault that the owner chose; nil: the move stays in the vault.
    @State private var otherVault: String?
    @Environment(RootModel.self) private var root

    /// `from` is the folder on the screen that opened the move; nil when it shows no folder.
    init(vault: VaultModel, item: UInt64, from: String?) {
        self.vault = vault
        self.item = item
        self.from = from
        _sourceID = State(initialValue: vault.vault?.id)
    }

    var body: some View {
        Group {
            if let otherVault, let sourceID, let service = root.transfer {
                R9VaultTransferView(
                    vault: vault, service: service, sourceID: sourceID, item: item, chosen: otherVault
                ) {
                    self.otherVault = nil
                }
            } else {
                R9MoveItemView(
                    vault: vault, item: item, from: from, otherVault: canLeaveVault ? { otherVault = $0 } : nil)
            }
        }
        .onChange(of: otherVault == nil) { AccessibilityNotification.ScreenChanged().post() }
    }

    private var canLeaveVault: Bool {
        guard let sourceID, root.transfer != nil, vault.isVaultOpen(sourceID) else { return false }
        return vault.openVaults.contains { $0.id != sourceID }
    }
}
