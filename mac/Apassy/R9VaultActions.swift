import ApassyMacKit
import SwiftUI

extension EnvironmentValues {
    /// Nil while the vault is locked or busy, or when the app has no sharing.
    @Entry var vaultActions: R9VaultActions? = nil
}

/// The actions of a whole vault, for the footer and the empty vault. Each value keeps the vault that
/// it was made for: a menu that is older than a lock or a switch does nothing.
struct R9VaultActions {
    /// Names the vault when only one can be meant.
    let shareTitle: String
    let canShare: Bool
    /// Nil until the folders of the vault are known.
    let newFolder: (@MainActor () -> Void)?
    let share: @MainActor () -> Void
    let join: @MainActor () -> Void
}

/// Supplies `vaultActions` and opens the sheets of `SharingSheets`.
///
/// The core shares the active vault only. When the list shows another vault, or more than one, the
/// owner first confirms which vault to share.
struct R9VaultActionsControl: ViewModifier {
    let session: SessionModel

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @State private var asksVault = false

    private struct Mark: Equatable {
        let vault: String?
        let unlockID: String?
    }

    private var list: MultiVaultModel { session.multiVault }
    private var canAct: Bool { session.session?.state == .unlocked && !session.isWorking }

    private var mark: Mark {
        Mark(vault: list.activeVault?.id, unlockID: list.activeVault?.unlockID)
    }

    private var actions: R9VaultActions? {
        guard canAct, let sharing, presentation != nil, let active = list.activeVault else { return nil }
        let shown = list.filter.vault ?? list.filter.folder?.vault
        let isClear = shown == active.id || (shown == nil && list.unlockedVaults.count == 1)
        // The explicit type gives the closure its actor. Through `? nil : {}` the compiler can lose it.
        var newFolder: (@MainActor () -> Void)?
        if sharing.tree != nil {
            newFolder = { open(.folder(.create(parent: nil)), in: active) }
        }
        return R9VaultActions(
            shareTitle: isClear ? "Share “\(active.name)”…" : "Share Vault…",
            canShare: !sharing.isWorking,
            newFolder: newFolder,
            share: {
                if isClear { open(.vault, in: active) } else { asksVault = true }
            },
            join: { open(.joinVault, in: active) }
        )
    }

    func body(content: Content) -> some View {
        content
            .environment(\.vaultActions, actions)
            .confirmationDialog("Which vault do you want to share?", isPresented: $asksVault) {
                if let active = list.activeVault {
                    Button("Share “\(active.name)”…") { open(.vault, in: active) }
                }
                ForEach(list.additionalVaults) { vault in
                    Button("Switch to “\(vault.name)”…") { switchTo(vault) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Switching ends waiting requests in the active vault. After switching, choose Share again.")
            }
            .onChange(of: mark) { asksVault = false }
    }

    private func open(_ sheet: SharingPresentation.Sheet, in vault: VaultStatus) {
        Task {
            guard await session.isCurrent(vault), canAct, let presentation, presentation.sheet == nil else { return }
            presentation.sheet = sheet
        }
    }

    private func switchTo(_ vault: VaultStatus) {
        guard canAct, let current = list.vault(vault.id), current.unlockID == vault.unlockID else { return }
        Task { await list.makeActive(vault.id) }
    }
}
