import ApassyVaultKit
import SwiftUI

/// A screen of one vault that works with the active vault: an item, or Watchtower. It makes its vault
/// active before the content shows, and again when the owner comes back to it, so an item ID never
/// reaches another vault. The filter of the library stays.
struct R9VaultTarget<Content: View>: View {
    /// nil: the vault that is active when the screen opens.
    let vaultID: String?
    @ViewBuilder let content: () -> Content
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @State private var pinned: String?
    @State private var isShown = false
    @State private var failed = false

    private var target: String? { vaultID ?? pinned }

    /// When the screen may activate: it is on the screen, and no sheet works with another vault.
    private struct Turn: Equatable {
        let isShown: Bool
        let isCovered: Bool
        let active: String?
    }

    var body: some View {
        Group {
            if let target, vault.vault?.id == target {
                content()
            } else if let target, !vault.isVaultOpen(target) {
                ContentUnavailableView(
                    "This vault is locked", systemImage: "lock",
                    description: Text("Unlock it from the vault name on the Vault tab."))
            } else if failed {
                ContentUnavailableView {
                    Label("Apassy cannot open this vault", systemImage: "exclamationmark.triangle")
                } actions: {
                    Button("Try again") { Task { await activate() } }
                        .buttonStyle(R9SmallButtonStyle())
                }
            } else {
                ProgressView()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .r9SurfaceBackground()
        .onAppear {
            if pinned == nil { pinned = vault.vault?.id }
            isShown = true
        }
        .onDisappear { isShown = false }
        .task(
            id: Turn(
                isShown: isShown, isCovered: ui.sheet != nil || ui.folderPrompt != nil, active: vault.vault?.id)
        ) {
            guard isShown, ui.sheet == nil, ui.folderPrompt == nil else { return }
            await activate()
        }
    }

    private func activate() async {
        guard let target, vault.vault?.id != target, vault.isVaultOpen(target) else { return }
        failed = false
        failed = await !vault.activateVault(target) && !Task.isCancelled
    }
}

/// The vault that takes new items, for a sheet. With several vaults in the list the owner chooses
/// first; the content shows once that vault is active.
struct R9VaultDestination<Content: View>: View {
    let title: String
    /// The vault that is known already: that of the folder, or the only one in the list.
    let vaultID: String?
    @ViewBuilder let content: () -> Content
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @State private var ready: String?
    @State private var isActivating = false
    @State private var failure: String?

    /// No choice with one open vault.
    private var known: String? { vaultID ?? vault.openLibrary.onlyVaultID }

    var body: some View {
        if let ready, vault.vault?.id == ready {
            content()
        } else {
            NavigationStack {
                chooser
                    .navigationTitle(title)
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel", role: .cancel) { dismiss() }
                        }
                    }
            }
            .task(id: known) {
                if let known { await choose(known) }
            }
        }
    }

    @ViewBuilder
    private var chooser: some View {
        if known != nil, failure == nil {
            ProgressView()
        } else {
            R9Form {
                Section {
                    ForEach(vault.openVaults) { open in
                        Button {
                            Task { await choose(open.id) }
                        } label: {
                            HStack(spacing: 12) {
                                Label(open.name, systemImage: "lock.open")
                                Spacer(minLength: 4)
                                Image(systemName: "chevron.forward")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(R9.mut)
                                    .accessibilityHidden(true)
                            }
                            .foregroundStyle(R9.fg)
                            .contentShape(.rect)
                        }
                        .accessibilityIdentifier("vault.destination.\(open.id)")
                    }
                } header: {
                    R9SectionHeader("Choose a vault")
                } footer: {
                    if let failure {
                        Label(failure, systemImage: "exclamationmark.circle.fill").foregroundStyle(R9.bad)
                    }
                }
            }
            .environment(\.defaultMinListRowHeight, R9.rowHeight)
            .disabled(isActivating)
        }
    }

    private func choose(_ id: String) async {
        guard !isActivating else { return }
        isActivating = true
        defer { isActivating = false }
        failure = nil
        // The alert of the tabs cannot show above a sheet.
        var opened = false
        let message = await vault.capturingAlert { opened = await vault.activateVault(id) }
        if opened { ready = id } else { failure = message ?? "Apassy could not open this vault." }
    }
}
