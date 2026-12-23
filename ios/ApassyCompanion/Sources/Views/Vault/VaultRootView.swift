import ApassyVaultKit
import SwiftUI

/// Folders and credentials are immediately available in one list; tools and healthy status are
/// secondary.
struct VaultRootView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        @Bindable var ui = ui
        NavigationStack(path: $ui.homePath) {
            ItemsView(isRoot: true)
                .id(ui.libraryRevealEpoch)
                .vaultDestinations()
                .onChange(of: vault.openVaults) {
                    guard vault.isUnlocked else { return }
                    ui.prunePaths(vault.openLibrary)
                }
        }
        // On the stack, so it stays on every screen of the tab until the vault synced.
        .safeAreaInset(edge: .bottom) {
            if let failure = vault.transferSyncFailure { TransferSyncBanner(failure: failure) }
        }
    }
}

/// A move whose vault did not sync, after the sheet of the move closed: what waits, and Try again.
private struct TransferSyncBanner: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    let failure: TransferSyncFailure

    var body: some View {
        R9Card {
            VStack(alignment: .leading, spacing: 12) {
                Label {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Moved item not synced").font(.subheadline.weight(.semibold)).foregroundStyle(R9.fg)
                        Text(failure.message).font(.footnote).foregroundStyle(R9.mut)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(R9.warn)
                }
                .accessibilityElement(children: .combine)
                if failure.needsUnlock {
                    Button("Open vaults") { ui.sheet = .vaults }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .accessibilityIdentifier("transfer.sync.unlock")
                } else {
                    Button(vault.isRetryingTransferSync ? "Syncing" : "Try again") {
                        Task { await vault.retryTransferSync() }
                    }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(vault.isRetryingTransferSync || vault.isSyncPaused)
                    .accessibilityIdentifier("transfer.sync.retry")
                }
            }
            .padding(16)
        }
        .padding(.horizontal, R9.inset)
        .padding(.bottom, 8)
    }
}

/// Organization and tools remain one tap from the credential list.
struct VaultFoldersView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        let library = vault.library
        let several = library.vaults.count > 1
        List {
            Section {
                NavigationLink(value: VaultRoute.allCredentials) {
                    PlaceRow(
                        title: "All credentials", symbol: "key.horizontal.fill", color: .accentColor,
                        count: library.activeCount)
                }
                NavigationLink(value: VaultRoute.favorites) {
                    PlaceRow(
                        title: "Favorites", symbol: "star.fill", color: .yellow,
                        count: library.favorites { vault.settings.favorites(vaultID: $0) }.count)
                }
                NavigationLink(value: VaultRoute.category(.archive)) {
                    PlaceRow(
                        title: "Archive", symbol: "archivebox.fill", color: .gray,
                        count: library.items(in: .archive).count)
                }
                ForEach(library.vaults) { open in
                    NavigationLink(value: VaultRoute.watchtower(vault: open.id)) {
                        Label(several ? "Watchtower · \(open.name)" : "Watchtower", systemImage: "checkmark.shield")
                    }
                }
                ForEach(library.vaults) { open in
                    Button {
                        ui.present(.sharing(.vault), in: open.id, of: vault)
                    } label: {
                        Label(several ? "Sharing · \(open.name)" : "Sharing", systemImage: "person.2")
                    }
                }
                Button {
                    ui.sheet = .generator
                } label: {
                    Label("Password generator", systemImage: "dice")
                }
            }
            if vault.hasFolders {
                ForEach(library.vaults) { open in
                    Section(several ? "Folders · \(open.name)" : "Folders") {
                        let tree = FolderTree(open.folders)
                        ForEach(tree.children(of: nil)) { folder in
                            FolderListRow(
                                folder: folder, vaultID: open.id, tree: tree,
                                count: tree.count(folder.uuid, in: open.items), line: tree.childNames(folder.uuid))
                        }
                        Button {
                            ui.folderPrompt = .create(parent: nil, vault: open.id)
                        } label: {
                            Label("New Folder", systemImage: "folder.badge.plus")
                        }
                    }
                }
            }
        }
        .navigationTitle("Folders and tools")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// A place of the Vault root: a symbol tile, the title, and a count (none for a tool).
private struct PlaceRow: View {
    let title: String
    let symbol: String
    let color: Color
    var count: Int?

    var body: some View {
        HStack(spacing: 12) {
            SymbolTile(symbol: symbol, color: color)
            Text(title)
            Spacer(minLength: 4)
            if let count {
                Text(count, format: .number)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// The favorite credentials of the listed vaults, in the order the owner added them, from the Vault
/// root. A swipe or the context menu removes one.
struct FavoritesView: View {
    @Environment(VaultModel.self) private var vault

    var body: some View {
        let library = vault.library
        let items = library.favorites { vault.settings.favorites(vaultID: $0) }
        Group {
            if items.isEmpty {
                ContentUnavailableView(
                    "No favorites", systemImage: "star",
                    description: Text("Swipe a credential to the left and select Favorite. It shows here."))
            } else {
                List(items) { entry in
                    R9LibraryItemRow(entry: entry, showsVault: library.vaults.count > 1)
                }
            }
        }
        .navigationTitle("Favorites")
        .navigationBarTitleDisplayMode(.inline)
    }
}
