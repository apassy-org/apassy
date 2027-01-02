import ApassyVaultKit
import SwiftUI

/// Folders and credentials are immediately available in one list, below one row for the tools.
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

/// Organization and tools: the row "Folders and tools" above the library. A tool that works with one
/// vault has a row for each listed vault.
struct VaultFoldersView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        let library = vault.library
        let several = library.vaults.count > 1
        R9Form {
            Section {
                NavigationLink(value: VaultRoute.allCredentials) {
                    PlaceRow(
                        title: "All credentials", symbol: "key",
                        count: library.activeCount)
                }
                NavigationLink(value: VaultRoute.favorites) {
                    PlaceRow(
                        title: "Favorites", symbol: "star",
                        count: library.favorites { vault.settings.favorites(vaultID: $0) }.count)
                }
                NavigationLink(value: VaultRoute.category(.archive)) {
                    PlaceRow(
                        title: "Archive", symbol: "archivebox",
                        count: library.items(in: .archive).count)
                }
                ForEach(library.vaults) { open in
                    NavigationLink(value: VaultRoute.watchtower(vault: open.id)) {
                        PlaceRow(
                            title: "Weak and reused passwords", symbol: "checkmark.shield",
                            detail: several ? "Watchtower · \(open.name)" : "Watchtower")
                    }
                }
                ForEach(library.vaults) { open in
                    NavigationLink(value: VaultRoute.duplicates(vault: open.id)) {
                        PlaceRow(title: "Duplicates", symbol: "square.on.square", detail: several ? open.name : nil)
                    }
                }
                ForEach(library.vaults) { open in
                    Button {
                        ui.present(.sharing(.vault), in: open.id, of: vault)
                    } label: {
                        PlaceRow(title: "Who has access", symbol: "person.2", detail: several ? open.name : nil)
                    }
                }
                Button {
                    ui.sheet = .generator
                } label: {
                    PlaceRow(title: "Password generator", symbol: "dice")
                }
            }
            if vault.hasFolders {
                ForEach(library.vaults) { open in
                    Section(r9: several ? "Folders · \(open.name)" : "Folders") {
                        Button {
                            ui.folderPrompt = .create(parent: nil, vault: open.id)
                        } label: {
                            PlaceRow(title: "New folder", symbol: "folder.badge.plus")
                        }
                        .accessibilityIdentifier("tools.newFolder")
                        let tree = FolderTree(open.folders)
                        ForEach(tree.children(of: nil)) { folder in
                            FolderListRow(
                                folder: folder, vaultID: open.id, tree: tree,
                                count: tree.count(folder.uuid, in: open.items), line: tree.childNames(folder.uuid))
                        }
                    }
                }
            }
        }
        .navigationTitle("Folders and tools")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// A place or a tool: a symbol, the title, and a count or the vault that it is for.
struct PlaceRow: View {
    let title: String
    let symbol: String
    var count: Int?
    var detail: String?
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let large = typeSize.isAccessibilitySize
        HStack(spacing: R9RowIcon.spacing) {
            // At the largest sizes the words need the whole width.
            if !large { R9RowIcon(symbol) }
            VStack(alignment: .leading, spacing: 2) {
                Text(title).foregroundStyle(R9.fg)
                if let detail { Text(detail).font(.subheadline).foregroundStyle(R9.mut) }
                if large { countText }
            }
            Spacer(minLength: 4)
            if !large { countText }
        }
        .multilineTextAlignment(.leading)
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var countText: some View {
        if let count {
            Text(count, format: .number)
                .foregroundStyle(R9.mut)
                .monospacedDigit()
        }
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
                        .r9SurfaceRow()
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
            }
        }
        .r9SurfaceBackground()
        .navigationTitle("Favorites")
        .navigationBarTitleDisplayMode(.inline)
    }
}
