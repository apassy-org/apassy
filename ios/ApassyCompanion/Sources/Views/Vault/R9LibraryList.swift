import ApassyVaultKit
import SwiftUI

/// The folders and items of the library as one list: the Vault root, "All credentials", and a
/// folder. A short pull at the top shows the search field between the type row and the list, a longer
/// pull also refreshes. Neither changes the filter. The Refresh button and the Search tab
/// (`SearchView`) need no gesture.
struct R9LibraryList: View {
    let library: VaultLibrary
    var scope = LibraryScope.all
    /// false: a list of items only, whatever the options say.
    var offersFolders = true
    var showsSyncProblem = false
    var footer: String?
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var filter = LibraryFilter()
    @State private var showsSearch = false
    @State private var isEditingSearch = false
    /// A finger moves the list.
    @State private var isTouched = false
    @State private var expanded: Set<LibraryID> = []

    private var options: LibraryOptions {
        var options = ui.libraryOptions
        if !offersFolders { options.showsFolders = false }
        return options
    }

    /// How far past its edge the list must be, when the finger lifts, to show or hide the field.
    private static let searchPull: CGFloat = 24

    /// How long the spinner stays after the finger lifts, so that a fast refresh can be seen too.
    private static let refreshRest = Duration.milliseconds(600)

    private var showsFolderRows: Bool { options.showsFolders || scope != .all }

    var body: some View {
        let entries = library.entries(in: scope, filter: filter, options: options, expanded: expanded)
        // A stack, not an inset or the drawer of the navigation bar: the field changes neither the
        // height of the bar nor the insets of the list, so the list settles at its first row.
        VStack(spacing: 0) {
            header(count: entries.count)
            list(entries)
        }
        .background(R9.bg)
        .onChange(of: showsFolderRows) { _, shows in filter = filter.resolved(showsFolders: shows) }
        // Other vaults: the field hides again, but never while it holds a search.
        .onChange(of: library.vaults.map(\.id)) { hideSearchIfUnused() }
    }

    private func header(count: Int) -> some View {
        @Bindable var ui = ui
        return VStack(spacing: 0) {
            R9LibraryFilterBar(
                filter: $filter, sort: $ui.libraryOptions.sort, tags: library.tags, offersFolders: showsFolderRows,
                count: count,
                onOptions: scope == .all && offersFolders ? { ui.sheet = .libraryOptions } : nil,
                onSearch: { setShowsSearch(true) })
            if showsSearch {
                R9SearchField(
                    text: $filter.text, isEditing: $isEditingSearch,
                    prompt: showsFolderRows ? "Search items and folders" : "Search items",
                    onDone: { setShowsSearch(false) }
                )
                .padding(.horizontal, R9.inset)
                .padding(.top, 5)
                .padding(.bottom, 8)
                .transition(.opacity)
            }
        }
    }

    private func list(_ entries: [LibraryEntry]) -> some View {
        List {
            if showsSyncProblem {
                SyncCapsule()
                    .listRowBackground(R9.bg)
                    .listRowSeparator(.hidden)
            }
            if entries.isEmpty {
                empty
                    .frame(maxWidth: .infinity)
                    .listRowBackground(R9.bg)
                    .listRowSeparator(.hidden)
            }
            ForEach(entries) { entry in
                R9LibraryRow(
                    entry: entry, place: place(of: entry),
                    folder: listFolder(of: entry), expansion: expansion(of: entry))
            }
            if let footer {
                Text(footer)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .listRowBackground(R9.bg)
                    .listRowSeparator(.hidden)
            }
        }
        .listStyle(.plain)
        .environment(\.defaultMinListRowHeight, R9.listRowHeight)
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.immediately)
        .refreshable {
            ui.isRefreshing = true
            defer { ui.isRefreshing = false }
            await vault.refreshLibrary()
            #if DEBUG && targetEnvironment(simulator)
                // For the pictures of the scene "refresh": XCTest waits 60 seconds for the spinner to stop.
                if DesignScenes.isOn { try? await Task.sleep(for: .seconds(75)) }
            #endif
            // It starts below the finger. When it also ends there, the spinner of the system never stops.
            // The limit is for a list that went away below the finger.
            let limit = ContinuousClock.now + .seconds(60)
            while isTouched, !Task.isCancelled, .now < limit { try? await Task.sleep(for: .milliseconds(50)) }
            try? await Task.sleep(for: Self.refreshRest)
        }
        // When the finger lifts, not during the pull: the way to the refresh stays that of the system.
        .onScrollPhaseChange { old, new, context in
            isTouched = new == .interacting
            guard old == .interacting, new != .interacting else { return }
            let offset = context.geometry.contentOffset.y + context.geometry.contentInsets.top
            if offset < -Self.searchPull {
                setShowsSearch(true)
            } else if offset > Self.searchPull {
                hideSearchIfUnused()
            }
        }
    }

    private func hideSearchIfUnused() {
        guard filter.text.isEmpty, !isEditingSearch else { return }
        setShowsSearch(false)
    }

    private func setShowsSearch(_ shows: Bool) {
        guard showsSearch != shows else { return }
        withAnimation(reduceMotion ? nil : .snappy) { showsSearch = shows }
    }

    private var isSearch: Bool { !VaultQuery.words(filter.text).isEmpty }

    /// Where a row is. The path of the folder that shows the row says nothing new there.
    private func place(of entry: LibraryEntry) -> LibraryPlace? {
        let isInItsFolder = entry.shownIn != nil || (scope != .all && !isSearch)
        if isInItsFolder, entry.places.count == 1 { return nil }
        return LibraryPlace(entry, showsVault: library.vaults.count > 1)
    }

    /// The folder that lists the item here: Move and Remove change this place of it only.
    private func listFolder(of entry: LibraryEntry) -> String? {
        if case .folder(let uuid)? = entry.shownIn?.record { return uuid }
        if case .folder(let uuid, let vault) = scope, entry.holders.contains(.folder(uuid, in: vault)) { return uuid }
        return nil
    }

    private func expansion(of entry: LibraryEntry) -> Binding<Bool>? {
        guard VaultLibrary.expandsFolders(in: scope, filter: filter, options: options) else { return nil }
        return Binding(
            get: { expanded.contains(entry.id) },
            set: { if $0 { expanded.insert(entry.id) } else { expanded.remove(entry.id) } })
    }

    @ViewBuilder
    private var empty: some View {
        if isSearch {
            ContentUnavailableView.search(text: filter.text)
        } else if filter.narrows {
            NoItemsMatchView { filter = LibraryFilter() }
        } else if case .folder(let uuid, let vaultID) = scope {
            ContentUnavailableView {
                Label("No credentials in this folder", systemImage: "folder")
            } actions: {
                NewCredentialButton(folder: uuid, vaultID: vaultID).buttonStyle(R9PrimaryButtonStyle())
            }
        } else {
            NoCredentialsView(vaultID: library.onlyVaultID)
        }
    }
}

/// The type, the order, and the view options of a list, above its first row.
private struct R9LibraryFilterBar: View {
    @Binding var filter: LibraryFilter
    @Binding var sort: ItemSort
    let tags: [String]
    let offersFolders: Bool
    let count: Int
    /// nil: this list has no view options.
    let onOptions: (() -> Void)?
    /// Show the search field without the pull, for assistive technologies.
    let onSearch: () -> Void
    @ScaledMetric(relativeTo: .subheadline) private var sortSize: CGFloat = 14

    var body: some View {
        VStack(spacing: 0) {
            // Large text: the bar scrolls and cuts off no control.
            ViewThatFits(in: .horizontal) {
                controls
                ScrollView(.horizontal) { controls }
                    .scrollIndicators(.hidden)
            }
            Rectangle()
                .fill(R9.stroke)
                .frame(height: 1)
                .padding(.horizontal, R9.inset)
        }
    }

    private var controls: some View {
        HStack(spacing: 8) {
            LibraryTypeMenu(filter: $filter, tags: tags, offersFolders: offersFolders, count: count)
                .accessibilityAction(named: "Show search field", onSearch)
            Spacer(minLength: 12)
            sortMenu
            if let onOptions {
                Button(action: onOptions) {
                    Image("icon-options").resizable().scaledToFit().frame(width: 20, height: 20)
                        .foregroundStyle(R9.mut)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(.rect)
                }
                .accessibilityLabel("View options")
                .accessibilityIdentifier("library.options")
            }
        }
        .buttonStyle(.plain)
        .padding(.leading, R9.inset)
        // The icon is in the middle of 44 points, below the "+" of the bar.
        .padding(.trailing, onOptions == nil ? R9.inset : 18)
    }

    private var sortMenu: some View {
        Menu {
            Picker("Sort by", selection: $sort) {
                ForEach(ItemSort.allCases) { sort in
                    Text(sort.label).tag(sort)
                }
            }
        } label: {
            HStack(spacing: 6) {
                Text(sort.label)
                    .font(.system(size: sortSize))
                    .lineLimit(1)
                Image(systemName: "arrow.up.arrow.down")
                    .font(.system(size: sortSize - 1))
            }
            .foregroundStyle(R9.mut)
            .frame(minHeight: 44)
            .contentShape(.rect)
        }
        .accessibilityLabel("Sort by")
        .accessibilityValue(sort.label)
        .accessibilityIdentifier("library.sort")
    }
}

/// Refresh of the library in a menu, without the pull.
struct R9LibraryRefreshButton: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        Button("Refresh", systemImage: "arrow.triangle.2.circlepath") {
            Task { await vault.refreshLibrary() }
        }
        .disabled(vault.isSyncing)
        .accessibilityValue(ui.isRefreshing ? "Refreshing" : "")
    }
}
