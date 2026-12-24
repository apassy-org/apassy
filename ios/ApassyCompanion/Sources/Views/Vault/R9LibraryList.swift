import ApassyVaultKit
import SwiftUI

/// The folders and items of the library as one list: the Vault root, "All credentials", and a
/// folder. A short pull at the top shows the search field between the type row and the list, a longer
/// pull also refreshes. Neither changes the filter. The Refresh button and the Search tab need no
/// gesture. The Search tab is the same list with the field always there.
struct R9LibraryList: View {
    let library: VaultLibrary
    var scope = LibraryScope.all
    /// false: a list of items only, whatever the options say.
    var offersFolders = true
    var showsSyncProblem = false
    var footer: String?
    /// The Search tab: the words of its field, and "Done" of it.
    var search: Search?
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var filter = LibraryFilter()
    @State private var showsSearch = false
    @State private var isEditingSearch = false
    /// A finger moves the list.
    @State private var isTouched = false
    @State private var expanded: Set<LibraryID> = []

    struct Search {
        let text: Binding<String>
        let done: () -> Void
    }

    private var options: LibraryOptions {
        var options = ui.libraryOptions
        if search != nil {
            // Folders are found here also while the Vault list does not show them.
            if isSearch { options.showsFolders = true }
            options.expandsFolders = false
        }
        if !offersFolders { options.showsFolders = false }
        return options
    }

    /// How far past its edge the list must be, when the finger lifts, to show or hide the field.
    private static let searchPull: CGFloat = 24

    /// How long the spinner stays after the finger lifts, so that a fast refresh can be seen too.
    private static let refreshRest = Duration.milliseconds(600)

    private var showsFolderRows: Bool { options.showsFolders || scope != .all }

    private var text: Binding<String> { search?.text ?? $filter.text }

    /// The filter with the words of the field that the list has.
    private var current: LibraryFilter {
        var filter = self.filter
        filter.text = text.wrappedValue
        return filter
    }

    var body: some View {
        let entries = library.entries(in: scope, filter: current, options: options, expanded: expanded)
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
            if showsSearch || search != nil {
                R9SearchField(
                    text: text, isEditing: $isEditingSearch,
                    prompt: showsFolderRows ? "Search items and folders" : "Search items",
                    alwaysOffersDone: search != nil,
                    onDone: {
                        if let search { search.done() } else { setShowsSearch(false) }
                    }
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
            if entries.isEmpty, !hasOnlyArchived {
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
            if search != nil, isSearch {
                let archived = library.archived(matching: text.wrappedValue)
                if !archived.isEmpty {
                    R9SectionHeader("Archive")
                        .padding(.top, 12)
                        .listRowInsets(.horizontal, R9.inset)
                        .listRowBackground(R9.bg)
                        .listRowSeparator(.hidden, edges: .bottom)
                    ForEach(archived) { entry in
                        R9LibraryRow(entry: entry, place: LibraryPlace(entry, showsVault: library.vaults.count > 1))
                    }
                }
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
        guard search == nil, filter.text.isEmpty, !isEditingSearch else { return }
        setShowsSearch(false)
    }

    private func setShowsSearch(_ shows: Bool) {
        guard showsSearch != shows else { return }
        withAnimation(reduceMotion ? nil : .snappy) { showsSearch = shows }
    }

    private var isSearch: Bool { !VaultQuery.words(text.wrappedValue).isEmpty }

    private var hasOnlyArchived: Bool {
        search != nil && isSearch && !library.archived(matching: text.wrappedValue).isEmpty
    }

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
        guard VaultLibrary.expandsFolders(in: scope, filter: current, options: options) else { return nil }
        return Binding(
            get: { expanded.contains(entry.id) },
            set: { if $0 { expanded.insert(entry.id) } else { expanded.remove(entry.id) } })
    }

    @ViewBuilder
    private var empty: some View {
        if isSearch {
            ContentUnavailableView.search(text: text.wrappedValue)
        } else if filter.narrows {
            ContentUnavailableView {
                Label("No items match", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("Nothing here has this type and this tag.")
            } actions: {
                Button("Show all items") { filter = LibraryFilter() }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        } else if case .folder(let uuid, let vaultID) = scope {
            ContentUnavailableView {
                Label("No credentials in this folder", systemImage: "folder")
            } actions: {
                NewCredentialButton(folder: uuid, vaultID: vaultID).buttonStyle(R9PrimaryButtonStyle())
            }
        } else {
            ContentUnavailableView {
                Label("No credentials yet", systemImage: "key")
            } description: {
                Text("Use New Credential to add a login, paste a key, or import from your Mac.")
            } actions: {
                NewCredentialButton(folder: nil, vaultID: library.onlyVaultID).buttonStyle(R9PrimaryButtonStyle())
            }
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
    @ScaledMetric(relativeTo: .body) private var typeSize: CGFloat = 16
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
            typeMenu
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

    private var typeLabel: String {
        guard let tag = filter.tag else { return filter.kind.label }
        return filter.kind == .all ? tag : "\(filter.kind.label) · \(tag)"
    }

    private var typeMenu: some View {
        Menu {
            Picker("Type", selection: $filter.kind) {
                Text(LibraryFilter.Kind.all.label).tag(LibraryFilter.Kind.all)
                if offersFolders { typeOption(.folders) }
                ForEach(R9TemplateFilter.allCases) { typeOption(.items($0)) }
            }
            if !tags.isEmpty {
                Picker("Tag", selection: $filter.tag) {
                    Text("All tags").tag(String?.none)
                    ForEach(tags, id: \.self) { tag in
                        Label(tag, systemImage: "tag").tag(String?.some(tag))
                    }
                }
                .pickerStyle(.menu)
            }
        } label: {
            HStack(spacing: 6) {
                Text(typeLabel)
                    .font(.system(size: typeSize, weight: .medium))
                    .lineLimit(1)
                Image(systemName: "chevron.down").font(.system(size: 9, weight: .semibold))
            }
            .foregroundStyle(filter.narrows ? R9.link : R9.fg)
            .frame(minHeight: 44)
            .contentShape(.rect)
        }
        .accessibilityLabel("Type")
        .accessibilityValue("\(typeLabel), \(count == 1 ? "1 result" : "\(count) results")")
        .accessibilityAction(named: "Show search field", onSearch)
        .accessibilityIdentifier("library.type")
    }

    private func typeOption(_ kind: LibraryFilter.Kind) -> some View {
        Label(kind.label, systemImage: kind.symbol).tag(kind)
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

/// Refresh without the pull.
struct R9LibraryRefreshButton: View {
    /// The system sets the size of an icon in a menu.
    var isInMenu = false
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        Button {
            Task { await vault.refreshLibrary() }
        } label: {
            if isInMenu {
                Label("Refresh", systemImage: "arrow.triangle.2.circlepath")
            } else {
                Image("icon-refresh").resizable().scaledToFit().frame(width: 18, height: 18)
            }
        }
        .disabled(vault.isSyncing)
        .accessibilityLabel("Refresh")
        .accessibilityValue(ui.isRefreshing ? "Refreshing" : "")
    }
}
