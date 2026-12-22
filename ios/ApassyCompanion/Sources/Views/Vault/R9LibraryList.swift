import ApassyVaultKit
import SwiftUI
import UIKit

/// The folders and items of the library as one list: the Vault root, "All credentials", and a
/// folder. A short pull at the top shows the search field above the list, a longer pull also
/// refreshes. Neither changes the filter. The Refresh button and the Search tab need no gesture.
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
    @State private var expanded: Set<LibraryID> = []

    private var options: LibraryOptions {
        var options = ui.libraryOptions
        if !offersFolders { options.showsFolders = false }
        return options
    }

    /// How far past its edge the list must be, when the finger lifts, to show or hide the field.
    private static let searchPull: CGFloat = 24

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
            if showsSearch {
                R9LibrarySearchBar(
                    text: $filter.text, isEditing: $isEditingSearch,
                    prompt: showsFolderRows ? "Search items and folders" : "Search items",
                    onCancel: { setShowsSearch(false) }
                )
                .fixedSize(horizontal: false, vertical: true)
                // The system bar has a margin of 8 points around its field.
                .padding(.horizontal, R9.inset - 8)
                .transition(.opacity)
            }
            R9LibraryFilterBar(
                filter: $filter, sort: $ui.libraryOptions.sort, tags: library.tags, offersFolders: showsFolderRows,
                count: count,
                onOptions: scope == .all && offersFolders ? { ui.sheet = .libraryOptions } : nil,
                onSearch: { setShowsSearch(true) })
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
        .environment(\.defaultMinListRowHeight, R9.rowHeight)
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.immediately)
        .refreshable { await vault.refreshLibrary() }
        // When the finger lifts, not during the pull: the way to the refresh stays that of the system.
        .onScrollPhaseChange { old, new, context in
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
            ContentUnavailableView {
                Label("No items match", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("Nothing here has this type and this tag.")
            } actions: {
                Button("Show all items") { filter = LibraryFilter() }
                    .buttonStyle(.bordered)
            }
        } else if case .folder(let uuid, let vaultID) = scope {
            ContentUnavailableView {
                Label("No credentials in this folder", systemImage: "folder")
            } actions: {
                NewCredentialButton(folder: uuid, vaultID: vaultID)
            }
        } else {
            ContentUnavailableView {
                Label("No credentials yet", systemImage: "key")
            } description: {
                Text("Use New Credential to add a login, paste a key, or import from your Mac.")
            } actions: {
                NewCredentialButton(folder: nil, vaultID: library.onlyVaultID)
            }
        }
    }
}

/// The system search bar above a library list. It never takes the keyboard by itself.
private struct R9LibrarySearchBar: UIViewRepresentable {
    @Binding var text: String
    @Binding var isEditing: Bool
    let prompt: String
    /// Cancel cleared the text and closed the keyboard.
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> UISearchBar {
        let bar = UISearchBar()
        bar.searchBarStyle = .minimal
        bar.delegate = context.coordinator
        return bar
    }

    func updateUIView(_ bar: UISearchBar, context: Context) {
        context.coordinator.parent = self
        if bar.text != text { bar.text = text }
        if bar.placeholder != prompt { bar.placeholder = prompt }
    }

    @MainActor
    final class Coordinator: NSObject, UISearchBarDelegate {
        var parent: R9LibrarySearchBar

        init(_ parent: R9LibrarySearchBar) { self.parent = parent }

        func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
            parent.text = searchText
        }

        func searchBarTextDidBeginEditing(_ searchBar: UISearchBar) {
            parent.isEditing = true
            searchBar.setShowsCancelButton(true, animated: true)
        }

        func searchBarTextDidEndEditing(_ searchBar: UISearchBar) {
            parent.isEditing = false
            searchBar.setShowsCancelButton(false, animated: true)
        }

        func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
            searchBar.resignFirstResponder()
        }

        func searchBarCancelButtonClicked(_ searchBar: UISearchBar) {
            searchBar.text = ""
            parent.text = ""
            searchBar.resignFirstResponder()
            parent.onCancel()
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
                    Image(systemName: "slider.horizontal.3")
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
        .padding(.trailing, onOptions == nil ? R9.inset : 8)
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
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(R9.mut)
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
                    .lineLimit(1)
                Image(systemName: "arrow.up.arrow.down")
                    .font(.footnote)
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
    @Environment(VaultModel.self) private var vault

    var body: some View {
        Button {
            Task { await vault.refreshLibrary() }
        } label: {
            Label("Refresh", systemImage: "arrow.clockwise")
        }
        .disabled(vault.isSyncing)
    }
}
