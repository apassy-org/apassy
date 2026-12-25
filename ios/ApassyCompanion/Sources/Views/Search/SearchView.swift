import SwiftUI

/// The Search tab: every open vault, whatever the filter of the Vault tab. It opens without the
/// keyboard, with the newest items and those used last. The words and the screen on top stay while
/// the owner is on another tab.
struct SearchView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    /// The type and the tag. The words are in `VaultUI`.
    @State private var filter = LibraryFilter()
    @State private var isEditing = false

    var body: some View {
        @Bindable var ui = ui
        let library = vault.openLibrary
        NavigationStack(path: $ui.searchPath) {
            // A stack, not the drawer of the bar, and not `searchable`: that one updated the views
            // without end.
            VStack(spacing: 0) {
                R9SearchField(
                    text: $ui.searchText, isEditing: $isEditing, prompt: "Search items and folders", onDone: {})
                .padding(.horizontal, R9.inset)
                .padding(.top, 5)
                .padding(.bottom, 8)
                if SearchResults.isSearch(ui.searchText) {
                    SearchResultsView(
                        library: library, text: ui.searchText, sort: ui.libraryOptions.sort, filter: $filter)
                } else {
                    SearchLandingView(library: library)
                }
            }
            .background(R9.bg)
            // The tab names the screen. The title stays for the back button and VoiceOver.
            .navigationTitle("Search")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(removing: .title)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { SettingsButton { ui.sheet = .settings } }
            }
            .vaultDestinations()
        }
        // Without words no filter shows, so none may wait for the next search.
        .onChange(of: SearchResults.isSearch(ui.searchText)) { _, searches in
            if !searches { filter = LibraryFilter() }
        }
    }
}
