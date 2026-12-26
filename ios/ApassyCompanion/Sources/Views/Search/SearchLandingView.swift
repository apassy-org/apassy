import SwiftUI

/// Search before the owner types: the newest items, then those used last.
struct SearchLandingView: View {
    let library: VaultLibrary

    var body: some View {
        let recents = SearchRecents(library)
        List {
            if library.activeCount == 0 {
                NoCredentialsView(vaultID: library.onlyVaultID).modifier(SearchMessageRow())
            }
            SearchRecentsSection(title: "Recently added", rows: recents.added, showsVault: library.vaults.count > 1)
            SearchRecentsSection(title: "Recently used", rows: recents.used, showsVault: library.vaults.count > 1)
        }
        .modifier(SearchListLook())
    }
}
