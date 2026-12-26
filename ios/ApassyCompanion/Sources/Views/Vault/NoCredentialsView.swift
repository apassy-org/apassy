import SwiftUI

/// The open vaults have no item: the way to the first one.
struct NoCredentialsView: View {
    /// The vault for the new item; nil: the owner chooses it.
    let vaultID: String?

    var body: some View {
        ContentUnavailableView {
            Label("No credentials yet", systemImage: "key")
        } description: {
            Text("Use New Credential to add a login, paste a key, or import from your Mac.")
        } actions: {
            NewCredentialButton(folder: nil, vaultID: vaultID).buttonStyle(R9PrimaryButtonStyle())
        }
    }
}
