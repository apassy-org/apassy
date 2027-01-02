import SwiftUI

/// The open vaults have no item: the way to the first one.
struct NoCredentialsView: View {
    /// The vault for the new item; nil: the owner chooses it.
    let vaultID: String?

    var body: some View {
        R9EmptyList(
            title: "No credentials yet", symbol: "key", message: "Save a login, a key, a card, or a note.", folder: nil,
            vaultID: vaultID)
    }
}

/// A list without items, and "Add item" into its vault and folder. The button stands below the system
/// view: inside it, a label loses its text and its width.
struct R9EmptyList: View {
    let title: String
    let symbol: String
    var message: String?
    let folder: String?
    let vaultID: String?
    @Environment(VaultUI.self) private var ui

    var body: some View {
        VStack(spacing: 8) {
            ContentUnavailableView {
                Label(title, systemImage: symbol)
            } description: {
                if let message { Text(message) }
            }
            Button {
                ui.sheet = .newCredential(folder: folder, vault: vaultID)
            } label: {
                R9ButtonLabel("Add item", symbol: "plus")
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .accessibilityIdentifier("library.addItem")
        }
        .padding(.bottom, 16)
    }
}
