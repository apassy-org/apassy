import SwiftUI

/// Settings > Export to another app: from which vault, the export of iOS, and how an import starts.
struct ExportSettingsView: View {
    /// Closes the Settings sheet.
    let close: DismissAction
    @Environment(RootModel.self) private var root

    var body: some View {
        if let exchange = root.exchange, let vault = root.vault, vault.hasVault, vault.isUnlocked {
            CredentialExchangeView(model: exchange, mode: .exporting, close: close)
        } else {
            R9Form {
                Section {
                    if root.isDemo {
                        // The demo moves nothing to or from another app.
                        Button("Export to another app") { root.showNotAvailableInDemo() }
                        SettingsNote("Not available in the demo.")
                    } else {
                        Text("Add a vault before you export.").foregroundStyle(R9.mut)
                    }
                }
            }
            .navigationTitle("Export to another app")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
