import SwiftUI

/// The first value for an empty vault (`ui::first_steps`): paste a credential, add a
/// login, or import from 1Password. The empty state of the list, not a wizard: the first
/// credential ends it. Connecting an agent stays in Agents.
struct FirstStepsView: View {
    @Environment(VaultModel.self) private var model

    var body: some View {
        ContentUnavailableView {
            Label("No Credentials Yet", systemImage: "key")
        } description: {
            Text("Paste an API key, a .env file, or a database URL. Agents use a credential without seeing its value.")
        } actions: {
            VStack(spacing: 8) {
                Button("Paste a Credential…") { model.newCredential(.paste) }
                    .buttonStyle(.borderedProminent)
                Button("Add a Login…") { model.newCredential(.login) }
                Button("Import from 1Password…") { model.importFromOnePassword() }
            }
        }
    }
}
