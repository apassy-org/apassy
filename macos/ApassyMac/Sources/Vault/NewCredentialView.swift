import SwiftUI

/// A login or an API key, saved in the selected folder.
struct NewCredentialView: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var kind = "login"
    @State private var name = ""
    @State private var username = ""
    @State private var website = ""
    @State private var secret = ""
    @State private var saving = false

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Picker("Kind", selection: $kind) {
                    Text("Login").tag("login")
                    Text("API Key").tag("api_key")
                }
                .pickerStyle(.segmented)
                TextField("Name", text: $name, prompt: Text(kind == "login" ? "GitHub" : "Stripe live"))
                if kind == "login" {
                    TextField("Username", text: $username)
                    TextField("Website", text: $website, prompt: Text("github.com"))
                }
                SecureField(kind == "login" ? "Password" : "Key", text: $secret)
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || secret.isEmpty || saving)
            }
            .padding([.horizontal, .bottom], 20)
        }
        .frame(width: 440)
        .navigationTitle("New Credential")
    }

    private func save() {
        saving = true
        let typed = secret
        secret = ""
        Task {
            let saved = await model.add(kind: kind, name: name, username: kind == "login" ? username : "",
                                        website: kind == "login" ? website : "", secret: typed)
            saving = false
            if saved { dismiss() }
        }
    }
}
