import SwiftUI

/// "View options" of the library: folder rows, and how a folder opens. A change shows at once.
struct R9LibraryOptionsView: View {
    @Environment(VaultUI.self) private var ui
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        @Bindable var ui = ui
        NavigationStack {
            Form {
                Section {
                    Toggle("Show folders", isOn: $ui.libraryOptions.showsFolders)
                        .tint(R9.blue)
                } footer: {
                    Text("Without folders, each item still shows once with its location.")
                }
                Section("Open folders") {
                    Picker("Open folders", selection: $ui.libraryOptions.expandsFolders) {
                        Text("Expand in list").tag(true)
                        Text("Open separately").tag(false)
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                }
                .disabled(!ui.libraryOptions.showsFolders)
            }
            .navigationTitle("View options")
            .navigationBarTitleDisplayMode(.inline)
            .safeAreaInset(edge: .bottom) {
                Button("Done") { dismiss() }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .padding(.horizontal, R9.inset)
                    .padding(.vertical, 12)
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }
}
