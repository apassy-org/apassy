import SwiftUI

/// The edit sheet of a credential. A sheet, not an edit mode of the detail: the save is
/// one transaction at the revision the sheet opened with, secret inputs are write-only
/// ("Unchanged" keeps the stored value), and the page keeps its live parts (revealed
/// values, codes, agent rules) apart from unsaved text. Return saves; Cancel (Esc) asks
/// before it discards typed changes.
struct CredentialEditView: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let form: EditForm

    /// One custom detail of the form. A hidden value is typed in `secret`.
    private struct Row: Identifiable, Equatable {
        let id = UUID()
        var label: String
        var value: String
        var hidden: Bool
        var stored: String?
        var locked: Bool
        var secret = ""
    }

    @State private var name = ""
    @State private var fields: [String: String] = [:]
    @State private var secrets: [String: String] = [:]
    @State private var service = ""
    @State private var project = ""
    @State private var notes = ""
    @State private var rows: [Row] = []
    @State private var loaded = false
    @State private var saving = false
    @State private var message: String?
    @State private var confirmingDiscard = false

    var body: some View {
        VStack(spacing: 0) {
            Text("Edit “\(form.name)”")
                .font(.headline)
                .lineLimit(2)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 20)
                .padding(.top, 18)
            Form {
                Section {
                    // `axis: .vertical`: a single-line field takes its text's width in a
                    // grouped form and grew past the row; this one wraps inside it.
                    TextField("Name", text: $name, axis: .vertical)
                        .lineLimit(1...3)
                    ForEach(form.fields, id: \.key) { field in
                        TextField(field.label, text: fieldBinding(field.key), prompt: placeholder(field.key), axis: .vertical)
                            .lineLimit(1...3)
                    }
                } header: {
                    Text(form.kindLabel)
                }
                Section {
                    ForEach(form.secrets, id: \.key) { secret in
                        SecureField(secret.label, text: secretBinding(secret.key),
                                    prompt: Text(form.passkeyOnly || secret.key == "key_passphrase" ? "Optional" : "Unchanged"))
                    }
                } header: {
                    Text("Secret")
                } footer: {
                    Text(form.passkeyOnly
                         ? "This login signs in with a passkey. A password is optional. Apassy keeps the passkey when you save."
                         : "Leave a field blank to keep its stored value.")
                }
                customDetails
                Section("Agent Settings") {
                    TextField("Service", text: $service, prompt: Text("stripe, github, supabase…"), axis: .vertical)
                        .lineLimit(1...3)
                    TextField("Project", text: $project, prompt: Text("shop"), axis: .vertical)
                        .lineLimit(1...3)
                }
                Section("Notes") {
                    TextEditor(text: $notes)
                        .scrollContentBackground(.hidden)
                        .frame(minHeight: 60)
                        .accessibilityLabel("Notes")
                }
            }
            .formStyle(.grouped)
            // A bar of its own: the form scrolls above it, never under the buttons.
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    if let message {
                        Label(message, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                            .lineLimit(2)
                    }
                    Spacer()
                    Button("Cancel", role: .cancel, action: cancel)
                        .keyboardShortcut(.cancelAction)
                    Button("Save", action: save)
                        .keyboardShortcut(.defaultAction)
                        .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || saving)
                }
            }
        }
        .frame(minWidth: 460, idealWidth: 500, minHeight: 420, idealHeight: 600)
        .presentationSizing(.fitted)
        .navigationTitle("Edit Credential")
        .interactiveDismissDisabled(dirty)
        .onAppear(perform: load)
        .onDisappear(perform: erase)
        .confirmationDialog("Discard Changes?", isPresented: $confirmingDiscard) {
            Button("Discard", role: .destructive) { dismiss() }
            Button("Keep Editing", role: .cancel) {}
        } message: {
            Text("The changes are not saved. Discard removes the text that you typed.")
        }
    }

    @ViewBuilder private var customDetails: some View {
        Section {
            ForEach($rows) { $row in
                HStack(spacing: 8) {
                    TextField("Name", text: $row.label, prompt: Text("Name"))
                        .labelsHidden()
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 140)
                    Group {
                        if row.hidden {
                            SecureField("Value", text: $row.secret, prompt: Text(row.stored != nil ? "Unchanged" : "Value"))
                        } else {
                            TextField("Value", text: $row.value, prompt: Text("Value"))
                        }
                    }
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    Toggle("Hidden", isOn: Binding(get: { row.hidden }, set: { setHidden(&row, $0) }))
                        .toggleStyle(.checkbox)
                        .disabled(row.locked)
                        .help(row.locked ? "A one-time password is always hidden." : "Hidden: masked, and showing it needs the owner check.")
                    Button {
                        rows.removeAll { $0.id == row.id }
                    } label: {
                        Label("Remove \(row.label.isEmpty ? "Detail" : row.label)", systemImage: "minus.circle")
                            .labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderless)
                    .help("Remove this detail")
                }
            }
            if rows.count < form.maxDetails {
                HStack {
                    Button("Add Custom Detail") {
                        rows.append(Row(label: "", value: "", hidden: false, stored: nil, locked: false))
                    }
                    if form.kind == "login", !rows.contains(where: { $0.locked }) {
                        Button("Add One-Time Password") {
                            rows.append(Row(label: form.otpLabel, value: "", hidden: true, stored: nil, locked: true))
                        }
                    }
                }
                .buttonStyle(.link)
            }
        } header: {
            Text("Custom Details")
        } footer: {
            if rows.contains(where: { $0.locked }) {
                Text("Paste the setup key or the otpauth:// link of the website for a one-time password.")
            }
        }
    }

    private var dirty: Bool {
        guard loaded else { return false }
        return name != form.name || service != form.service || project != form.project || notes != form.notes
            || form.fields.contains { fields[$0.key] != $0.value }
            || secrets.values.contains { !$0.isEmpty }
            || rows.map { EditForm.CustomDetail(label: $0.label, value: $0.value, hidden: $0.hidden, stored: $0.stored, locked: $0.locked) } != form.details
            || rows.contains { !$0.secret.isEmpty }
    }

    private func load() {
        guard !loaded else { return }
        name = form.name
        fields = Dictionary(uniqueKeysWithValues: form.fields.map { ($0.key, $0.value) })
        service = form.service
        project = form.project
        notes = form.notes
        rows = form.details.map { Row(label: $0.label, value: $0.value, hidden: $0.hidden, stored: $0.stored, locked: $0.locked) }
        loaded = true
    }

    /// The typed secrets leave the sheet with it (best effort: a Swift string cannot be
    /// erased).
    private func erase() {
        secrets = [:]
        for index in rows.indices { rows[index].secret = "" }
    }

    /// A typed value moves with the switch, so the owner does not type it again.
    private func setHidden(_ row: inout Row, _ hidden: Bool) {
        guard hidden != row.hidden, !row.locked else { return }
        if hidden {
            row.secret = row.value.trimmingCharacters(in: .whitespaces)
            row.value = ""
        } else {
            row.value = row.secret
            row.secret = ""
            row.stored = nil
        }
        row.hidden = hidden
    }

    private func cancel() {
        if dirty { confirmingDiscard = true } else { dismiss() }
    }

    private func save() {
        guard !saving, !name.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        saving = true
        message = nil
        var request: [String: JSONValue] = [
            "id": JSONValue(form.id), "revision": JSONValue(form.revision), "name": .string(name),
            "service": .string(service), "project": .string(project), "notes": .string(notes),
            "details": .array(rows.map { row in
                ["label": .string(row.label), "value": .string(row.value), "hidden": .bool(row.hidden), "stored": JSONValue(row.stored)]
            }),
            "detail_secrets": .array(rows.map { .string($0.hidden ? $0.secret : "") }),
        ]
        for field in form.fields { request[field.key] = .string(fields[field.key] ?? "") }
        for secret in form.secrets { request[secret.key] = .string(secrets[secret.key] ?? "") }
        Task {
            do {
                try await model.save(request)
            } catch {
                message = (error as? BackendError)?.message ?? "Apassy could not save the credential."
            }
            saving = false
        }
    }

    private func fieldBinding(_ key: String) -> Binding<String> {
        Binding(get: { fields[key] ?? "" }, set: { fields[key] = $0 })
    }

    private func secretBinding(_ key: String) -> Binding<String> {
        Binding(get: { secrets[key] ?? "" }, set: { secrets[key] = $0 })
    }

    private func placeholder(_ key: String) -> Text? {
        switch key {
        case "username": Text(verbatim: "name@example.com")
        case "website": Text(verbatim: "https://example.com/login")
        case "host": Text("db.example.com")
        case "database_name": Text("app")
        case "field_name": Text("webhook_secret")
        case "public_label": Text("Optional")
        default: nil
        }
    }
}
