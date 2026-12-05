import SwiftUI

/// "New Credential" (ADR 0025 §4, ADR 0026 §4): "+" and ⌘N open it on the paste. A paste
/// of a key, a `.env` file, a database URL, or an `otpauth://` link gives one row for
/// each credential that Apassy finds on this Mac; "Login" and "Other" are forms for what
/// a paste does not fit. It saves in the folder of the list unless the owner picks
/// another, then shows the saved credential. No owner check: a new credential moves no
/// authority. The paste shows masked once pasted; a click edits it again.
struct NewCredentialView: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var route = NewCredentialRoute.paste
    /// The folder; "" is the top level.
    @State private var folder = ""
    @State private var saving = false
    @State private var message: String?
    @State private var started = false
    @State private var confirmingDiscard = false

    // The paste.
    @State private var text = ""
    @State private var detection: PasteDetection?
    @State private var titles: [String: String] = [:]
    @State private var skipped: Set<String> = []
    @FocusState private var pasteFocused: Bool

    // The login and other forms.
    @State private var otherKind = "api_key"
    @State private var form: NewForm?
    @State private var name = ""
    @State private var fields: [String: String] = [:]
    @State private var secrets: [String: String] = [:]
    @State private var otp = ""
    @State private var showPassword = false
    @State private var service = ""
    @State private var project = ""
    @State private var notes = ""

    /// Synthetic examples, as the egui sheet offers them: plainly not real values.
    private static let examples: [(label: String, text: String)] = [
        ("API Key", "sk-ant-api03-EXAMPLE0EXAMPLE0EXAMPLE0EXAMPLE0"),
        (".env File", "# .env\nRESEND_API_KEY=re_EXAMPLE0EXAMPLE0\nSTRIPE_SECRET_KEY=sk_test_EXAMPLE0EXAMPLE0\nSENTRY_AUTH_TOKEN=sntrys_EXAMPLE0EXAMPLE0\nDATABASE_PASSWORD=example-pass\n"),
        ("Database URL", "postgres://billing_rw:EXAMPLE0@db.example.com:5432/billing"),
    ]

    var body: some View {
        VStack(spacing: 0) {
            Picker("Kind of Credential", selection: $route) {
                Text("Paste").tag(NewCredentialRoute.paste)
                Text("Login").tag(NewCredentialRoute.login)
                Text("Other").tag(NewCredentialRoute.other)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 280)
            .padding(.top, 16)
            Form {
                if route == .paste { pasteSections } else { itemSections }
            }
            .formStyle(.grouped)
            // A bar of its own: the form scrolls above it, never under the buttons.
            .safeAreaInset(edge: .bottom, spacing: 0) { footer }
        }
        // The paste is short until it finds credentials; the forms need the room.
        .frame(width: 520, height: compact ? (detection?.nothingFound == nil ? 315 : 385) : 580)
        .navigationTitle("New Credential")
        .interactiveDismissDisabled(dirty)
        .onAppear(perform: start)
        .onDisappear(perform: erase)
        .task(id: text) {
            // A short pause, so a fast typist starts one detection.
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled else { return }
            detection = text.isEmpty ? nil : await model.detect(text)
        }
        .task(id: itemKind) {
            guard route != .paste else { return }
            secrets = [:]
            otp = ""
            form = await model.newForm(kind: itemKind)
        }
        .onChange(of: route) { message = nil }
        .confirmationDialog("Discard Changes?", isPresented: $confirmingDiscard) {
            Button("Discard", role: .destructive) { dismiss() }
            Button("Keep Editing", role: .cancel) {}
        } message: {
            Text("The credential is not saved. Discard removes the text that you typed.")
        }
    }

    // MARK: The paste

    private var rows: [PastedRow] { detection?.rows ?? [] }
    private var keptCount: Int { rows.filter { !skipped.contains($0.key) }.count }
    private var editingPaste: Bool { text.isEmpty || pasteFocused }
    private var compact: Bool { route == .paste && rows.isEmpty }

    @ViewBuilder private var pasteSections: some View {
        Section {
            Group {
                if editingPaste {
                    TextEditor(text: $text)
                        .focused($pasteFocused)
                        .accessibilityLabel("Paste a credential")
                        .overlay(alignment: .topLeading) {
                            if text.isEmpty {
                                Text("⌘V")
                                    .foregroundStyle(.tertiary)
                                    .padding(.leading, 5)
                                    .allowsHitTesting(false)
                            }
                        }
                } else {
                    Button { pasteFocused = true } label: {
                        Text(detection?.masked ?? "••••••••")
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Edit the pasted text")
                    .accessibilityLabel("The pasted text, hidden. Edit it")
                }
            }
            .font(.system(.callout, design: .monospaced))
            .frame(height: 110)
            HStack(spacing: 6) {
                Text("Examples:")
                    .foregroundStyle(.secondary)
                ForEach(Self.examples, id: \.label) { example in
                    Button(example.label) {
                        text = example.text
                        pasteFocused = false
                    }
                    .help("Paste the \(example.label.lowercased()) example")
                }
            }
            .controlSize(.small)
            .font(.callout)
        } header: {
            Text("Paste a key, a .env file, a database URL, or an otpauth:// link.")
                .textCase(nil)
        }
        if let nothing = detection?.nothingFound {
            Section {
                Label(nothing, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
        }
        if !rows.isEmpty {
            Section {
                ForEach(rows) { row in
                    PastedRowView(row: row, several: rows.count > 1,
                                  title: Binding(get: { titles[row.key] ?? row.title }, set: { titles[row.key] = $0 }),
                                  kept: Binding(get: { !skipped.contains(row.key) },
                                                set: { if $0 { skipped.remove(row.key) } else { skipped.insert(row.key) } }))
                }
            } footer: {
                Text("Everything else is set automatically.")
            }
        }
    }

    // MARK: The login and other forms

    private var itemKind: String { route == .login ? "login" : route == .other ? otherKind : "" }

    @ViewBuilder private var itemSections: some View {
        if route == .other {
            Section {
                Picker("Kind", selection: $otherKind) {
                    Text("API Key").tag("api_key")
                    Text("SSH Key").tag("ssh_key")
                    Text("Database").tag("database")
                    Text("Other Secret").tag("custom")
                }
            }
        }
        if let form, form.kind == itemKind {
            Section {
                // `axis: .vertical`: a long value wraps inside the row (a single-line field
                // takes its text's width in a grouped form and grew past the row).
                TextField("Name", text: $name, prompt: Text(form.namePlaceholder), axis: .vertical)
                    .lineLimit(1...3)
                ForEach(form.fields, id: \.key) { field in
                    TextField(field.label, text: fieldBinding(field.key), prompt: Text(placeholder(field)), axis: .vertical)
                        .lineLimit(1...3)
                }
            }
            Section("Secret") {
                ForEach(form.secrets, id: \.key) { secret in
                    if secret.key == "password", form.kind == "login" {
                        HStack {
                            Group {
                                if showPassword {
                                    TextField("Password", text: secretBinding(secret.key), prompt: Text("Required"), axis: .vertical)
                                        .lineLimit(1...3)
                                } else {
                                    SecureField("Password", text: secretBinding(secret.key), prompt: Text("Required"))
                                }
                            }
                            Button {
                                showPassword.toggle()
                            } label: {
                                Label(showPassword ? "Hide Password" : "Show Password",
                                      systemImage: showPassword ? "eye.slash" : "eye")
                                    .labelStyle(.iconOnly)
                            }
                            .buttonStyle(.borderless)
                            .help(showPassword ? "Hide the password" : "Show the password")
                        }
                    } else {
                        SecureField(secret.label, text: secretBinding(secret.key),
                                    prompt: Text(secret.optional ? "Optional" : "Required"))
                    }
                }
                if form.otp {
                    SecureField(form.otpLabel, text: $otp, prompt: Text("Optional"))
                        .help("The setup key or the otpauth:// link of the website")
                }
            }
            Section {
                TextField("Service", text: $service, prompt: Text("stripe, github, supabase…"), axis: .vertical)
                    .lineLimit(1...3)
                TextField("Project", text: $project, prompt: Text("shop"), axis: .vertical)
                    .lineLimit(1...3)
            } header: {
                Text("Agent Settings")
            } footer: {
                Text("Optional. Apassy suggests safe agent settings from the service and the project.")
            }
            Section("Notes") {
                TextEditor(text: $notes)
                    .scrollContentBackground(.hidden)
                    .frame(minHeight: 44)
                    .accessibilityLabel("Notes")
            }
        } else {
            Section { ProgressView().frame(maxWidth: .infinity) }
        }
    }

    // MARK: The footer

    private var footer: some View {
        DecisionActionBar {
            Picker("Folder", selection: $folder) {
                Text("No Folder").tag("")
                ForEach(model.folderChoices, id: \.uuid) { choice in
                    Text(choice.path).tag(choice.uuid)
                }
            }
            .fixedSize()
            if let message {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
                    .lineLimit(2)
            }
            Spacer(minLength: 8)
            Button("Cancel", role: .cancel) {
                if dirty { confirmingDiscard = true } else { dismiss() }
            }
            .keyboardShortcut(.cancelAction)
            Button(route == .paste && keptCount > 1 ? "Add \(keptCount)" : "Add", action: save)
                .keyboardShortcut(.defaultAction)
                .disabled(!ready || saving)
        }
    }

    private var ready: Bool {
        switch route {
        case .paste: keptCount > 0
        case .login, .other: form?.kind == itemKind && !name.trimmingCharacters(in: .whitespaces).isEmpty
        }
    }

    /// Typed text of a form: a close asks first. A paste is quick to make again.
    private var dirty: Bool {
        route != .paste && (!name.isEmpty || fields.values.contains { !$0.isEmpty } || secrets.values.contains { !$0.isEmpty }
            || !otp.isEmpty || !service.isEmpty || !project.isEmpty || !notes.isEmpty)
    }

    // MARK: Actions

    private func start() {
        guard !started else { return }
        started = true
        route = model.newRoute
        let place = model.placeFolderID ?? ""
        folder = model.listing.folders.contains { $0.uuid == place } ? place : ""
        if model.app.isDemo { demo() }
        if route == .paste, text.isEmpty {
            // The owner pastes at once, also after ⌘N.
            Task { @MainActor in pasteFocused = true }
        }
    }

    private func save() {
        guard ready, !saving else { return }
        saving = true
        message = nil
        let chosenFolder: JSONValue = folder.isEmpty ? .null : .string(folder)
        Task {
            do {
                if route == .paste {
                    let chosen: [JSONValue] = rows.map { row in
                        ["key": .string(row.key), "title": .string(titles[row.key] ?? row.title), "keep": .bool(!skipped.contains(row.key))]
                    }
                    try await model.addPasted(text: text, rows: chosen, folder: folder.isEmpty ? nil : folder)
                } else {
                    var request: [String: JSONValue] = [
                        "kind": .string(itemKind), "name": .string(name), "service": .string(service),
                        "project": .string(project), "notes": .string(notes), "otp": .string(otp), "folder": chosenFolder,
                    ]
                    for (key, value) in fields { request[key] = .string(value) }
                    for (key, value) in secrets { request[key] = .string(value) }
                    try await model.addItem(request)
                }
                erase()
                dismiss()
            } catch {
                message = (error as? BackendError)?.message ?? "Apassy could not add the credential."
            }
            saving = false
        }
    }

    /// The typed secrets leave the sheet with it (best effort: a Swift string cannot be
    /// erased).
    private func erase() {
        text = ""
        secrets = [:]
        otp = ""
        detection = nil
    }

    private func fieldBinding(_ key: String) -> Binding<String> {
        Binding(get: { fields[key] ?? "" }, set: { fields[key] = $0 })
    }

    private func secretBinding(_ key: String) -> Binding<String> {
        Binding(get: { secrets[key] ?? "" }, set: { secrets[key] = $0 })
    }

    private func placeholder(_ field: NewForm.Input) -> String {
        if field.optional { return "Optional" }
        switch field.key {
        case "username": return "name@example.com"
        case "website": return "https://example.com/login"
        case "host": return "db.example.com"
        case "database_name": return "app"
        case "field_name": return "webhook_secret"
        default: return "Required"
        }
    }

    /// `-ApassyDemoPaste key|env|url`: the sheet with one example pasted, for the snapshot tool.
    private func demo() {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyDemoPaste"), index + 1 < arguments.count else { return }
        let chosen = ["key": 0, "env": 1, "url": 2][arguments[index + 1]] ?? 0
        text = Self.examples[chosen].text
    }
}

/// One credential of a paste: the checkbox of a paste with several, the tile, the title
/// (edited in place), the summary line, and the environment that a signal found.
private struct PastedRowView: View {
    let row: PastedRow
    let several: Bool
    @Binding var title: String
    @Binding var kept: Bool

    var body: some View {
        HStack(spacing: 10) {
            if several {
                Toggle("Add \(title)", isOn: $kept)
                    .toggleStyle(.checkbox)
                    .labelsHidden()
            }
            ProviderTile(name: title, service: row.service, kind: row.kind, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                TextField("Title", text: $title)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .multilineTextAlignment(.leading)
                    .fontWeight(.medium)
                    .accessibilityLabel("Title of \(row.line)")
                Text(row.line)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            if let cap = row.cap {
                if cap.production { ProductionLabel() } else { TagLabel(text: cap.label) }
            }
        }
        .opacity(kept ? 1 : 0.5)
    }
}
