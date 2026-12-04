import SwiftUI

/// The detail column: the selected credential, the actions on several selected ones, or
/// with none the notices of the vault.
struct ItemDetailView: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.undoManager) private var undoManager

    var body: some View {
        @Bindable var model = model
        Group {
            if model.selection.count > 1 {
                ManySelectedView(ids: model.selection)
            } else if let detail = model.detail, model.selection == [detail.id] {
                CredentialDetailForm(detail: detail)
                    .toolbar { DetailToolbar(model: model, undoManager: undoManager, detail: detail) }
            } else if model.selection.isEmpty {
                OverviewView()
            } else {
                ProgressView()
            }
        }
        .sheet(item: $model.editing) { form in
            CredentialEditView(form: form)
        }
        .confirmationDialog(
            model.confirmingPasskey?.passkey?.hasPassword == false ? "Delete This Login?" : "Remove This Passkey?",
            isPresented: Binding(get: { model.confirmingPasskey != nil }, set: { if !$0 { model.confirmingPasskey = nil } }),
            presenting: model.confirmingPasskey
        ) { detail in
            Button(detail.passkey?.hasPassword == false ? "Delete Login" : "Remove Passkey", role: .destructive) {
                Task { await model.removePasskey(detail) }
            }
        } message: { detail in
            if detail.passkey?.hasPassword == false {
                Text("“\(detail.name)” has a passkey and no password, so Apassy deletes the whole login: the passkey, notes, website, one-time passwords, custom details, agent access, and history, here and on your other devices. You can’t undo this. To keep the fields, add a password or archive the login.")
            } else {
                Text("Apassy deletes the passkey of “\(detail.name)”. The password and the other fields stay. Remove it on the website too. You can’t undo this.")
            }
        }
    }
}

/// Edit (⌘E) and the ⋯ menu of a credential.
private struct DetailToolbar: ToolbarContent {
    let model: VaultModel
    let undoManager: UndoManager?
    let detail: ItemDetail

    var body: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Menu {
                Button("Move to Folder…") { model.folderAction = .init(mode: .move, ids: [detail.id]) }
                if detail.canAddFolder {
                    Button("Add to Folder…") { model.folderAction = .init(mode: .add, ids: [detail.id]) }
                }
                if model.canRemoveFromThisFolder([detail.id]) {
                    Button("Remove from This Folder") {
                        Task { await model.removeFromThisFolder([detail.id], undoManager: undoManager) }
                    }
                }
                if detail.canAddDetail {
                    Button("Add Custom Detail…") { Task { await model.openEdit(detail.id, addDetail: true) } }
                }
                Button("Share…") { model.sharing = .item(detail.id) }
                Button(model.showingHistory ? "Hide History" : "Show History") { Task { await model.toggleHistory() } }
                Divider()
                if detail.archived {
                    Button("Restore from Archive…") { Task { await model.unarchive(detail.id) } }
                } else {
                    Button("Archive…") { model.confirmingArchive = detail }
                }
                Button("Delete…", role: .destructive) { model.confirmingDelete = detail }
            } label: {
                Label("More", systemImage: "ellipsis.circle")
            }
            .help("More actions for this credential")
            // ⌘E is the Edit command of the Item menu.
            Button("Edit") { Task { await model.openEdit(detail.id) } }
                .help("Edit the credential (⌘E)")
        }
    }
}

/// The page of one credential, as a grouped form.
private struct CredentialDetailForm: View {
    @Environment(VaultModel.self) private var model
    let detail: ItemDetail
    @State private var allUses = false

    var body: some View {
        Form {
            Section {} header: { DetailHeader(detail: detail) }
            notices
            fields
            if !detail.notes.isEmpty {
                Section("Notes") {
                    Text(detail.notes).textSelection(.enabled)
                }
            }
            if let passkey = detail.passkey { passkeySection(passkey) }
            Section {
                LabeledContent(detail.folders.count > 1 ? "Folders" : "Folder") {
                    HStack {
                        Text(detail.folderLabel)
                        Button("Move…") { model.folderAction = .init(mode: .move, ids: [detail.id]) }
                            .controlSize(.small)
                    }
                }
            }
            agentSections
            if let history = detail.history { historySections(history) }
            let imported = detail.details.filter(\.imported)
            if !imported.isEmpty {
                Section {
                    DisclosureGroup("Import Details") {
                        ForEach(imported, id: \.self) { line in detailRow(line) }
                    }
                }
            }
            if !detail.footer.isEmpty {
                Section {} footer: {
                    Text(detail.footer)
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                        .frame(maxWidth: .infinity)
                }
            }
        }
        .formStyle(.grouped)
        .task(id: detail.codeShown) {
            // A shown code changes with the clock: read it again each second.
            while detail.codeShown, !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                await model.loadDetail()
            }
        }
    }

    // MARK: Notices

    @ViewBuilder private var notices: some View {
        if let conflict = detail.conflict {
            Section {
                NoticeRow(symbol: "exclamationmark.triangle.fill", tint: .orange, title: conflict.title, text: conflict.text) {
                    ForEach(conflict.links, id: \.self) { link in
                        Button(link.name) { model.selection = [link.id] }
                    }
                }
            }
        }
        if detail.archived {
            Section {
                NoticeRow(symbol: "archivebox.fill", tint: .secondary, title: "Archived",
                          text: "Agents can’t use this credential. It stays in the vault, and a search finds it.") {
                    Button("Restore from Archive…") { Task { await model.unarchive(detail.id) } }
                }
            }
        }
        if let review = detail.review {
            Section {
                NoticeRow(symbol: "exclamationmark.triangle.fill", tint: .orange, title: "Review After Restore", text: review.note) {
                    Button("Confirm Settings…") { Task { await model.confirmReview(detail.id) } }
                }
                ForEach(review.rows, id: \.self) { row in
                    LabeledContent(row.label, value: row.value)
                }
            }
        }
        if let question = detail.environmentQuestion {
            Section {
                NoticeRow(symbol: "exclamationmark.triangle.fill", tint: .orange, title: "Is This a Development Key?", text: question) {
                    Button("Development") { Task { await model.setEnvironment(detail, "development") } }
                    Button("Production") { Task { await model.setEnvironment(detail, "production") } }
                }
            }
        }
    }

    // MARK: Fields

    @ViewBuilder private var fields: some View {
        Section {
            if !detail.username.isEmpty {
                LabeledContent("Username") {
                    HStack(spacing: 8) {
                        Text(detail.username).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                        RowButton("Copy Username", symbol: "doc.on.doc") { model.copyUsername(detail.username) }
                    }
                }
            }
            ForEach(detail.secrets, id: \.self) { secret in
                SecretRow(label: secret.label, value: secret.value, copyable: secret.copyable, revealed: detail.revealed,
                          toggle: { Task { await model.toggleReveal(detail) } },
                          copy: { Task { await model.copy(detail, field: secret.name) } })
            }
            ForEach(detail.codes, id: \.self) { code in codeRow(code) }
            if let variable = detail.variable {
                LabeledContent("Variable") {
                    Text(variable).font(.body.monospaced()).textSelection(.enabled)
                }
            }
            if detail.addWebsite {
                LabeledContent("Website") {
                    Button("Add Website…") { Task { await model.openEdit(detail.id) } }
                        .buttonStyle(.link)
                        .help("Type the address of its login page. Browser filling needs it.")
                }
            }
            if let link = detail.websiteLink, let url = URL(string: link.url) {
                LabeledContent("Website") {
                    Link(link.host, destination: url).help(link.url)
                }
            } else {
                PlainRow("Website", detail.website)
            }
            PlainRow("Host", detail.host)
            PlainRow("Database", detail.databaseName)
            PlainRow("Public key", detail.publicLabel)
            PlainRow("Service", detail.service)
            PlainRow("Project", detail.project)
            ForEach(detail.details.filter { !$0.imported }, id: \.self) { line in detailRow(line) }
        } footer: {
            if let note = detail.note {
                Text(note).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func detailRow(_ line: ItemDetail.Detail) -> some View {
        if line.setupKey {
            LabeledContent(line.label) {
                Text("Hidden for safety. Edit the credential to store it as a one-time password.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        } else if line.hidden {
            SecretRow(label: line.label, value: line.revealed, copyable: line.copyable, revealed: detail.revealed,
                      toggle: { Task { await model.toggleReveal(detail) } },
                      copy: { Task { await model.copy(detail, field: line.name) } })
        } else {
            PlainRow(line.label, line.value ?? "")
        }
    }

    private func codeRow(_ code: ItemDetail.Code) -> some View {
        LabeledContent(code.label) {
            HStack(spacing: 8) {
                if let digits = code.code {
                    Text(digits)
                        .font(.title3.monospacedDigit())
                        .textSelection(.enabled)
                    Text("\(code.left) s")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(code.left <= 5 ? .orange : .secondary)
                        .accessibilityLabel("\(code.left) seconds left")
                    RowButton("Hide Code", symbol: "eye.slash") { Task { await model.hideCode(detail, field: code.name) } }
                } else if let error = code.error {
                    Text(error).font(.callout).foregroundStyle(.red)
                    RowButton("Hide Code", symbol: "eye.slash") { Task { await model.hideCode(detail, field: code.name) } }
                } else {
                    Masked()
                    RowButton("Show Code", symbol: "eye") { Task { await model.showCode(detail, field: code.name) } }
                }
                RowButton("Copy Code", symbol: "doc.on.doc") { Task { await model.copyCode(detail, field: code.name) } }
            }
        }
    }

    private func passkeySection(_ passkey: ItemDetail.Passkey) -> some View {
        Section {
            PlainRow("Website", passkey.website)
            PlainRow("Account", passkey.account)
            if passkey.displayName != passkey.account { PlainRow("Display name", passkey.displayName) }
            PlainRow("Credential ID", passkey.credentialId)
            Button(passkey.hasPassword ? "Remove Passkey…" : "Delete Login…", role: .destructive) {
                model.confirmingPasskey = detail
            }
        } header: {
            Text("Passkey")
        } footer: {
            Text("The private key stays in the vault. Apassy can’t show it, copy it, or set it up again.")
        }
    }

    // MARK: Agents

    @ViewBuilder private var agentSections: some View {
        if !detail.uses.isEmpty {
            Section {
                ForEach(allUses ? detail.uses : Array(detail.uses.prefix(3))) { use in UseRow(use: use) }
                if detail.uses.count > 3 {
                    Button(allUses ? "Show Less" : "Show All") { allUses.toggle() }
                        .buttonStyle(.link)
                }
            } header: {
                Text("Agent Use")
            }
        }
        if !detail.scopes.isEmpty {
            Section {
                ForEach(detail.scopes) { scope in
                    LabeledContent {
                        Button("Remove") { Task { await model.removeScope(scope) } }
                    } label: {
                        Text(scope.title)
                        Text(scope.exact ? "\(scope.line) · only this exact command" : scope.line)
                    }
                }
            } header: {
                Text("Stored Bouncer Scopes")
            } footer: {
                Text("Legacy records. The bouncer now evaluates each use; these scopes have no effect.")
            }
        }
        if !detail.rules.isEmpty {
            Section("Rules from Your Answers") {
                ForEach(Array(detail.rules.enumerated()), id: \.offset) { index, rule in
                    LabeledContent {
                        Button(rule.checked ? "Remove…" : "Remove") { Task { await model.removeRule(detail, at: index) } }
                    } label: {
                        Text(rule.title)
                        if let line = rule.line { Text(line) }
                    }
                }
            }
        }
        if let access = detail.access {
            Section {
                Toggle(isOn: Binding(get: { access.alwaysAsk }, set: { on in Task { await model.setAlwaysAsk(detail, on: on) } })) {
                    Text("Always Ask Me")
                    if access.alwaysAsk { Text(access.alwaysAskNote) }
                }
                .help(access.alwaysAskNote)
                Picker(selection: Binding(
                    get: { access.canChooseEnvironment ? access.environment.lowercased() : "" },
                    set: { chosen in if !chosen.isEmpty { Task { await model.setEnvironment(detail, chosen) } } }
                )) {
                    if !["production", "staging", "development", "local"].contains(access.environment.lowercased()) {
                        Text(access.environment).tag(access.canChooseEnvironment ? access.environment.lowercased() : "")
                    }
                    Text("Production").tag("production")
                    Text("Staging").tag("staging")
                    Text("Development").tag("development")
                    Text("Local").tag("local")
                } label: {
                    Text("Environment")
                    if let note = access.environmentNote { Text(note) }
                }
                .disabled(!access.canChooseEnvironment)
                LabeledContent {
                    Text(access.hosts.count == 1 ? access.hosts[0] : access.hosts.isEmpty ? "Not set" : "\(access.hosts.count) hosts")
                        .help(access.hosts.joined(separator: ", "))
                } label: {
                    Text("Hosts and Risk")
                    if let note = access.hostsNote { Text(note) }
                }
                if let declaration = access.declaration {
                    LabeledContent("Declaration", value: declaration)
                }
            } header: {
                Text("Agent Access")
            } footer: {
                Text(access.status)
            }
        }
    }

    @ViewBuilder private func historySections(_ history: ItemDetail.History) -> some View {
        Section("History") {
            if history.events.isEmpty { Text("No changes yet.").foregroundStyle(.secondary) }
            ForEach(history.events) { event in
                LabeledContent {
                    Text(event.when)
                } label: {
                    Text(event.text)
                    if let line = event.detail { Text(line) }
                }
            }
        }
        Section("Agent Requests") {
            if history.requests.isEmpty { Text("No agent asked for this credential yet.").foregroundStyle(.secondary) }
            ForEach(history.requests) { request in
                LabeledContent {
                    Text("\(request.decision) · \(request.when)")
                } label: {
                    Text(request.agent)
                    Text(request.reason.isEmpty ? request.operation : "\(request.operation) · \(request.reason)")
                }
            }
        }
    }
}

/// The header of a credential: its tile, its name, its provider and kind, and its caps.
private struct DetailHeader: View {
    let detail: ItemDetail

    var body: some View {
        HStack(spacing: 14) {
            ProviderTile(name: detail.name, service: detail.provider ?? detail.service, kind: detail.kind, size: 52)
            VStack(alignment: .leading, spacing: 4) {
                Text(detail.name)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(detail.subtitle)
                    .foregroundStyle(.secondary)
                if detail.cap != nil || detail.archived {
                    HStack(spacing: 6) {
                        if let cap = detail.cap { Cap(text: cap.label, red: cap.production) }
                        if detail.archived { Cap(text: "Archived", red: false) }
                    }
                }
            }
            Spacer()
        }
        .textCase(nil)
        .padding(.bottom, 4)
    }
}

/// A small label in a capsule: red for production, gray for the others.
private struct Cap: View {
    let text: String
    let red: Bool

    var body: some View {
        Text(text)
            .font(.caption.weight(.medium))
            .foregroundStyle(red ? Color.white : Color.secondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(red ? AnyShapeStyle(Color.red) : AnyShapeStyle(.quaternary), in: Capsule())
    }
}

/// A notice inside the form: a symbol, a title and a line, and its buttons.
private struct NoticeRow<Actions: View>: View {
    let symbol: String
    let tint: Color
    let title: String
    let text: String
    @ViewBuilder let actions: Actions

    init(symbol: String, tint: Color, title: String, text: String, @ViewBuilder actions: () -> Actions) {
        self.symbol = symbol
        self.tint = tint
        self.title = title
        self.text = text
        self.actions = actions()
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol)
                .foregroundStyle(tint)
                .font(.title3)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(title).fontWeight(.semibold)
                Text(text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack { actions }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 2)
    }
}

/// A secret value: masked, or the value the owner revealed; the eye shows or hides the
/// values of the credential (with the owner check), and Copy asks for its own check.
private struct SecretRow: View {
    let label: String
    let value: String?
    let copyable: Bool
    let revealed: Bool
    let toggle: () -> Void
    let copy: () -> Void

    var body: some View {
        LabeledContent(label) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if let value {
                    if value.count > 120 || value.contains("\n") {
                        ScrollView {
                            Text(value)
                                .font(.callout.monospaced())
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 160)
                    } else {
                        Text(value).font(.body.monospaced()).textSelection(.enabled)
                    }
                } else {
                    Masked()
                }
                RowButton(revealed ? "Hide Values" : "Show Values", symbol: revealed ? "eye.slash" : "eye", action: toggle)
                if copyable {
                    RowButton("Copy \(label)", symbol: "doc.on.doc", action: copy)
                }
            }
        }
    }
}

private struct Masked: View {
    var body: some View {
        Text(verbatim: "••••••••••••")
            .foregroundStyle(.secondary)
            .accessibilityLabel("Hidden")
    }
}

/// An icon button of a row, with its name for VoiceOver and as its help.
private struct RowButton: View {
    let title: String
    let symbol: String
    let action: () -> Void

    init(_ title: String, symbol: String, action: @escaping () -> Void) {
        self.title = title
        self.symbol = symbol
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: symbol).labelStyle(.iconOnly)
        }
        .buttonStyle(.borderless)
        .help(title)
    }
}

/// A row with a value the owner can select; no row for an empty value.
private struct PlainRow: View {
    let label: String
    let value: String

    init(_ label: String, _ value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        if !value.isEmpty {
            LabeledContent(label) {
                Text(value).textSelection(.enabled)
            }
        }
    }
}

/// One use by an agent: how it ended, who, the command, and when.
private struct UseRow: View {
    let use: ItemDetail.Use

    var body: some View {
        LabeledContent {
            Text(use.when)
        } label: {
            Label {
                Text(use.who)
                Text("\(use.command) · \(use.outcome)")
            } icon: {
                Image(systemName: symbol)
                    .foregroundStyle(tint)
                    .accessibilityLabel(use.outcome)
            }
        }
    }

    private var symbol: String {
        switch use.mark {
        case "owner": "person.crop.circle.fill"
        case "refused": "xmark.circle.fill"
        case "timed_out": "clock.fill"
        default: "checkmark.circle.fill"
        }
    }

    private var tint: Color {
        switch use.mark {
        case "owner": .blue
        case "refused": .red
        case "timed_out": .orange
        default: .green
        }
    }
}

/// Several selected credentials: what they can do together.
private struct ManySelectedView: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.undoManager) private var undoManager
    let ids: Set<UInt64>

    var body: some View {
        ContentUnavailableView {
            Label("\(ids.count) Credentials Selected", systemImage: "square.stack.3d.up")
        } description: {
            Text("Move them together, or add them to another folder.")
        } actions: {
            Button("Move to Folder…") { model.folderAction = .init(mode: .move, ids: ids.sorted()) }
            if !model.listing.folders.isEmpty {
                Button("Add to Folder…") { model.folderAction = .init(mode: .add, ids: ids.sorted()) }
            }
            if model.canRemoveFromThisFolder(ids) {
                Button("Remove from This Folder") {
                    Task { await model.removeFromThisFolder(ids.sorted(), undoManager: undoManager) }
                }
            }
        }
    }
}

/// No credential selected: the review and conflict notices, then the empty state.
private struct OverviewView: View {
    @Environment(VaultModel.self) private var model

    var body: some View {
        VStack(spacing: 0) {
            if !model.listing.review.isEmpty || model.conflictCount > 0 {
                Form {
                    if !model.listing.review.isEmpty {
                        Section {
                            NoticeRow(symbol: "exclamationmark.triangle.fill", tint: .orange, title: "Review After Restore",
                                      text: "This vault came from a backup. Agents can’t use these credentials until you confirm their agent settings. The restore also revoked every agent: connect them again.") {
                                EmptyView()
                            }
                            ForEach(model.listing.review, id: \.self) { item in
                                Button(item.name) { model.selection = [item.id] }
                                    .buttonStyle(.link)
                            }
                        }
                    }
                    if model.conflictCount > 0 {
                        Section {
                            NoticeRow(symbol: "exclamationmark.triangle.fill", tint: .orange,
                                      title: "Review Conflicting Changes (\(model.conflictCount))",
                                      text: "Sync kept another version in an archived conflict copy. Agents can’t use that copy.") {
                                Button("Review Conflicting Changes") {
                                    model.search = ""
                                    model.filter = .conflicts
                                }
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .scrollDisabled(true)
                .frame(maxHeight: 320)
            }
            ContentUnavailableView("No Credential Selected", systemImage: "key",
                                   description: Text("Select a credential in the list."))
        }
    }
}
