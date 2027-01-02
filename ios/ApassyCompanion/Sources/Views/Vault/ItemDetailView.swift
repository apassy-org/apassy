import ApassyVaultKit
import SwiftUI
import UniformTypeIdentifiers

/// The screen of one item, from a route. It makes the model once.
struct ItemDetailScreen: View {
    let id: UInt64
    @Environment(VaultModel.self) private var vault

    var body: some View {
        ItemDetailView(model: ItemDetailModel(id: id, vault: vault))
    }
}

/// A credential as one surface (design system 0.9): the identity, the secrets with their own actions,
/// folders, the people, agent access, and the last use; then the plain facts and history. Edit, Move, and
/// More are at the right of the bar.
struct ItemDetailView: View {
    @State private var model: ItemDetailModel
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @Environment(\.dismiss) private var dismiss
    @State private var confirmingDelete = false
    /// The removal that the owner asked for, as it was said to them.
    @State private var pendingPasskeyRemoval: PasskeyRemovalPlan?
    /// A weaker option that the owner chose, until they answer its question.
    @State private var pendingOption: OptionQuestion?
    @State private var showsHistory = false
    @State private var showsAgentAccess = false
    @State private var choosesExportFolder = false
    @Environment(RootModel.self) private var root: RootModel?

    init(model: ItemDetailModel) {
        _model = State(initialValue: model)
    }

    var body: some View {
        content
            // The identity row has the name of the item.
            .navigationTitle("Item details")
            .navigationBarTitleDisplayMode(.inline)
            .r9BarLine()
            // As in the design: the detail has the whole screen, and Back leads to the tabs.
            .toolbarVisibility(.hidden, for: .tabBar)
            .toolbar { toolbar }
            .task(id: vault.itemsVersion) { await model.load() }
            .onChange(of: vault.revealEpoch) { model.dropSecrets() }
            .onDisappear { model.dropSecrets() }
            .fullScreenCover(
                item: Binding(get: { model.largeType }, set: { if $0 == nil { model.closeLargeType() } })
            ) { large in
                LargeTypeView(largeType: large) { model.closeLargeType() }
            }
            .fullScreenCover(
                item: Binding(get: { model.filePreview }, set: { if $0 == nil { model.closeFilePreview() } })
            ) { preview in
                R9DetailFilePreview(preview: preview) { model.closeFilePreview() }
            }
            // The owner chooses the folder first; the file is read and written after that.
            .fileImporter(isPresented: $choosesExportFolder, allowedContentTypes: [.folder]) { result in
                switch result {
                case .success(let folder): Task { await model.exportFile(to: folder) }
                case .failure: model.exportFailed()
                }
            }
            // Alerts: a dialog of iOS 26 shows no Cancel.
            .alert("Delete “\(model.title)”?", isPresented: $confirmingDelete) {
                Button("Delete", role: .destructive) {
                    Task {
                        if await model.delete() { dismiss() }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(model.deleteMessage(others: knownOthers?.count))
            }
            .alert(
                pendingPasskeyRemoval?.dialogTitle ?? "",
                isPresented: Binding(
                    get: { pendingPasskeyRemoval != nil }, set: { if !$0 { pendingPasskeyRemoval = nil } }),
                presenting: pendingPasskeyRemoval
            ) { plan in
                Button(plan.actionTitle, role: .destructive) {
                    Task {
                        if await model.removePasskey(plan), plan.deletesLogin, model.isGone { dismiss() }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { plan in
                Text(model.passkeyMessage(plan, others: knownOthers?.count))
            }
            .alert(
                pendingOption?.title ?? "",
                isPresented: Binding(get: { pendingOption != nil }, set: { if !$0 { pendingOption = nil } }),
                presenting: pendingOption
            ) { question in
                Button(question.action, role: .destructive) { Task { await model.apply(question) } }
                Button("Cancel", role: .cancel) {}
            } message: { question in
                Text(question.message)
            }
            #if targetEnvironment(simulator)
                .task(id: model.detail?.id) { await demoReveal() }
            #endif
    }

    @ViewBuilder
    private var content: some View {
        if model.isGone {
            ContentUnavailableView(
                "This item is not in the vault", systemImage: "trash",
                description: Text("It was deleted on this iPhone or on a Mac."))
        } else if let detail = model.detail {
            let fields = R9DetailFields(detail: detail)
            ScrollViewReader { proxy in
                List {
                    Group {
                        R9DetailHeader(
                            detail: detail, vaultName: vault.vault?.name, folder: onlyFolder,
                            isFavorite: model.isFavorite
                        )
                        .listRowSeparator(.hidden, edges: .top)
                        if let conflict = model.conflict { conflictBanner(conflict) }
                        if detail.row.archived { archivedRow }
                        rows(fields.primary, of: detail, fields)
                        if detail.template == .file {
                            if let added = VaultText.date(detail.row.addedAt) {
                                addedRow(added)
                            }
                            rows(fields.fileName, of: detail, fields)
                            R9DetailFileActions(model: model) { choosesExportFolder = true }
                        }
                        if let passkey = detail.passkey { passkeyRows(passkey) }
                        if fields.isCompact {
                            compactAgentAccess(detail)
                            if vault.hasFolders { foldersRow(detail.row) }
                            sharingRow(detail.row)
                        } else {
                            if vault.hasFolders { foldersRow(detail.row) }
                            sharingRow(detail.row)
                            agentAccess(detail)
                            lastUsed
                        }
                        rows(fields.secondary, of: detail, fields)
                        if let variable = fields.looseVariable { variableRow(variable) }
                        if !detail.notes.isEmpty { notes(detail.notes) }
                        if !detail.row.tags.isEmpty { tags(detail.row.tags) }
                        history(detail.row)
                    }
                    .r9DetailRow()
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .environment(\.defaultMinListRowHeight, R9.rowHeight)
                #if targetEnvironment(simulator)
                    .task(id: detail.id) {
                        guard ui.demoOptions else { return }
                        ui.demoOptions = false
                        showsAgentAccess = true
                        try? await Task.sleep(for: .milliseconds(400))
                        proxy.scrollTo("options", anchor: .center)
                    }
                #endif
            }
            .r9SurfaceBackground()
        } else if let error = model.loadError {
            ContentUnavailableView {
                Label("Apassy cannot open this item", systemImage: "exclamationmark.triangle")
            } description: {
                Text(error)
            } actions: {
                Button("Try again") { Task { await model.load() } }
                    .buttonStyle(R9SmallButtonStyle())
            }
        } else {
            ProgressView()
        }
    }

    private func rows(_ rows: [ItemDetailRow], of detail: ItemDetail, _ fields: R9DetailFields) -> some View {
        ForEach(rows) { row in
            if detail.template == .note, row.part == R9Template.note.main {
                R9DetailNoteRow(field: row.field, model: model)
            } else if row.field.role == .publicKey,
                let type = CredentialLooks.sshKeyType(publicKey: row.field.value ?? "")
            {
                R9DetailPublicKey(field: row.field, type: type, model: model)
            } else {
                FieldRow(
                    field: row.field, model: model, variable: fields.variable(of: row.field),
                    note: fields.note(of: row.field), row: row, isCompact: fields.isCompact)
            }
        }
    }

    /// As the facts of the file above it.
    private func addedRow(_ date: Date) -> some View {
        HStack(spacing: 12) {
            Text("Added").modifier(R9FieldName())
            Spacer(minLength: 0)
            Text(date, format: .dateTime.day().month().year())
        }
        .foregroundStyle(R9.fg)
        .frame(minHeight: 40)
        .accessibilityElement(children: .combine)
    }

    /// The name of the folder for the header; nil for none and for several.
    private var onlyFolder: String? {
        let places = model.folderPlaces
        guard places.count == 1, let folder = places[0].folder else { return nil }
        return vault.folderTree.folder(folder)?.name
    }

    /// The variable that agent processes get. Plain: a tap copies it.
    private func variableRow(_ envName: String) -> some View {
        Button {
            vault.copyPlain(envName)
        } label: {
            LabeledContent {
                Text(envName)
                    .font(.footnote.monospaced())
                    .foregroundStyle(R9.mut)
                    .lineLimit(1)
                    .truncationMode(.middle)
            } label: {
                Text("Variable").foregroundStyle(R9.fg)
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityHint("Copies the variable")
        .contextMenu {
            Button("Copy", systemImage: "square.on.square") { vault.copyPlain(envName) }
        }
    }

    /// Every folder of the credential in one row (or "No folder"). A tap opens the changes of one
    /// folder at a time: the others stay.
    private func foldersRow(_ row: ItemRow) -> some View {
        let places = model.folderPlaces
        return Menu {
            Button("Move…", systemImage: "folder") { move(row) }
            if !vault.folderTree.folders.isEmpty {
                Button("Add to Folder…", systemImage: "folder.badge.plus") { ui.sheet = .addItemToFolder(row) }
            }
            ForEach(places) { place in
                if let folder = place.folder {
                    Button("Remove from \(place.title)", systemImage: "folder.badge.minus") {
                        Task { await vault.removeFromFolder(row.id, folder: folder) }
                    }
                }
            }
        } label: {
            R9DetailLinkLabel(
                symbol: "folder", title: "Folders", value: places.map(\.title).joined(separator: ", "))
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .accessibilityHint("Moves, adds, or removes the folder")
    }

    /// The move itself asks which of several folders the item leaves, and only when it stays in the
    /// vault: a move to another vault takes it out of all of them.
    private func move(_ row: ItemRow) {
        let places = model.folderPlaces
        ui.sheet = .moveItem(row, from: places.count == 1 ? places[0].folder : nil)
    }

    private func sharingRow(_ row: ItemRow) -> some View {
        Button {
            ui.sheet = .sharing(.item(row.id))
        } label: {
            R9DetailLinkLabel(
                symbol: "person.2", title: "Who has access", value: othersLabel, people: others.map(\.name))
        }
        .buttonStyle(.plain)
        .accessibilityHint("Shows the people and the public links")
        .task(id: vault.currentSession) { await ui.audiences.load(vault) }
    }

    /// The other people of the vault: they all have the item. Empty also when they are not known.
    private var others: [SharingPerson] { knownOthers ?? [] }

    private var knownOthers: [SharingPerson]? { vault.vault.flatMap { ui.audiences.others(in: $0.id) } }

    /// No claim while the people are not known.
    private var othersLabel: String {
        switch knownOthers?.count {
        case nil: "Check access"
        case 0?: "Only you"
        case 1?: "You and 1 person"
        case let count?: "You and \(count) people"
        }
    }

    /// The agent access of a structured item and of an SSH key in two short lines. It opens the same
    /// options as the row of the other items.
    @ViewBuilder
    private func compactAgentAccess(_ detail: ItemDetail) -> some View {
        if CredentialOptions.isAvailable(detail) {
            Button {
                showsAgentAccess.toggle()
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: R9RowIcon.spacing) {
                    R9RowIcon("checkmark.shield")
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Agent access  \(Text(agentSummary(detail)).foregroundStyle(R9.fg))")
                        lastUsedText
                    }
                    .modifier(R9SmallText())
                    .foregroundStyle(R9.mut)
                    Spacer(minLength: 0)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityValue(showsAgentAccess ? "Expanded" : "Collapsed")
            .id("options")
            if showsAgentAccess {
                options(detail)
                if root?.agents != nil { allAgentsButton("All agents") }
            }
        } else {
            agentAccess(detail)
            lastUsed
        }
    }

    /// What agents may do with the credential: its own options, and the way to all agents.
    @ViewBuilder
    private func agentAccess(_ detail: ItemDetail) -> some View {
        if CredentialOptions.isAvailable(detail) {
            R9DetailDisclosureRow(
                symbol: "checkmark.shield", title: "Agent access", subtitle: agentSummary(detail), ink: R9.link,
                isExpanded: $showsAgentAccess
            )
            .id("options")
            if showsAgentAccess {
                options(detail)
                if root?.agents != nil { allAgentsButton("All agents") }
            }
        } else if root?.agents != nil {
            allAgentsButton("Agent access")
        }
    }

    private func agentSummary(_ detail: ItemDetail) -> String {
        if detail.row.archived { return "Agents cannot use an archived credential" }
        return detail.alwaysAsk == true ? "Asks you every time" : "May be used without asking you"
    }

    private func allAgentsButton(_ title: String) -> some View {
        Button {
            ui.sheet = .agentAccess
        } label: {
            R9DetailLinkLabel(symbol: "cpu", title: title)
        }
        .buttonStyle(.plain)
    }

    /// "Always ask me" and the environment. A change that weakens the checks says so first
    /// (`OptionQuestion`), then asks the owner; a stricter one does neither.
    private func options(_ detail: ItemDetail) -> some View {
        let shown = CredentialOptions.shownEnvironment(detail)
        return Group {
            Toggle(
                "Always ask me",
                isOn: Binding(
                    get: { detail.alwaysAsk ?? false },
                    set: { on in
                        if !on, let question = model.question(for: .alwaysAskOff) {
                            pendingOption = question
                        } else {
                            Task { await model.setAlwaysAsk(on) }
                        }
                    }))
            Picker(
                "Environment",
                selection: Binding<CredentialEnvironment?>(
                    get: { shown },
                    set: { chosen in
                        guard let chosen else { return }
                        if let question = model.question(for: .environment(chosen)) {
                            pendingOption = question
                        } else {
                            Task { await model.setEnvironment(chosen) }
                        }
                    })
            ) {
                if shown == nil {
                    Text(CredentialOptions.unsetLabel(detail)).tag(CredentialEnvironment?.none)
                }
                ForEach(CredentialEnvironment.allCases) { environment in
                    Text(environment.label).tag(CredentialEnvironment?.some(environment))
                }
            }
            footnote(
                "With “Always ask me”, each use by an agent waits for you. A less strict choice, or the first environment, needs Face ID or your passphrase."
            )
        }
        .disabled(model.isSavingOptions)
    }

    private func footnote(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.footnote)
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func notes(_ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            R9SectionHeader("Notes")
            Text(verbatim: text)
                .foregroundStyle(R9.fg)
                .textSelection(.enabled)
        }
    }

    private func tags(_ tags: [String]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            R9SectionHeader("Tags")
            FlowLayout(spacing: 8) {
                ForEach(tags, id: \.self) { tag in
                    TagChip(text: tag)
                }
            }
        }
    }

    /// The passkey: what it signs in to, never its key. The key has no reveal, copy, or large
    /// type; it leaves the vault as a signature, or through the system export to another app
    /// after the owner check.
    @ViewBuilder
    private func passkeyRows(_ passkey: PasskeySummary) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Passkey").foregroundStyle(R9.fg).accessibilityAddTraits(.isHeader)
            footnote(PasskeyRemovalPlan.footer(website: passkey.rpID))
        }
        LabeledContent("Website", value: passkey.rpID)
        if !passkey.userName.isEmpty {
            LabeledContent("Account", value: passkey.userName)
        }
        if !passkey.userDisplayName.isEmpty, passkey.userDisplayName != passkey.userName {
            LabeledContent("Display name", value: passkey.userDisplayName)
        }
        LabeledContent("Passkey ID", value: VaultText.shortID(passkey.credentialID))
            .accessibilityHint("The first characters of the ID of the passkey, to tell it apart.")
        if let plan = model.passkeyRemovalPlan {
            Button(plan.actionTitle, systemImage: plan.systemImage, role: .destructive) {
                pendingPasskeyRemoval = plan
            }
            .foregroundStyle(R9.bad)
        }
    }

    /// Which of the two versions this is, what differs, and the ways to end the conflict.
    @ViewBuilder
    private func conflictBanner(_ conflict: ItemConflict) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(R9.warn)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(conflict.title).font(.callout.weight(.semibold))
                Text(conflict.message).font(.callout)
            }
            .foregroundStyle(R9.fg)
            .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("item.conflict")
        if conflict.canCompare {
            NavigationLink(value: VaultRoute.duplicates(vault: vault.vault?.id)) {
                Label("Compare in Duplicates", systemImage: "square.on.square")
            }
            .accessibilityIdentifier("item.compare")
        }
        if let other = conflict.other {
            NavigationLink(value: VaultRoute.item(other.id, vault: vault.vault?.id)) {
                Label("Open “\(other.title)”", systemImage: "arrow.uturn.backward")
            }
        }
    }

    private var archivedRow: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                archivedText.lineLimit(1)
                Spacer(minLength: 0)
                restoreButton
            }
            VStack(alignment: .leading, spacing: 4) {
                archivedText
                restoreButton
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var archivedText: some View { Text("In the archive").foregroundStyle(R9.fg) }

    private var restoreButton: some View {
        Button("Restore") { setArchived(false) }
            .buttonStyle(R9SmallButtonStyle())
            .accessibilityIdentifier("item.restore")
    }

    private func setArchived(_ archived: Bool) {
        Task {
            if let note = await model.setArchived(archived) { Toast.shared.show(note, seconds: 4) }
        }
    }

    private var lastUsed: some View {
        HStack(spacing: R9RowIcon.spacing) {
            R9RowIcon("clock")
            lastUsedText
        }
        .modifier(R9SmallText())
        .foregroundStyle(R9.mut)
        // The line below the row is as wide as the row.
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var lastUsedText: Text {
        guard let date = VaultText.date(model.usedAt) else { return Text("Never used") }
        return Text("Last used \(date, format: .relative(presentation: .named))")
    }

    @ViewBuilder
    private func timeRow(_ label: String, _ seconds: Int64?) -> some View {
        LabeledContent(label) {
            if let date = VaultText.date(seconds) {
                Text(date, format: .relative(presentation: .named))
            } else {
                Text("Never")
            }
        }
    }

    @ViewBuilder
    private func history(_ row: ItemRow) -> some View {
        R9DetailDisclosureRow(symbol: "clock.arrow.circlepath", title: "History", isExpanded: $showsHistory)
            .onChange(of: showsHistory) { _, shows in
                if shows, model.history == nil { Task { await model.loadHistory() } }
            }
        if showsHistory {
            timeRow("Added", row.addedAt)
            timeRow("Changed", row.changedAt)
            if let events = model.history {
                if events.isEmpty {
                    Text("No history yet.")
                        .foregroundStyle(R9.mut)
                }
                ForEach(Array(events.enumerated()), id: \.offset) { _, event in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(event.detail).foregroundStyle(R9.fg)
                        Text(
                            Date(timeIntervalSince1970: TimeInterval(event.at)),
                            format: .relative(presentation: .named)
                        )
                        .font(.caption)
                        .foregroundStyle(R9.mut)
                    }
                    .accessibilityElement(children: .combine)
                }
            } else {
                ProgressView()
            }
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        // The header row has the name of the item, so the bar has room for the actions. The title stays
        // for VoiceOver and the back button.
        ToolbarItem(placement: .principal) { Color.clear.frame(width: 1, height: 1).accessibilityHidden(true) }
        if let detail = model.detail {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button("Edit") { ui.sheet = .edit(detail) }
                if vault.offersMove {
                    Button("Move…") { move(detail.row) }
                }
                Menu {
                    if !detail.row.archived {
                        Button(
                            model.isFavorite ? "Remove from favorites" : "Favorite",
                            systemImage: model.isFavorite ? "star.slash" : "star"
                        ) { model.toggleFavorite() }
                    }
                    Button(
                        detail.row.archived ? "Restore" : "Archive",
                        systemImage: detail.row.archived ? "tray.and.arrow.up" : "archivebox"
                    ) { setArchived(!detail.row.archived) }
                    Divider()
                    if let plan = model.passkeyRemovalPlan {
                        Button(plan.actionTitle, systemImage: plan.systemImage, role: .destructive) {
                            pendingPasskeyRemoval = plan
                        }
                    }
                    if model.offersDelete {
                        Button("Delete", systemImage: "trash", role: .destructive) { confirmingDelete = true }
                    }
                } label: {
                    Label("More", systemImage: "ellipsis")
                }
            }
        }
    }

    #if targetEnvironment(simulator)
        private func demoReveal() async {
            guard let field = model.detail?.fields.first(where: { $0.secret && $0.role != .totp }) else { return }
            if ui.demoLargeType {
                ui.demoLargeType = false
                await model.showLargeType(field)
                return
            }
            guard ui.demoReveal else { return }
            ui.demoReveal = false
            await model.reveal(field)
            if let code = model.detail?.fields.first(where: { $0.role == .totp }) { await model.showCode(code) }
        }
    #endif
}

/// A tag as a chip.
struct TagChip: View {
    let text: String
    var onRemove: (() -> Void)?

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: "tag")
                .font(.caption2)
                .accessibilityHidden(true)
            Text(text)
                .font(.subheadline)
            if let onRemove {
                Button(action: onRemove) {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(R9.mut)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Remove the tag \(text)")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(R9.selection, in: .capsule)
    }
}

// MARK: - Fields

/// One field: plain (tap to copy), secret (reveal and copy after the owner check), a one-time
/// password, a website, or a key in several lines.
struct FieldRow: View {
    let field: FieldView
    let model: ItemDetailModel
    /// The environment variable that gets this field.
    var variable: String?
    /// Tells apart a field that has the label of another field.
    var note: String?
    /// How the type of the item shows the value. Copy and large type use the stored value.
    var row: ItemDetailRow?
    /// The mask of a secret stands beside its name.
    var isCompact = false
    @Environment(\.openURL) private var openURL
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(VaultModel.self) private var vault

    private var name: String { R9DetailFields.label(field) }

    var body: some View {
        Group {
            if field.role == .totp {
                TotpRow(field: field, model: model)
            } else if field.secret {
                secretRow
            } else {
                plainRow
            }
        }
        .contextMenu { menu }
    }

    @ViewBuilder
    private var label: some View {
        Text(verbatim: name).modifier(R9FieldName()).foregroundStyle(R9.fg)
        if let note {
            Text(verbatim: note).font(.footnote).foregroundStyle(R9.mut)
        }
        if let variable {
            Text(verbatim: variable).font(.footnote.monospaced()).foregroundStyle(R9.mut)
        }
    }

    /// "Expires soon" or "Expired", always in words.
    @ViewBuilder
    private var expiry: some View {
        switch row?.expiry() {
        case .soon: Text(verbatim: "Expires soon").font(.footnote).foregroundStyle(R9.warn)
        case .expired: Text(verbatim: "Expired").font(.footnote).foregroundStyle(R9.bad)
        default: EmptyView()
        }
    }

    private func shown(_ value: String) -> String { row?.display(value) ?? value }

    /// The value, then what belongs to it: the network of a card stands after its issuer as its mark.
    private var plainValue: Text {
        let value = Text(verbatim: shown(field.value ?? "")).foregroundStyle(ink)
        guard let aside = row?.aside, !aside.isEmpty else { return value }
        let mark = Text(verbatim: aside.uppercased()).font(.subheadline.weight(.heavy)).foregroundStyle(R9.mut)
        return Text("\(value)  \(mark)")
    }

    private var spokenValue: String {
        [shown(field.value ?? ""), row?.aside ?? ""].filter { !$0.isEmpty }.joined(separator: ", ")
    }

    private var ink: Color { field.role == .website ? R9.link : R9.fg }

    /// A short value stands at the right of its name; a key, and large text, go below it.
    private var plainRow: some View {
        let below = field.multiline || typeSize.isAccessibilitySize
        let layout =
            below
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 3))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        return HStack(alignment: .center, spacing: 12) {
            Button {
                Task { await model.copy(field) }
            } label: {
                layout {
                    VStack(alignment: .leading, spacing: 2) { label }
                    if !below { Spacer(minLength: 0) }
                    VStack(alignment: below ? .leading : .trailing, spacing: 2) {
                        if field.multiline {
                            KeyBlock(text: field.value ?? "")
                        } else {
                            plainValue
                                .accessibilityLabel(spokenValue)
                                .multilineTextAlignment(below ? .leading : .trailing)
                                .lineLimit(3)
                        }
                        expiry
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityHint("Copies the \(VaultText.phrase(name))")
            if field.role == .website, let url = VaultText.websiteURL(field.value ?? "") {
                R9DetailIconButton(symbol: "safari", label: "Open \(VaultText.host(field.value ?? ""))") {
                    openURL(url)
                }
            }
            // The date of a card is typed into forms as often as its number.
            if row?.part?.format == .month {
                R9DetailIconButton(symbol: "square.on.square", label: "Copy the \(VaultText.phrase(name))") {
                    Task { await model.copy(field) }
                }
            }
        }
    }

    /// The name, then the value or its mask with Show and Copy of this field only. A shown value has
    /// the full width.
    private var secretRow: some View {
        let beside = isCompact && variable == nil && !typeSize.isAccessibilitySize && model.revealed[field.name] == nil
        return Group {
            if beside {
                HStack(alignment: .center, spacing: 4) {
                    VStack(alignment: .leading, spacing: 2) { label }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    HiddenSecret()
                    actions
                }
            } else {
                VStack(alignment: .leading, spacing: 2) {
                    label
                    HStack(alignment: .center, spacing: 4) {
                        value.frame(maxWidth: .infinity, alignment: .leading)
                        actions
                    }
                }
            }
        }
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder
    private var value: some View {
        if let value = model.revealed[field.name] {
            if row?.isProse == true {
                Text(verbatim: value).fixedSize(horizontal: false, vertical: true)
            } else if field.multiline || value.contains(where: \.isNewline) {
                KeyBlock(text: value, colored: true)
            } else {
                Text(SecretText.attributed(shown(value)))
                    .font(.body.monospaced())
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            HiddenSecret(isLarge: true)
        }
    }

    @ViewBuilder
    private var actions: some View {
        if model.working.contains(field.name) { ProgressView() }
        R9DetailIconButton(
            symbol: model.isRevealed(field) ? "eye.slash" : "eye",
            label: "\(model.isRevealed(field) ? "Hide" : "Show") the \(VaultText.phrase(name))",
            ink: isCompact ? R9.mut : R9.link
        ) {
            if model.isRevealed(field) { model.hide(field) } else { Task { await model.reveal(field) } }
        }
        R9DetailIconButton(symbol: "square.on.square", label: "Copy the \(VaultText.phrase(name))") {
            Task { await model.copy(field) }
        }
    }

    @ViewBuilder
    private var menu: some View {
        if field.role == .totp {
            Button("Copy code", systemImage: "square.on.square") { Task { await model.copyCode(field) } }
        } else {
            Button("Copy", systemImage: "square.on.square") { Task { await model.copy(field) } }
            if field.secret {
                if model.isRevealed(field) {
                    Button("Hide", systemImage: "eye.slash") { model.hide(field) }
                } else {
                    Button("Show", systemImage: "eye") { Task { await model.reveal(field) } }
                }
            }
            Button("Large type", systemImage: "textformat.size.larger") { Task { await model.showLargeType(field) } }
            if field.role == .website, let url = VaultText.websiteURL(field.value ?? "") {
                Button("Open", systemImage: "safari") { openURL(url) }
            }
            if let variable {
                Button("Copy variable", systemImage: "terminal") { vault.copyPlain(variable) }
            }
        }
    }
}

/// The public key of an SSH key: its type, Copy, and the fingerprint to compare. A long press shows
/// the whole key.
struct R9DetailPublicKey: View {
    let field: FieldView
    let type: String
    let model: ItemDetailModel
    @Environment(VaultModel.self) private var vault
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout =
            typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 12))
        VStack(alignment: .leading, spacing: 8) {
            layout {
                HStack(spacing: 9) {
                    Image("icon-vault").resizable().scaledToFit().frame(width: 20, height: 20)
                        .foregroundStyle(R9.link).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Public key").fontWeight(.semibold).foregroundStyle(R9.fg)
                        Text(verbatim: type).font(.subheadline).foregroundStyle(R9.mut)
                    }
                }
                .accessibilityElement(children: .combine)
                .frame(maxWidth: .infinity, alignment: .leading)
                Button {
                    Task { await model.copy(field) }
                } label: {
                    R9ButtonLabel("Copy public key", symbol: "square.on.square")
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .fixedSize(horizontal: !typeSize.isAccessibilitySize, vertical: true)
            }
            .padding(.top, 8)
            if let fingerprint = CredentialLooks.fingerprint(publicKey: field.value ?? "") {
                HStack(spacing: 8) {
                    Text("Fingerprint").foregroundStyle(R9.mut)
                    Text(verbatim: fingerprint)
                        .font(.footnote.monospaced())
                        .foregroundStyle(R9.fg)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .frame(maxWidth: 170, alignment: .leading)
                    R9DetailIconButton(symbol: "square.on.square", label: "Copy the fingerprint", ink: R9.fg) {
                        vault.copyPlain(fingerprint)
                    }
                }
                .font(.subheadline)
            }
        }
        .contextMenu {
            Button("Large type", systemImage: "textformat.size.larger") { Task { await model.showLargeType(field) } }
        }
        .accessibilityElement(children: .contain)
    }
}

/// A key in several lines, monospaced, in a block that scrolls sideways.
struct KeyBlock: View {
    let text: String
    var colored = false

    var body: some View {
        ScrollView(.horizontal) {
            Group {
                if colored { Text(SecretText.attributed(text)) } else { Text(text) }
            }
            .font(.footnote.monospaced())
            .fixedSize()
            .padding(10)
        }
        .background(R9.raised, in: .rect(cornerRadius: 10, style: .continuous))
    }
}

/// A one-time password: hidden until the owner check, then the live code with a countdown. The
/// next code comes from the core when the period ends, while the item is on the screen.
struct TotpRow: View {
    let field: FieldView
    let model: ItemDetailModel
    @ScaledMetric(relativeTo: .title2) private var ring: CGFloat = 26

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: R9DetailFields.label(field)).foregroundStyle(R9.fg)
            HStack(spacing: 4) {
                Group {
                    if let shown = model.codes[field.name] {
                        Text(VaultText.groupedCode(shown.code.code))
                            .font(.title2.monospacedDigit().weight(.semibold))
                            .foregroundStyle(R9.link)
                            .accessibilityLabel(VaultText.spokenCode(shown.code.code))
                    } else {
                        Text(verbatim: "••• •••")
                            .font(.title2.monospaced())
                            .foregroundStyle(R9.mut)
                            .accessibilityLabel("hidden")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if model.working.contains(field.name) { ProgressView() }
                if let shown = model.codes[field.name] {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        countdown(shown, at: context.date)
                    }
                    R9DetailIconButton(symbol: "eye.slash", label: "Hide the one-time password") {
                        model.hideCode(field)
                    }
                } else {
                    R9DetailIconButton(symbol: "eye", label: "Show the one-time password") {
                        Task { await model.showCode(field) }
                    }
                }
                R9DetailIconButton(symbol: "square.on.square", label: "Copy the one-time password") {
                    Task { await model.copyCode(field) }
                }
            }
        }
        .accessibilityElement(children: .contain)
        .task(id: model.codes[field.name] != nil) {
            if model.codes[field.name] != nil { await model.runCode(field) }
        }
    }

    private func countdown(_ shown: ItemDetailModel.ShownCode, at date: Date) -> some View {
        let left = shown.remaining(at: date)
        let period = Double(max(1, shown.code.period))
        return ZStack {
            Circle()
                .stroke(R9.edge, lineWidth: 3)
            Circle()
                .trim(from: 0, to: left / period)
                .stroke(left < 6 ? R9.warn : R9.link, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 1), value: left)
            Text("\(Int(left.rounded(.up)))")
                .font(.caption2.monospacedDigit().weight(.semibold))
        }
        .frame(width: ring, height: ring)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(Int(left.rounded(.up))) seconds left")
    }
}

// MARK: - Large type

/// A value across the screen, one character per cell with its position, so it can be typed on
/// another device.
struct LargeTypeView: View {
    let largeType: ItemDetailModel.LargeType
    let close: () -> Void

    private let columns = [GridItem(.adaptive(minimum: 52), spacing: 8)]

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVGrid(columns: columns, spacing: 8) {
                    ForEach(Array(largeType.value.enumerated()), id: \.offset) { index, character in
                        cell(index: index, character: character)
                    }
                }
                .padding()
            }
            .navigationTitle(largeType.label)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close, action: close)
                }
            }
        }
    }

    private func cell(index: Int, character: Character) -> some View {
        let kind = VaultText.characterClass(character)
        return VStack(spacing: 4) {
            Text(kind == .space ? "␣" : String(character))
                .font(.system(size: 34, weight: .medium, design: .monospaced))
                .foregroundStyle(color(kind))
                .minimumScaleFactor(0.5)
            Text("\(index + 1)")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(R9.mut)
        }
        .frame(maxWidth: .infinity, minHeight: 64)
        .background(R9.raised, in: .rect(cornerRadius: 10, style: .continuous))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(index + 1): \(kind == .space ? "space" : String(character))")
    }

    private func color(_ kind: VaultText.CharacterClass) -> Color {
        switch kind {
        case .digit: R9.link
        case .symbol: R9.warn
        case .space: R9.mut
        case .letter: R9.fg
        }
    }
}
