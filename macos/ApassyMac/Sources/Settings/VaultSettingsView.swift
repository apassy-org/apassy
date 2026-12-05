import SwiftUI

/// Settings > Vault: the vaults with where each lives, folder sync, and backups
/// (`ui::vaults`, the folder part of `ui::sync`, `ui::settings::backup_section`).
struct VaultSettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(SettingsModel.self) private var settings
    let data: SettingsData

    @State private var renaming: SettingsData.Vault?
    @State private var newName = ""
    @State private var removing: SettingsData.Vault?
    @State private var stopping: SettingsData.Vault?
    @State private var replacing = false
    @State private var typingPassphrase = false
    @State private var restoring = false

    private var current: SettingsData.Vault? { data.vaults.first(where: \.current) }

    var body: some View {
        Form {
            if let note = model.state?.start?.listNote {
                Section {
                    // The note and its OK in one row, as the notes of Settings › Connect.
                    LabeledContent {
                        Button("OK") { Task { await settings.act("vault_list_note_close") } }
                    } label: {
                        Label(note, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                }
            }
            vaultsSection
            if data.sync.offered {
                syncSection
            }
            backupSection
        }
        .formStyle(.grouped)
        .alert("Rename “\(renaming?.name ?? "")”", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Name", text: $newName)
            Button("Rename") {
                guard let vault = renaming else { return }
                Task { await settings.act("vault_rename", ["id": .string(vault.id), "name": .string(newName)]) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The name shows in the sidebar and on the unlock screen. The file does not move.")
        }
        .confirmationDialog("Remove “\(removing?.name ?? "")” from the list?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { vault in
            Button("Remove from List", role: .destructive) {
                Task { await settings.act("vault_remove", ["id": .string(vault.id)]) }
            }
        } message: { vault in
            Text("The file stays at \(vault.path); Open Vault File… opens it again. Agents that start later can still open a file outside the Apassy data folder: move or delete it yourself.\(vault.sync.method == "Not synced" ? "" : " Its sync stops; the synced copy stays.")")
        }
        .confirmationDialog("Stop syncing “\(stopping?.name ?? "")”?", isPresented: Binding(get: { stopping != nil }, set: { if !$0 { stopping = nil } }), presenting: stopping) { vault in
            Button("Turn Off", role: .destructive) {
                Task { await settings.act("sync_off", ["id": .string(vault.id)]) }
            }
        } message: { vault in
            Text("Apassy stops merging this vault. The vault on this Mac stays. The synced copy \(vault.sync.file ?? "") stays in \(vault.sync.label ?? "its folder"), and your other Macs keep it.")
        }
        .confirmationDialog("Replace the damaged synced copy?", isPresented: $replacing) {
            Button("Replace", role: .destructive) { Task { await settings.act("sync_replace_damaged") } }
        } message: {
            Text("No Mac can merge the damaged copy. Apassy writes the vault of this Mac in its place. Changes that only the damaged copy had are lost; a change that another Mac still has comes back when it syncs.")
        }
        .sheet(isPresented: $typingPassphrase) {
            SyncPassphraseSheet(vault: current?.name ?? "").scrollContentBackground(.hidden)
        }
        .sheet(isPresented: $restoring) {
            RestoreSheet().scrollContentBackground(.hidden)
        }
        .onAppear {
            // Demo snapshots of the sheets: `-ApassyDemoVaultSheet restore|passphrase`.
            let arguments = CommandLine.arguments
            guard let index = arguments.firstIndex(of: "-ApassyDemoVaultSheet"), index + 1 < arguments.count else { return }
            restoring = arguments[index + 1] == "restore"
            typingPassphrase = arguments[index + 1] == "passphrase"
        }
    }

    // MARK: Vaults

    private var vaultsSection: some View {
        Section {
            ForEach(data.vaults) { vault in
                VaultRow(vault: vault, several: data.vaults.count > 1) { action in
                    switch action {
                    case .rename:
                        newName = vault.name
                        renaming = vault
                    case .remove:
                        removing = vault
                    }
                }
            }
        } header: {
            Text(data.vaults.count > 1 ? "Vaults" : "Vault")
        } footer: {
            // The buttons under the list, as Add Account… of Internet Accounts.
            HStack(alignment: .firstTextBaseline) {
                Text("Opening or creating another vault locks this one first.")
                Spacer()
                Button("Open Vault File…") { Task { await openVaultFile() } }
                Button("New Vault…") { Task { await settings.act("start_step", ["step": "create"]) } }
            }
        }
    }

    private func openVaultFile() async {
        guard let url = await FilePanels.open(title: "Open a Vault File", prompt: "Open") else { return }
        await settings.act("vault_open_file", ["path": .string(url.path)])
    }

    // MARK: Sync

    private var syncSection: some View {
        Section {
            if let notice = data.sync.notice {
                LabeledContent {
                    Button("OK") { Task { await settings.act("sync_notice_close") } }
                } label: {
                    Label(notice.title, systemImage: notice.warning ? "exclamationmark.triangle.fill" : "info.circle.fill")
                        .foregroundStyle(notice.warning ? .orange : .primary)
                    Text(notice.text)
                }
            }
            if let vault = current {
                FolderSyncRow(vault: vault, folders: data.sync.folders) { stopping = vault }
                if !vault.sync.relay, vault.sync.needsPassphrase || vault.sync.damaged || vault.sync.folder != nil {
                    // The state of the sync, its words, and its actions on the trailing side.
                    LabeledContent {
                        HStack {
                            if vault.sync.damaged {
                                Button("Replace with This Mac’s Vault…") { replacing = true }
                            }
                            if vault.sync.needsPassphrase {
                                Button("Type the New Passphrase…") { typingPassphrase = true }
                                    .buttonStyle(.borderedProminent)
                            }
                            if vault.sync.folder != nil {
                                Button("Sync Now") { Task { await settings.act("sync_now") } }
                            }
                        }
                    } label: {
                        if let tag = vault.sync.tag {
                            StatusLabel(text: tag.text, tone: tag.tone)
                        }
                        if let line = vault.sync.line {
                            Text(line)
                        }
                    }
                }
            }
            // Another vault that syncs: it can only stop here; open it to change more.
            ForEach(data.vaults.filter { !$0.current && $0.sync.folder != nil }) { vault in
                LabeledContent {
                    HStack {
                        Text(vault.sync.label ?? vault.sync.method).foregroundStyle(.secondary)
                        Button("Turn Off…") { stopping = vault }
                    }
                } label: {
                    Text(vault.name)
                }
            }
        } header: {
            Text("Sync")
        } footer: {
            Text("An encrypted copy syncs through a folder that your other Macs share, such as iCloud Drive. Agents and your answers stay on each Mac.")
        }
    }

    // MARK: Backup

    private var backupSection: some View {
        Section {
            LabeledContent("Encrypted copy of the vault") {
                Button("Back Up Now…") { Task { await settings.backUp() } }
                    .help("Apassy asks you to confirm. The vault locks after the backup.")
            }
            LabeledContent("Restore from a backup") {
                Button("Restore…") { restoring = true }
                    .help("The backup opens as a new vault. Agents are revoked, and each credential waits for your review.")
            }
        } header: {
            Text("Backup")
        } footer: {
            Text("The vault locks after a backup. Keep backups in a safe place, such as an external disk.")
        }
    }
}

/// One vault: its name, where it lives, and its actions.
private struct VaultRow: View {
    enum Action { case rename, remove }

    @Environment(SettingsModel.self) private var settings
    let vault: SettingsData.Vault
    let several: Bool
    let ask: (Action) -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: vault.missing ? "exclamationmark.lock" : "lock.rectangle")
                .font(.title3)
                .foregroundStyle(vault.missing ? .orange : .secondary)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(vault.name)
                    if vault.current && several {
                        NameBadge("Open")
                    } else if vault.missing {
                        Text("File Missing")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.orange)
                    }
                }
                Text(syncedPlace)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(vault.path)
            }
            Spacer()
            if !vault.current && !vault.missing {
                Button("Open") { Task { await settings.act("vault_switch", ["id": .string(vault.id)]) } }
            }
            Menu {
                actions
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Actions of “\(vault.name)”")
            .accessibilityLabel("Actions of \(vault.name)")
        }
        .contextMenu { actions }
    }

    private var syncedPlace: String {
        vault.sync.method == "Not synced" ? vault.place : "\(vault.place) · \(vault.sync.method)"
    }

    @ViewBuilder
    private var actions: some View {
        Button("Show in Finder") { Task { await settings.act("vault_show_in_finder", ["id": .string(vault.id)]) } }
            .disabled(vault.missing)
        Button("Rename…") { ask(.rename) }
        if vault.current {
            Button("Lock Now") { Task { await settings.act("lock") } }
        } else {
            Button("Open") { Task { await settings.act("vault_switch", ["id": .string(vault.id)]) } }
                .disabled(vault.missing)
            Divider()
            Button("Remove from List…", role: .destructive) { ask(.remove) }
        }
    }
}

/// Folder sync of the open vault: off, a folder that this Mac syncs (iCloud Drive first),
/// or a folder that the owner chooses. A vault on the relay shows its way only.
private struct FolderSyncRow: View {
    @Environment(SettingsModel.self) private var settings
    let vault: SettingsData.Vault
    let folders: [StartSummary.Folder]
    let turnOff: () -> Void

    private static let choose = "\u{1}choose"

    var body: some View {
        if vault.sync.relay {
            // Relay and Apassy Connect sync have their home in Devices.
            LabeledContent {
                SectionLink(title: "Change in Devices…", section: .devices)
            } label: {
                Text("Sync “\(vault.name)”")
                Text(vault.sync.method)
            }
        } else {
            Picker("Sync “\(vault.name)”", selection: selection) {
                Text("Off").tag("")
                ForEach(choices, id: \.path) { folder in
                    Text(folder.label).tag(folder.path)
                }
                Divider()
                Text("Choose Folder…").tag(Self.choose)
            }
        }
    }

    /// The detected folders, and the chosen folder when it is not one of them.
    private var choices: [StartSummary.Folder] {
        guard let folder = vault.sync.folder, !folders.contains(where: { $0.path == folder }) else { return folders }
        return folders + [StartSummary.Folder(label: vault.sync.label ?? folder, path: folder)]
    }

    private var selection: Binding<String> {
        Binding {
            vault.sync.folder ?? ""
        } set: { picked in
            switch picked {
            case vault.sync.folder ?? "":
                break
            case "":
                turnOff()
            case Self.choose:
                Task {
                    guard let url = await FilePanels.open(title: "Sync with a Folder", prompt: "Sync Here", folders: true) else { return }
                    await settings.act("sync_folder", ["id": .string(vault.id), "folder": .string(url.path)])
                }
            default:
                Task { await settings.act("sync_folder", ["id": .string(vault.id), "folder": .string(picked)]) }
            }
        }
    }
}

/// The passphrase changed on another Mac: type it to go on syncing.
private struct SyncPassphraseSheet: View {
    @Environment(SettingsModel.self) private var settings
    @Environment(\.dismiss) private var dismiss
    let vault: String

    @State private var passphrase = ""
    @State private var failure: String?
    @State private var working = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHead(title: "Type the New Passphrase",
                      lead: "The passphrase of “\(vault)” changed on another Mac. Apassy checks it with the synced copy, uses it on this Mac too, and syncs.")
            Form {
                Section {
                    SecureField("New passphrase", text: $passphrase, prompt: Text("Required"))
                        .focused($focused)
                        .onSubmit(submit)
                } footer: {
                    Text("Turn on Touch ID unlock again afterwards.")
                }
            }
            .sheetForm()
            SheetButtons(label: "Use This Passphrase", enabled: !passphrase.isEmpty, busy: working,
                         cancelLabel: "Later", go: submit, cancel: { dismiss() })
                .environment(\.sheetFailure, failure)
        }
        .padding(20)
        .frame(width: 440)
        .onAppear { focused = true }
    }

    private func submit() {
        guard !passphrase.isEmpty, !working else { return }
        let typed = passphrase
        passphrase = ""
        working = true
        Task {
            do {
                try await settings.attempt("sync_passphrase", ["passphrase": .string(typed)])
                dismiss()
            } catch {
                failure = (error as? BackendError)?.message ?? "Nothing changed."
            }
            working = false
        }
    }
}

/// "Restore…" of Settings: the restore form of the start screens in a sheet.
private struct RestoreSheet: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        RestoreForm(sheet: true) { dismiss() }
            .frame(width: 440)
    }
}
