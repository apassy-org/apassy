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
                    Label(note, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Button("Close") { Task { await settings.act("vault_list_note_close") } }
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
            Text("The file stays at \(vault.path). Apassy does not delete it, and you can open it again with Open Vault File…. A vault file outside the Apassy data folder stays open to agents that start later: move it to a safe place or delete it yourself.\(vault.sync.method == "Not synced" ? "" : " Sync of this vault stops. Its synced copy stays in its folder.")")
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
            SyncPassphraseSheet(vault: current?.name ?? "")
        }
        .sheet(isPresented: $restoring) {
            RestoreSheet()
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
            HStack {
                Spacer()
                Button("Open Vault File…") { Task { await openVaultFile() } }
                Button("New Vault…") { Task { await settings.act("start_step", ["step": "create"]) } }
            }
        } header: {
            Text(data.vaults.count > 1 ? "Vaults" : "Vault")
        } footer: {
            Text("Opening or creating another vault locks this one first.")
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
                VStack(alignment: .leading, spacing: 6) {
                    Label(notice.title, systemImage: notice.warning ? "exclamationmark.triangle.fill" : "info.circle.fill")
                        .foregroundStyle(notice.warning ? .orange : .primary)
                    Text(notice.text).font(.callout).foregroundStyle(.secondary)
                    Button("Close") { Task { await settings.act("sync_notice_close") } }
                }
            }
            if let vault = current {
                FolderSyncRow(vault: vault, folders: data.sync.folders) { stopping = vault }
                if vault.sync.needsPassphrase || vault.sync.damaged || vault.sync.folder != nil {
                    HStack {
                        Spacer()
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
            Text("An encrypted copy syncs through a folder that your other Macs keep in step, such as iCloud Drive. Agents and your answers stay on each Mac.")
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
                        Text("Open")
                            .font(.caption.weight(.medium))
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .background(.green.opacity(0.18), in: Capsule())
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
            LabeledContent("Sync", value: vault.sync.method)
            Text("Change sync through the relay in Devices.")
                .font(.callout).foregroundStyle(.secondary)
        } else {
            Picker(selection: selection) {
                Text("Off").tag("")
                ForEach(choices, id: \.path) { folder in
                    Text(folder.label).tag(folder.path)
                }
                Divider()
                Text("Choose Folder…").tag(Self.choose)
            } label: {
                Text("Sync “\(vault.name)”")
                if let tag = vault.sync.tag {
                    Label(tag.text, systemImage: "circle.fill")
                        .foregroundStyle(SettingsData.color(tag.tone))
                }
            }
            if let line = vault.sync.line {
                Text(line).font(.callout).foregroundStyle(.secondary)
            } else if vault.sync.folder == nil {
                Text("Sync is off.").font(.callout).foregroundStyle(.secondary)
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

    var body: some View {
        Form {
            Section {
                SecureField("New Passphrase", text: $passphrase)
                    .onSubmit(submit)
            } header: {
                Text("The passphrase of “\(vault)” changed on another Mac")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Apassy checks it with the synced copy, uses it for the vault on this Mac too, and syncs. Turn on Touch ID unlock again afterwards.")
                    if let failure { Text(failure).foregroundStyle(.red) }
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Later") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Use This Passphrase", action: submit).disabled(passphrase.isEmpty || working)
            }
        }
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
        RestoreForm { dismiss() }
            .frame(width: 480)
            .fixedSize(horizontal: false, vertical: true)
    }
}
