import AppKit
import SwiftUI

/// `state.areas.start`: what the start screens need while the vault is locked
/// (`src/desktop/headless/start.rs`).
struct StartSummary: Codable, Equatable, Sendable {
    struct Vault: Codable, Equatable, Sendable, Identifiable, Hashable {
        var id: String
        var name: String
        var path: String
        var missing: Bool
        var current: Bool
    }

    struct Missing: Codable, Equatable, Sendable {
        var id: String
        var name: String
        var text: String
    }

    struct TouchID: Codable, Equatable, Sendable {
        var ready: Bool
        var waiting: Bool
        var note: String?
    }

    struct Folder: Codable, Equatable, Sendable, Hashable {
        var label: String
        var path: String
    }

    /// "home", "create", or "restore".
    var step: String
    var vaults: [Vault]
    var missing: Missing?
    var listNote: String?
    var touchId: TouchID
    var nameHint: String?
    var syncFolders: [Folder]
}

extension BackendState {
    /// The summary of the start screens, or nil before the backend sends one.
    var start: StartSummary? {
        guard let data = try? JSONEncoder().encode(areas["start"]) else { return nil }
        return try? Client.decoder.decode(StartSummary.self, from: data)
    }
}

/// The start screens: unlock, the first vault, a new vault, restore, and the vault list
/// when no file is open (`ui::start`).
struct StartView: View {
    @Environment(AppModel.self) private var model
    /// No vault file is open.
    let creating: Bool

    var body: some View {
        let summary = model.state?.start
        ScrollView {
            VStack(spacing: 20) {
                if let summary {
                    StartNotices(summary: summary)
                }
                if model.state?.connect?.startPath == true {
                    StartConnectView()
                } else {
                    switch screen(summary) {
                    case .create: CreateVaultForm(first: summary?.vaults.isEmpty ?? true)
                    case .restore: RestoreForm(cancel: { Task { await model.runState("start_step", ["step": "home"]) } })
                    case .welcome: WelcomeView(vaults: summary?.vaults ?? [])
                    case .unlock: UnlockView(summary: summary)
                    }
                }
            }
            .frame(width: 400)
            .padding(.vertical, 40)
            .frame(maxWidth: .infinity)
        }
        .defaultScrollAnchor(.center)
        .scrollBounceBehavior(.basedOnSize)
    }

    private enum Screen { case create, restore, welcome, unlock }

    private func screen(_ summary: StartSummary?) -> Screen {
        switch summary?.step {
        case "create": return .create
        case "restore": return .restore
        default:
            guard creating else { return .unlock }
            return (summary?.vaults.isEmpty ?? true) ? .create : .welcome
        }
    }
}

/// The notes of the start screens: a damaged vault list, and a listed vault whose file is missing.
private struct StartNotices: View {
    @Environment(AppModel.self) private var model
    let summary: StartSummary

    var body: some View {
        if let note = summary.listNote {
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    Label("The Vault List", systemImage: "exclamationmark.triangle.fill")
                        .font(.headline).foregroundStyle(.orange)
                    Text(note).font(.callout).fixedSize(horizontal: false, vertical: true)
                    Button("Close") { Task { await model.runState("vault_list_note_close") } }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        if let missing = summary.missing {
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    Label("The File of “\(missing.name)” Is Missing", systemImage: "exclamationmark.triangle.fill")
                        .font(.headline).foregroundStyle(.orange)
                    Text(missing.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button("Remove from List") { Task { await model.runState("vault_remove", ["id": .string(missing.id)]) } }
                        Button("Try Again") { Task { await model.runState("vault_switch", ["id": .string(missing.id)]) } }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

/// The mark of the start screens: the app icon.
private struct AppMark: View {
    var body: some View {
        Image(nsImage: NSImage(named: "AppIcon") ?? NSApp.applicationIconImage)
            .resizable()
            .frame(width: 72, height: 72)
            .accessibilityHidden(true)
    }
}

/// The secondary actions of the start screens, as plain buttons.
private struct StartLinks: View {
    @Environment(AppModel.self) private var model
    var create = true
    /// "Use a Vault from Apassy Connect…": only while this Mac has no vault to unlock.
    var connect = true

    var body: some View {
        HStack(spacing: 16) {
            if create {
                Button("New Vault…") { Task { await model.runState("start_step", ["step": "create"]) } }
            }
            Button("Open Vault File…") { Task { await openVaultFile(model) } }
            Button("Restore from Backup…") { Task { await model.runState("start_step", ["step": "restore"]) } }
        }
        .buttonStyle(.link)
        .font(.callout)
        // The vault of an Apassy Connect account, on a Mac that has none of its own yet.
        if connect {
            Button("Use a Vault from Apassy Connect…") { Task { await model.runState("connect_start_open", ["on": true]) } }
                .buttonStyle(.link)
                .font(.callout)
        }
    }
}

/// "Open Vault File…": a listed file switches, a new file joins the list. It opens locked.
@MainActor
func openVaultFile(_ model: AppModel) async {
    guard let url = await FilePanels.open(title: "Open a Vault File", prompt: "Open") else { return }
    await model.runState("vault_open_file", ["path": .string(url.path)])
}

// MARK: Unlock

private struct UnlockView: View {
    @Environment(AppModel.self) private var model
    let summary: StartSummary?

    @State private var passphrase = ""
    @State private var working = false
    @FocusState private var focused: Bool

    private var touchID: StartSummary.TouchID? { summary?.touchId.ready == true ? summary?.touchId : nil }
    private var name: String { model.state?.vaultName ?? "Apassy" }

    var body: some View {
        VStack(spacing: 20) {
            AppMark()
            VStack(spacing: 6) {
                Text("Apassy Is Locked")
                    .font(.title2.weight(.semibold))
                Text(touchID != nil ? "Use Touch ID or type the passphrase of “\(name)”." : "Type the passphrase of “\(name)” to unlock it.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            if let vaults = summary?.vaults, vaults.count > 1 {
                VaultPicker(vaults: vaults, title: name)
            }
            if let touchID {
                Button {
                    Task { await model.runState("unlock_touch_id") }
                } label: {
                    if touchID.waiting {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Waiting for Touch ID…")
                        }
                    } else {
                        Label("Unlock with Touch ID", systemImage: "touchid")
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(touchID.waiting)
                if let note = touchID.note {
                    Label(note, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout).foregroundStyle(.orange)
                }
            }
            VStack(spacing: 10) {
                SecureField("Passphrase", text: $passphrase)
                    .textFieldStyle(.roundedBorder)
                    .focused($focused)
                    .onSubmit(submit)
                    .accessibilityLabel("Passphrase of \(name)")
                    .frame(width: 300)
                // Buttons of their own size, not as wide as the field: a Mac sign-in.
                if touchID == nil {
                    Button("Unlock", action: submit)
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .keyboardShortcut(.defaultAction)
                        .disabled(passphrase.isEmpty || working)
                } else {
                    Button("Unlock with Passphrase", action: submit)
                        .controlSize(.large)
                        .disabled(passphrase.isEmpty || working)
                }
            }
            if model.isDemo {
                Text("Demo: the passphrase is “demo-passphrase”.")
                    .font(.footnote).foregroundStyle(.tertiary)
            }
            StartLinks(connect: false)
                .padding(.top, 8)
        }
        .onAppear {
            focused = true
            // Touch ID starts once when the unlock screen shows, as the egui window does.
            if touchID != nil { Task { await model.runState("unlock_touch_id", ["auto": true]) } }
        }
    }

    private func submit() {
        guard !passphrase.isEmpty, !working else { return }
        working = true
        let typed = passphrase
        passphrase = ""
        Task {
            await model.runState("unlock", ["passphrase": .string(typed)])
            working = false
            focused = true
        }
    }
}

/// The vault picker of the unlock screen: another listed vault opens locked.
private struct VaultPicker: View {
    @Environment(AppModel.self) private var model
    let vaults: [StartSummary.Vault]
    let title: String

    var body: some View {
        Menu {
            ForEach(vaults) { vault in
                Button {
                    Task { await model.runState("vault_switch", ["id": .string(vault.id)]) }
                } label: {
                    if vault.current {
                        Label(vault.name, systemImage: "checkmark")
                    } else {
                        Text(vault.missing ? "\(vault.name) — File Missing" : vault.name)
                    }
                }
            }
        } label: {
            Label(title, systemImage: "lock.rectangle.stack")
        }
        .menuStyle(.button)
        .fixedSize()
        .help("Unlock another vault")
    }
}

// MARK: Welcome

/// No vault file is open, and the list has vaults (their files are missing, or the last
/// one was removed): pick one or make a new one.
private struct WelcomeView: View {
    @Environment(AppModel.self) private var model
    let vaults: [StartSummary.Vault]

    var body: some View {
        VStack(spacing: 20) {
            AppMark()
            VStack(spacing: 6) {
                Text("Welcome to Apassy").font(.title2.weight(.semibold))
                Text("Each vault is one encrypted file on this Mac. Agents use its credentials through Apassy and never see the values.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            // A grouped form, as the Apassy Connect list of the start screen: each vault
            // opens (locked) with its button, not with a row-wide navigation chevron.
            Form {
                Section("Your Vaults") {
                    ForEach(vaults) { vault in
                        LabeledContent {
                            Button("Open…") {
                                Task { await model.runState("vault_switch", ["id": .string(vault.id)]) }
                            }
                            .accessibilityLabel("Open \(vault.name)")
                        } label: {
                            Label {
                                Text(vault.name)
                                Text(vault.missing ? "The file is missing: \(vault.path)" : vault.path)
                                    .lineLimit(1).truncationMode(.middle)
                            } icon: {
                                Image(systemName: vault.missing ? "exclamationmark.lock" : "lock.rectangle")
                                    .foregroundStyle(vault.missing ? .orange : .secondary)
                            }
                        }
                        .help(vault.path)
                    }
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .frame(height: CGFloat(60 + 52 * vaults.count))
            Button("Create a New Vault") {
                Task { await model.runState("start_step", ["step": "create"]) }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            StartLinks(create: false)
        }
    }
}

// MARK: Create

/// Create a vault: the name, the passphrase twice, and the sync choice (`ui::start::create`).
struct CreateVaultForm: View {
    @Environment(AppModel.self) private var model
    let first: Bool

    @State private var name = ""
    @State private var passphrase = ""
    @State private var repeated = ""
    @State private var syncFolder = ""
    @State private var failure: String?
    @State private var working = false
    @FocusState private var focused: Field?

    private enum Field { case name, passphrase, repeated }
    private static let choose = "\u{1}choose"

    private var ready: Bool { passphrase.count >= 12 && passphrase == repeated && !working }

    var body: some View {
        let summary = model.state?.start
        VStack(spacing: 20) {
            AppMark()
            VStack(spacing: 6) {
                Text(first ? "Create Your Vault" : "Create a New Vault").font(.title2.weight(.semibold))
                Text("A vault is one encrypted file on this Mac. Choose a passphrase you will remember: Apassy cannot recover it.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            Form {
                Section {
                    TextField("Name", text: $name, prompt: Text(summary?.nameHint ?? "For example Work"))
                        .focused($focused, equals: .name)
                        .onSubmit { focused = .passphrase }
                    SecureField("Passphrase", text: $passphrase, prompt: Text("12 or more characters"))
                        .focused($focused, equals: .passphrase)
                        .onSubmit { focused = .repeated }
                    SecureField("Verify", text: $repeated, prompt: Text("Required"))
                        .focused($focused, equals: .repeated)
                        .onSubmit(submit)
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("12 or more characters. A sentence of several words is strong and easy to remember.")
                        if !repeated.isEmpty, passphrase != repeated {
                            Text("The two passphrases are different.").foregroundStyle(.orange)
                        }
                        if let failure { Text(failure).foregroundStyle(.red) }
                    }
                }
                if let folders = summary?.syncFolders, !folders.isEmpty {
                    Section {
                        Picker("Sync", selection: syncSelection) {
                            Text("Off").tag("")
                            ForEach(choices(folders), id: \.path) { folder in
                                Text(folder.label).tag(folder.path)
                            }
                            Divider()
                            Text("Choose Folder…").tag(Self.choose)
                        }
                    } footer: {
                        Text("Sync keeps an encrypted copy in a folder that your other Macs, or your team, keep in step.")
                    }
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .frame(height: (summary?.syncFolders.isEmpty ?? true) ? 210 : 290)
            HStack {
                if !first {
                    Button("Cancel") { Task { await model.runState("start_step", ["step": "home"]) } }
                        .keyboardShortcut(.cancelAction)
                        .controlSize(.large)
                }
                Button("Create Vault", action: submit)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!ready)
            }
            if first {
                StartLinks(create: false)
            }
        }
        .onAppear { focused = .name }
    }

    private func choices(_ folders: [StartSummary.Folder]) -> [StartSummary.Folder] {
        guard !syncFolder.isEmpty, !folders.contains(where: { $0.path == syncFolder }) else { return folders }
        return folders + [StartSummary.Folder(label: URL(fileURLWithPath: syncFolder).lastPathComponent, path: syncFolder)]
    }

    private var syncSelection: Binding<String> {
        Binding { syncFolder } set: { picked in
            guard picked == Self.choose else {
                syncFolder = picked
                return
            }
            Task {
                if let url = await FilePanels.open(title: "Sync with a Folder", prompt: "Choose", folders: true) {
                    syncFolder = url.path
                }
            }
        }
    }

    private func submit() {
        guard ready else { return }
        working = true
        failure = nil
        let fields: [String: JSONValue] = [
            "name": .string(name), "passphrase": .string(passphrase), "repeat": .string(repeated),
            "sync_folder": .string(syncFolder),
        ]
        passphrase = ""
        repeated = ""
        Task {
            do {
                let new: BackendState = try await model.call("create", fields)
                model.apply(new)
            } catch {
                failure = (error as? BackendError)?.message ?? "The vault was not created."
                focused = .passphrase
            }
            working = false
        }
    }
}

// MARK: Restore

/// Restore from a backup into a new vault file (`ui::start::restore_form`). The start
/// screen shows it, and Settings in a sheet.
struct RestoreForm: View {
    @Environment(AppModel.self) private var model
    /// In a sheet of Settings: the sheet's head and buttons instead of the start screen's.
    var sheet = false
    let cancel: () -> Void

    @State private var source: URL?
    @State private var name = ""
    @State private var passphrase = ""
    @State private var failure: String?
    @State private var working = false

    private var ready: Bool { source != nil && !passphrase.isEmpty && !working }

    private static let lead = "Apassy copies the backup to a new vault file and opens it locked. Agents are revoked, and each credential waits for your review before agents can use it."

    var body: some View {
        if sheet {
            VStack(alignment: .leading, spacing: 14) {
                SheetHead(title: "Restore from a Backup", lead: Self.lead)
                form.sheetForm()
                SheetButtons(label: "Restore", enabled: ready, busy: working, go: submit, cancel: cancel)
                    .environment(\.sheetFailure, failure)
            }
            .padding(20)
        } else {
            VStack(spacing: 16) {
                VStack(spacing: 6) {
                    Text("Restore from a Backup").font(.title2.weight(.semibold))
                    Text(Self.lead)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                form
                    .formStyle(.grouped)
                    .scrollDisabled(true)
                    .frame(height: 190)
                if let failure {
                    SheetError(text: failure)
                }
                HStack {
                    Button("Cancel", action: cancel)
                        .keyboardShortcut(.cancelAction)
                        .controlSize(.large)
                    Button(action: submit) {
                        if working {
                            ProgressView().controlSize(.small).frame(minWidth: 100)
                        } else {
                            Text("Restore").frame(minWidth: 100)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!ready)
                }
            }
            .padding(.vertical, 8)
            .padding(.horizontal, 4)
            .padding(20)
        }
    }

    private var form: some View {
        Form {
            Section {
                LabeledContent("Backup file") {
                    HStack {
                        Text(source?.lastPathComponent ?? "None").foregroundStyle(.secondary)
                            .lineLimit(1).truncationMode(.middle)
                        Button(source == nil ? "Choose…" : "Change…") {
                            Task {
                                if let url = await FilePanels.open(title: "Choose a Backup", prompt: "Choose") {
                                    source = url
                                    if name.isEmpty { name = url.deletingPathExtension().lastPathComponent }
                                }
                            }
                        }
                    }
                }
                .help(source?.path ?? "")
                TextField("Name", text: $name, prompt: Text("Restored"))
                SecureField("Passphrase", text: $passphrase, prompt: Text("Required"))
                    .onSubmit(submit)
            } footer: {
                Text("The passphrase of the backup. Touch ID unlock stays off for the restored file.")
            }
        }
    }

    private func submit() {
        guard ready, let source else { return }
        working = true
        failure = nil
        let typed = passphrase
        passphrase = ""
        Task {
            do {
                let new: BackendState = try await model.call("restore", [
                    "source": .string(source.path), "name": .string(name), "passphrase": .string(typed),
                ])
                model.apply(new)
                cancel()
            } catch {
                failure = (error as? BackendError)?.message ?? "The backup was not restored."
            }
            working = false
        }
    }
}

// MARK: Vault switcher

/// The open vault at the bottom of the sidebar, as a menu: every vault (the open one
/// checked), New Vault…, Open Vault File…, and Lock. A switch locks the open vault first.
struct VaultSwitcherMenu: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let vaults = model.state?.start?.vaults ?? []
        menu(vaults)
    }

    @ViewBuilder
    private func menu(_ vaults: [StartSummary.Vault]) -> some View {
        Menu {
            ForEach(vaults) { vault in
                Button {
                    Task { await model.runState("vault_switch", ["id": .string(vault.id)]) }
                } label: {
                    if vault.current {
                        Label(vault.name, systemImage: "checkmark")
                    } else {
                        Text(vault.missing ? "\(vault.name) — File Missing" : vault.name)
                    }
                }
                .disabled(vault.current)
            }
            Divider()
            Button("New Vault…") { Task { await model.runState("start_step", ["step": "create"]) } }
            Button("Open Vault File…") { Task { await openVaultFile(model) } }
            Divider()
            Button("Lock “\(model.state?.vaultName ?? "Vault")”") { Task { await model.runState("lock") } }
        } label: {
            // Name and place in one label: both lines start at the same edge, and the whole
            // block opens the menu (a borderless menu indented only its own title).
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 3) {
                    Text(model.state?.vaultName ?? "Vault").font(.callout.weight(.medium)).lineLimit(1)
                    Image(systemName: "chevron.down")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
                Text("On this Mac").font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        // Not `fixedSize`: a long vault name widened the sidebar past its column.
        .fixedSize(horizontal: false, vertical: true)
        .help("Switch vaults or lock. The open vault locks first.")
    }
}
