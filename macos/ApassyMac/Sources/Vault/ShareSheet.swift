import SwiftUI

/// What a Share sheet shares: a credential, or a folder with its subfolders.
enum ShareTarget: Identifiable, Hashable {
    case item(UInt64)
    case folder(String)

    var id: String {
        switch self {
        case .item(let id): "item-\(id)"
        case .folder(let uuid): "folder-\(uuid)"
        }
    }

    var fields: [String: JSONValue] {
        switch self {
        case .item(let id): ["id": JSONValue(id)]
        case .folder(let uuid): ["folder": .string(uuid)]
        }
    }
}

/// `share`: the Share sheet of the backend (`src/desktop/headless/share.rs`). No link
/// text: Copy goes through Apassy's clipboard.
struct ShareView: Codable, Equatable, Sendable {
    struct Form: Codable, Equatable, Sendable {
        var expiresIn: UInt64
        var oneTime: Bool
        var emails: Bool
        var addresses: String
    }

    struct Expiry: Codable, Equatable, Sendable, Hashable {
        var seconds: UInt64
        var label: String
    }

    var name: String
    var lead: String
    /// "yes", "no_account", or "signed_out".
    var ready: String
    var links: [ConnectData.Link]
    var form: Form?
    /// The vault row of the link that was just made: "Copy Link" copies it.
    var made: String?
    var busy: Bool
    var error: String?
    var retry: Bool
    /// Why no link can be made now (the relay has no links, or the account its most).
    var blocked: String?
    var noEmail: Bool
    var expiries: [Expiry]
}

/// The Share sheet of a credential or a folder (ADR 0047, release A): its public links
/// with Copy and Revoke, and "Create Link…" with the expiry, "Show once", and who can open
/// it. Creating a link asks for the owner check; revoking asks here first.
struct ShareSheet: View {
    @Environment(AppModel.self) private var app
    @Environment(VaultModel.self) private var vault
    let target: ShareTarget

    @State private var view: ShareView?
    @State private var expiresIn: UInt64 = 7 * 86_400
    @State private var oneTime = false
    @State private var emails = false
    @State private var addresses = ""
    @State private var revoking: ConnectData.Link?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let view {
                SheetHead(title: "Share “\(view.name)”", lead: view.lead)
                    .padding([.horizontal, .top], 20)
                content(view)
                buttons(view)
                    .padding([.horizontal, .bottom], 20)
            } else {
                ProgressView().frame(maxWidth: .infinity, minHeight: 160)
            }
        }
        .frame(width: 480)
        .task(id: app.state?.changes) { await load() }
        .onChange(of: view?.form != nil) { _, open in
            // The choices start from the backend's defaults each time they open.
            guard open, let form = view?.form else { return }
            expiresIn = form.expiresIn
            oneTime = form.oneTime
            emails = form.emails
            addresses = form.addresses
        }
        .onExitCommand { close() }
        .confirmationDialog("Revoke This Link?", isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
                            presenting: revoking) { link in
            Button("Revoke", role: .destructive) {
                act("revoke", ["uuid": .string(link.uuid), "link_id": .string(link.linkId)])
            }
        } message: { _ in
            Text("The link stops working for everyone who has it. You can’t undo this.")
        }
        // The owner check of "Create Link" shows over this sheet.
        .ownerCheckSheet(window: "share")
    }

    private func content(_ view: ShareView) -> some View {
        Form {
            if view.ready != "yes" || !view.links.isEmpty || view.made != nil || view.form == nil {
                linksSection(view)
            }
            if view.form != nil { choices(view) }
            ForEach(errors(view), id: \.self) { message in
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
        .frame(minHeight: view.form == nil ? 140 : 340)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func linksSection(_ view: ShareView) -> some View {
            Section("Public Links") {
                switch view.ready {
                case "no_account":
                    Text("Public links need an Apassy Connect account. Create one in Settings › Connect.")
                        .foregroundStyle(.secondary)
                case "signed_out":
                    Text("Sign in to Apassy Connect in Settings › Connect first.")
                        .foregroundStyle(.secondary)
                default:
                    if view.links.isEmpty, view.form == nil, view.made == nil, view.blocked == nil {
                        Text("No link yet.").foregroundStyle(.secondary)
                    }
                }
                ForEach(view.links) { link in row(link, made: view.made) }
                if view.made != nil {
                    LabeledContent {
                        Button("Copy Link") { act("copy_made") }
                            .keyboardShortcut(.defaultAction)
                            .buttonStyle(.borderedProminent)
                    } label: {
                        Label("Link Ready", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    }
                }
            }
            .disabled(view.busy)
    }

    private func row(_ link: ConnectData.Link, made: String?) -> some View {
        LabeledContent {
            HStack {
                // The new link's "Copy Link" copies it: its row has no Copy of its own.
                if link.canCopy, made != link.uuid {
                    Button("Copy") { act("copy", ["uuid": .string(link.uuid)]) }
                        .help("Copy the link \(link.title)")
                }
                if link.canRevoke {
                    Button("Revoke…") { revoking = link }
                        .help("Revoke the link \(link.title)")
                }
            }
        } label: {
            Text(link.title)
            Text(link.detail)
        }
    }

    private func choices(_ view: ShareView) -> some View {
        Section {
            Picker("Expires after", selection: $expiresIn) {
                ForEach(view.expiries, id: \.self) { expiry in
                    Text(expiry.label).tag(expiry.seconds)
                }
            }
            Toggle(isOn: $oneTime) {
                Text("Show once")
                Text("It opens one time, then it is gone.")
            }
            Picker(selection: $emails) {
                Text("Anyone with the link").tag(false)
                Text("Only these e-mail addresses").tag(true)
            } label: {
                Text("Who can open it")
                if view.noEmail { Text("This relay cannot send e-mail codes.") }
            }
            .pickerStyle(.radioGroup)
            .disabled(view.noEmail)
            if emails, !view.noEmail {
                TextField("Addresses", text: $addresses, prompt: Text("ada@example.com"), axis: .vertical)
                    .lineLimit(3...6)
            }
        } header: {
            Text("New Link")
        } footer: {
            if emails, !view.noEmail {
                Text("1 to 20 addresses, one per line. Each gets a code by e-mail.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
        .disabled(view.busy)
    }

    private func buttons(_ view: ShareView) -> some View {
        let canCreate = !view.busy && view.ready == "yes" && view.blocked == nil
        return HStack {
            if view.busy { ProgressView().controlSize(.small) }
            if view.retry {
                Button("Try Again") { act("retry") }.disabled(view.busy)
            }
            Spacer()
            if view.form != nil {
                Button("Cancel") { act("cancel_form") }
                    .keyboardShortcut(.cancelAction)
                Button("Create Link") {
                    act("submit", [
                        "expires_in": JSONValue(expiresIn), "one_time": .bool(oneTime),
                        "emails": .bool(emails && !view.noEmail), "addresses": .string(addresses),
                    ])
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(!canCreate)
            } else {
                // An account without a plan makes links too: only the sign-in is needed.
                Button("Create Link…") { act("open_form") }
                    .disabled(!canCreate)
                // One prominent button: "Copy Link" of a new link, else Done.
                if view.made == nil {
                    Button("Done") { close() }
                        .keyboardShortcut(.defaultAction)
                        .buttonStyle(.borderedProminent)
                } else {
                    Button("Done") { close() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    /// Why no link can be made, and the error of the last step, once each.
    private func errors(_ view: ShareView) -> [String] {
        var shown: [String] = []
        if view.ready == "yes", let blocked = view.blocked { shown.append(blocked) }
        if let error = view.error, !shown.contains(error) { shown.append(error) }
        return shown
    }

    private func load() async {
        guard let loaded: ShareView = await app.run("share", target.fields) else {
            // The credential or the folder is gone, or the vault locked.
            vault.sharing = nil
            return
        }
        view = loaded
    }

    private func act(_ action: String, _ fields: [String: JSONValue] = [:]) {
        Task {
            var all = target.fields.merging(fields) { $1 }
            all["action"] = .string(action)
            await app.runState("share_act", all)
            await load()
        }
    }

    /// Done or Escape: the backend forgets the sheet's choices and its new link.
    private func close() {
        let fields = target.fields.merging(["action": "done"]) { $1 }
        vault.sharing = nil
        Task { await app.runState("share_act", fields) }
    }
}
