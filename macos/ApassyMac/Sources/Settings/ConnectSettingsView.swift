import SwiftUI

/// Settings › Connect, as the Apple Account pane of System Settings: the account header,
/// then Account, Plan & Billing, Devices, the family or team, Shared Vaults, and Public
/// Links (`ui::connect`, `ui::connect::share`, the Settings part of `ui::share_sheet`).
struct ConnectSettingsView: View {
    @Environment(AppModel.self) private var app
    @State private var connect: ConnectModel?

    var body: some View {
        Group {
            if let connect, let data = connect.data {
                ConnectPane(connect: connect, data: data)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .task(id: app.state?.changes) {
            let model = connect ?? ConnectModel(app: app, start: false)
            connect = model
            await model.reload()
        }
    }
}

private struct ConnectPane: View {
    let connect: ConnectModel
    let data: ConnectData

    /// Demo snapshots of a lower part: `-ApassyConnectScroll devices|group|share|links|actions`.
    private static let scrollTarget: String? = {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyConnectScroll"), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }()

    var body: some View {
        ScrollViewReader { proxy in
            form
                .task {
                    guard let target = Self.scrollTarget else { return }
                    // The form loads its rows lazily: step down section by section.
                    let order = ["devices", "group", "share", "links", "actions"]
                    for id in order.prefix(through: order.firstIndex(of: target) ?? 0) {
                        try? await Task.sleep(for: .milliseconds(300))
                        proxy.scrollTo(id, anchor: .top)
                    }
                }
        }
    }

    private var form: some View {
        Form {
            if let error = data.error {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }
            if let account = data.shown.account {
                AccountSections(connect: connect, data: data, account: account)
            } else {
                NoAccountSections(connect: connect, data: data)
            }
        }
        .formStyle(.grouped)
        .disabled(data.busy && data.sheet == nil)
        .overlay(alignment: .top) {
            if data.busy && data.sheet == nil {
                ProgressView().controlSize(.small).padding(6)
            }
        }
        .connectSheets(connect: connect, data: data)
        .shareSheets(connect: connect, data: data)
        .storeSheet(connect: connect, store: data.store, error: data.storeError)
    }
}

// MARK: Not signed in

private struct NoAccountSections: View {
    let connect: ConnectModel
    let data: ConnectData

    var body: some View {
        let shown = data.shown
        switch shown.kind {
        case "none":
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Label {
                        Text("Apassy Connect").font(.title3.weight(.semibold))
                    } icon: {
                        Image(systemName: "network").foregroundStyle(.tint)
                    }
                    Text("Syncs your vaults and reaches your devices, without Tailscale.")
                    Label("Everything Connect does also runs on your own hardware, free.", systemImage: "checkmark.circle")
                        .foregroundStyle(.secondary)
                        .font(.callout)
                }
                .padding(.vertical, 4)
            } footer: {
                HStack {
                    Button("Recover an Account…") { Task { await connect.act("recover") } }
                        .buttonStyle(.link)
                    Spacer()
                    Button("Add This Mac…") { Task { await connect.act("add_this_mac") } }
                    Button("Create Account…") { Task { await connect.act("create") } }
                        .buttonStyle(.borderedProminent)
                }
                .padding(.top, 6)
            }
        case "loading":
            Section("Apassy Connect") {
                if let name = shown.name { LabeledContent("Name", value: name) }
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Asking Apassy Connect…").foregroundStyle(.secondary)
                }
            }
        case "old_file":
            Section("Apassy Connect") {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Join the account again").font(.headline)
                    Text(shown.note ?? "").foregroundStyle(.secondary)
                }
                HStack {
                    Spacer()
                    Button("Remove This Mac…") { Task { await connect.act("forget_old") } }
                        .disabled(data.locked)
                }
            }
        default:
            Section("Apassy Connect") {
                if let name = shown.name { LabeledContent("Name", value: name) }
                if let device = shown.deviceName { LabeledContent("This Mac", value: device) }
                switch shown.kind {
                case "unreachable":
                    LabeledContent {
                        Button("Try Again") { Task { await connect.act("sign_in") } }
                    } label: {
                        Text("Apassy Connect is unreachable")
                        Text(shown.note ?? "").foregroundStyle(.red)
                    }
                case "removed":
                    LabeledContent {
                        Button("Remove This Mac…") { Task { await connect.act("forget_removed") } }
                            .disabled(data.locked)
                    } label: {
                        Text("Removed from the account")
                        Text(shown.note ?? "")
                    }
                default:
                    LabeledContent("Signed out") {
                        Button("Sign In…") { Task { await connect.act("sign_in") } }
                            .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
    }
}

// MARK: The account

private struct AccountSections: View {
    let connect: ConnectModel
    let data: ConnectData
    let account: ConnectData.Account

    var body: some View {
        Section {
            AccountHeader(account: account)
        }
        ProblemLines(connect: connect, account: account, locked: data.locked)
        accountSection
        planSection
        DevicesSection(connect: connect, account: account, locked: data.locked)
            .id("devices")
        if let group = account.group, group.manages {
            GroupSection(connect: connect, group: group, locked: data.locked)
                .id("group")
        }
        if let share = data.share {
            SharedVaultsSection(connect: connect, share: share)
                .id("share")
        }
        PublicLinksSection(connect: connect, links: data.links)
            .id("links")
        // The rare account actions at the end of the pane, as Sign Out… of the Apple Account pane.
        Section {
            HStack {
                Spacer()
                if let this = account.devices.first(where: \.this) {
                    Button("Remove This Mac…") { Task { await connect.act("revoke", ["device_id": .string(this.id)]) } }
                }
                Button("Delete Account…", role: .destructive) { Task { await connect.act("delete") } }
                    .foregroundStyle(.red)
            }
            .disabled(data.locked)
        }
        .id("actions")
    }

    private var accountSection: some View {
        Section {
            LabeledContent("Account ID") {
                HStack {
                    Text(account.accountId).font(.body.monospaced()).textSelection(.enabled)
                    Button {
                        Task { await connect.copy("account_id") }
                    } label: {
                        Label("Copy Account ID", systemImage: "doc.on.doc").labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderless)
                    .help("Copy Account ID")
                }
            }
            LabeledContent {
                Button("New Code…") { Task { await connect.act("new_recovery_code") } }
                    .disabled(data.locked || !account.listVerified)
                    .help("New Recovery Code…")
            } label: {
                Text("Recovery code")
                Text("Recovers the account if every device is lost.")
            }
        } header: {
            Text("Account")
        } footer: {
            if data.locked {
                Text("Unlock Apassy to change Apassy Connect.")
            }
        }
    }

    private var planSection: some View {
        Section("Plan & Billing") {
            LabeledContent {
                HStack {
                    if account.plan.billing {
                        Button("Manage Billing…") { Task { await connect.act("manage_billing") } }
                    }
                    if account.plan.canChoose {
                        Button("Choose a Plan…") { Task { await connect.act("choose_plan") } }
                            .buttonStyle(.borderedProminent)
                    }
                }
            } label: {
                Text("Plan")
                if ["warning", "critical"].contains(account.plan.tone) {
                    StatusLabel(text: account.plan.value, tone: account.plan.tone)
                } else {
                    Text(account.plan.value)
                }
            }
            if let note = account.plan.note {
                Label(note, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(ConnectTone.color(account.plan.noteTone ?? "warning"))
            }
            if let seats = account.seats {
                LabeledContent(seats.label) {
                    HStack {
                        Text(seats.value).foregroundStyle(.secondary)
                        if seats.canChange {
                            Button("Change…") { Task { await connect.act("change_seats") } }
                                .disabled(data.locked)
                        }
                    }
                }
            }
            if let group = account.group, !group.manages {
                LabeledContent {
                    Button("Leave…") { Task { await connect.act("leave") } }
                        .disabled(data.locked)
                        .help(group.kind == "team" ? "Leave Team…" : "Leave Family…")
                } label: {
                    Text(group.label)
                    Text(group.managedBy).foregroundStyle(ConnectTone.color(group.managedTone))
                }
            }
            if account.canJoinGroup {
                LabeledContent("Family or team") {
                    Button("Join…") { Task { await connect.act("join_group") } }
                        .help("Join a Family or Team")
                }
            }
        }
    }
}

/// The name and the email, as the head of the Apple Account pane. The plan has its row
/// in Plan & Billing.
private struct AccountHeader: View {
    let account: ConnectData.Account

    var body: some View {
        HStack(spacing: 14) {
            Text(initials)
                .font(.title2.weight(.medium))
                .foregroundStyle(.white)
                .frame(width: 52, height: 52)
                .background(Circle().fill(.tint))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(account.name).font(.title3.weight(.semibold))
                if let email = account.email {
                    Text(email).foregroundStyle(.secondary)
                }
            }
            Spacer()
        }
        .padding(.vertical, 4)
    }

    private var initials: String {
        let letters = account.name.split(separator: " ").prefix(2).compactMap(\.first)
        return letters.isEmpty ? "?" : String(letters).uppercased()
    }
}

/// The lines that need the owner: a recovery that just ran, a recovery code that nobody
/// saw, and a new code that another device made.
private struct ProblemLines: View {
    let connect: ConnectModel
    let account: ConnectData.Account
    let locked: Bool

    var body: some View {
        if account.recovered != nil || account.recoveryUnseen || account.recoveryChanged != nil {
            Section {
                if let recovered = account.recovered {
                    LabeledContent {
                        Button("OK") { Task { await connect.act("recovered_seen") } }
                    } label: {
                        Label(recovered, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                    }
                }
                if account.recoveryUnseen {
                    Label("You have not seen this account's recovery code. Make a new one below.", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
                if let changed = account.recoveryChanged {
                    LabeledContent {
                        Button("OK") { Task { await connect.act("recovery_change_seen") } }
                            .disabled(locked)
                    } label: {
                        Label(changed, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        Text("The old code no longer works. Not you? Remove that device, then make a new code.")
                    }
                }
            }
        }
    }
}

private struct DevicesSection: View {
    @Environment(SettingsModel.self) private var settings
    let connect: ConnectModel
    let account: ConnectData.Account
    let locked: Bool

    var body: some View {
        Section {
            ForEach(account.devices) { device in
                HStack(spacing: 10) {
                    Image(systemName: device.symbol)
                        .font(.title3)
                        .foregroundStyle(.secondary)
                        .frame(width: 28)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(device.name)
                            if device.this {
                                NameBadge("This Mac")
                            }
                        }
                        Text(device.detail).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if device.verified {
                        Label("Verified", systemImage: "checkmark.seal.fill")
                            .labelStyle(.iconOnly)
                            .foregroundStyle(.green)
                            .help("Verified: the signed device list holds this key.")
                    } else {
                        Label("Not Verified", systemImage: "exclamationmark.triangle.fill")
                            .font(.callout)
                            .foregroundStyle(.orange)
                    }
                    if device.verified && !device.this {
                        Button("Remove…") { Task { await connect.act("revoke", ["device_id": .string(device.id)]) } }
                            .disabled(locked)
                            .help("Remove \(device.name)…")
                    }
                }
                .contextMenu {
                    if device.verified && !device.this {
                        Button("Remove \(device.name)…") { Task { await connect.act("revoke", ["device_id": .string(device.id)]) } }
                    }
                }
            }
        } header: {
            Text("Devices")
        } footer: {
            if !account.listVerified {
                Label("Apassy could not verify the device list from Apassy Connect. Nothing was changed.", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            } else {
                // Settings › Devices is the one home of "Add a Device…": a Mac of this
                // account comes back here for its code.
                HStack {
                    if account.listNearlyFull {
                        Label("The device list is nearly full. Removing a device always works.", systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                    Spacer()
                    Button("Add a Device…") {
                        settings.section = .devices
                        Task { await settings.act("devices_action", ["action": "add"]) }
                    }
                    .disabled(locked)
                    .help("Add an iPhone, an Apple Watch, or a Mac in Settings › Devices")
                }
            }
        }
    }
}

private struct GroupSection: View {
    let connect: ConnectModel
    let group: ConnectData.Group
    let locked: Bool

    var body: some View {
        Section {
            ForEach(group.members) { member in
                HStack(spacing: 10) {
                    Image(systemName: "person.crop.circle.fill")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(member.name)
                        Text(member.detail).font(.caption)
                            .foregroundStyle(member.pending ? .orange : .secondary)
                    }
                    Spacer()
                    if member.pending {
                        Button("Confirm…") { Task { await connect.act("confirm_member", ["account_id": .string(member.accountId)]) } }
                            .buttonStyle(.borderedProminent)
                            .disabled(locked)
                            .help("Confirm \(member.name)")
                    }
                    if member.canRemove {
                        Button("Remove…") { Task { await connect.act("remove_member", ["account_id": .string(member.accountId)]) } }
                            .disabled(locked)
                            .help("Remove \(member.name)")
                    }
                }
            }
            HStack {
                Spacer()
                Button("Invite…") { Task { await connect.act("invite") } }
            }
        } header: {
            Text(group.label)
        }
    }
}

// MARK: Shared Vaults and Public Links

private struct SharedVaultsSection: View {
    let connect: ConnectModel
    let share: ConnectData.Share

    var body: some View {
        if share.inGroup || !share.own.isEmpty || !share.others.isEmpty || !share.claims.isEmpty
            || share.error != nil || !share.notes.isEmpty {
            Section {
                if let error = share.error {
                    Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                }
                ForEach(share.notes, id: \.self) { note in
                    Text(note).font(.callout).foregroundStyle(.secondary)
                }
                ForEach(share.own) { store in
                    ownStore(store)
                }
                ForEach(share.others) { store in
                    otherStore(store)
                }
                ForEach(share.claims) { claim in
                    LabeledContent {
                        Button("Confirm…") { send("claim", ["team_id": .string(claim.teamId)]) }
                            .help("Confirm that this account made \(claim.vault)")
                    } label: {
                        Text(claim.line)
                    }
                }
                if share.own.isEmpty && share.others.isEmpty && share.claims.isEmpty {
                    Text("No shared vault yet.").foregroundStyle(.secondary)
                }
            } header: {
                Text("Shared Vaults")
            } footer: {
                if share.inGroup {
                    HStack {
                        Text("They need the vault's passphrase to open it.")
                        Spacer()
                        Button("Accept Shared Vault…") { send("accept") }
                    }
                }
            }
            .disabled(share.busy)
        }
    }

    @ViewBuilder
    private func ownStore(_ store: ConnectData.OwnStore) -> some View {
        LabeledContent {
            if share.inGroup {
                Button("Share with…") { send("share_with", ["team_id": .string(store.teamId), "vault": .string(store.vault)]) }
                    .help("Share \(store.vault) with…")
            }
        } label: {
            Label(store.vault, systemImage: "lock.rectangle.stack")
        }
        ForEach(store.people) { person in
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(person.name)
                        if let state = person.state {
                            Text(state).font(.callout).foregroundStyle(ConnectTone.color(person.stateTone ?? "neutral"))
                        }
                    }
                    if let problem = person.problem {
                        Label(problem, systemImage: "exclamationmark.triangle.fill")
                            .font(.callout).foregroundStyle(.orange)
                    }
                }
                .help(person.label)
                Spacer()
                let fields: [String: JSONValue] = [
                    "team_id": .string(store.teamId), "account": .string(person.account), "name": .string(person.label),
                ]
                if share.inGroup && (person.ended || person.reset) {
                    Button("Share Again…") { send("share_again", fields) }
                        .help("Share \(store.vault) with \(person.name) Again…")
                }
                if !person.ended {
                    Button("Stop Sharing…") { send("stop", fields) }
                        .help("Stop Sharing \(store.vault) with \(person.name)…")
                }
            }
            .padding(.leading, 24)
        }
    }

    private func otherStore(_ store: ConnectData.OtherStore) -> some View {
        let fields: [String: JSONValue] = [
            "team_id": .string(store.teamId), "owner": .string(store.owner), "name": .string(store.title),
        ]
        return LabeledContent {
            HStack {
                if !store.left {
                    if !store.joined {
                        Button("Join") { send("join", fields) }.help("Join \(store.title)")
                    } else {
                        Button("Leave…") { send("leave", fields) }.help("Leave \(store.title)")
                        if store.download {
                            Button("Open…") { send("download", fields) }
                                .buttonStyle(.borderedProminent)
                                .help("Open \(store.title)")
                        }
                    }
                }
            }
        } label: {
            Label(store.title, systemImage: "person.2")
            if let line = store.line {
                if store.checking {
                    Text(line)
                } else {
                    Text(line).foregroundStyle(.orange)
                }
            }
        }
        .help(store.ownerName)
    }

    private func send(_ action: String, _ fields: [String: JSONValue] = [:]) {
        Task { await connect.run("connect_share_act", fields.merging(["action": .string(action)]) { $1 }) }
    }
}

private struct PublicLinksSection: View {
    let connect: ConnectModel
    let links: ConnectData.Links

    @State private var revoking: ConnectData.Link?
    @State private var showUnknown = false

    var body: some View {
        if !links.links.isEmpty || !links.unknown.isEmpty || links.error != nil {
            Section {
                if let error = links.error {
                    LabeledContent {
                        Button("Try Again") { send("retry", nil) }
                    } label: {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    }
                }
                ForEach(links.links) { link in row(link) }
                if !links.unknown.isEmpty {
                    DisclosureGroup(isExpanded: $showUnknown) {
                        ForEach(links.unknown) { link in row(link) }
                    } label: {
                        Text(links.unknown.count == 1 ? "1 link not in this vault" : "\(links.unknown.count) links not in this vault")
                    }
                }
            } header: {
                Text("Public Links")
            }
            .disabled(links.busy)
            .confirmationDialog("Revoke this link?", isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }), presenting: revoking) { link in
                Button("Revoke", role: .destructive) { send("revoke", link) }
            } message: { link in
                Text("“\(link.title)” stops working for everyone who has it.")
            }
        }
    }

    private func row(_ link: ConnectData.Link) -> some View {
        LabeledContent {
            HStack {
                if link.canCopy {
                    Button("Copy") { send("copy", link) }.help("Copy the link \(link.title)")
                }
                if link.canRevoke {
                    Button("Revoke…") { revoking = link }.help("Revoke the link \(link.title)")
                }
            }
        } label: {
            Text(link.title)
            Text(link.detail)
        }
    }

    private func send(_ action: String, _ link: ConnectData.Link?) {
        Task {
            await connect.run("connect_link", [
                "action": .string(action), "uuid": .string(link?.uuid ?? ""), "link_id": .string(link?.linkId ?? ""),
            ])
        }
    }
}

/// The color of a tone of the backend: only for meaning.
enum ConnectTone {
    static func color(_ tone: String) -> Color { SettingsData.color(tone) }
}
