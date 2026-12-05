import AppKit
import SwiftUI

/// The list column of Agents: the agents of every Mac of the vault, or the activity of
/// all of them (a segmented control on top, as Bouncer › Logs was its own place).
struct AgentsListView: View {
    @Environment(AgentsModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Group {
            switch model.mode {
            case .agents: AgentsList()
            case .activity: ActivityList()
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            Picker("Show", selection: $model.mode) {
                ForEach(AgentsModel.Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .navigationTitle(model.mode.rawValue)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { model.showingConnect = true } label: {
                    Label("Connect an Agent…", systemImage: "plus")
                }
                .help("Connect an agent")
            }
        }
        .task { await model.reload() }
    }
}

private struct AgentsList: View {
    @Environment(AgentsModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.selection) {
            if let access = model.listing?.remoteAccess {
                Section {
                    RemoteAccessRow(access: access).tag(AgentsModel.Selection.remoteAccess)
                }
            }
            if model.connectedCount > 0 || !model.disconnected.isEmpty {
                ForEach(model.listing?.environments ?? []) { environment in
                    let rows = model.rows(in: environment)
                    Section {
                        ForEach(rows) { row in
                            AgentRowView(row: row).tag(AgentsModel.Selection.agent(row.key))
                        }
                        if rows.isEmpty {
                            Text(environment.note ?? (environment.neverReported ? "Never reported." : "No agents."))
                                .foregroundStyle(.secondary)
                        }
                    } header: {
                        EnvironmentHeader(environment: environment)
                    }
                }
                if !model.disconnected.isEmpty {
                    Section("Disconnected") {
                        ForEach(model.disconnected) { row in
                            AgentRowView(row: row).tag(AgentsModel.Selection.agent(row.key))
                        }
                    }
                }
            }
        }
        .overlay {
            if model.listing == nil {
                ProgressView()
            } else if model.connectedCount == 0, model.disconnected.isEmpty {
                ContentUnavailableView {
                    Label("No Agents Connected", systemImage: "cpu")
                } description: {
                    Text("Connect Claude Code, Codex, or another MCP client. The bouncer decides each use; you never paste a secret.")
                } actions: {
                    Button("Connect an Agent…") { model.showingConnect = true }
                        .buttonStyle(.borderedProminent)
                }
                // The remote access row stays above the empty state.
                .padding(.top, model.listing?.remoteAccess == nil ? 0 : 90)
            }
        }
        .listStyle(.inset)
        .environment(\.defaultMinListRowHeight, 44)
        .navigationSubtitle(model.connectedCount == 1 ? "1 agent" : "\(model.connectedCount) agents")
    }
}

private struct EnvironmentHeader: View {
    let environment: AgentEnvironment

    var body: some View {
        HStack(spacing: 6) {
            Text(environment.name)
            if !environment.detail.isEmpty {
                Text(environment.detail).foregroundStyle(.tertiary).fontWeight(.regular)
            }
        }
    }
}

private struct AgentRowView: View {
    @Environment(AgentsModel.self) private var model
    let row: AgentRow

    var body: some View {
        HStack(spacing: 10) {
            AgentTile(name: row.name, client: row.client, remote: row.remote, size: 28)
            VStack(alignment: .leading, spacing: 1) {
                Text(row.name).lineLimit(1)
                Text(row.projects.isEmpty ? (row.remote ? "Remote MCP client" : "No project") : row.projects.joined(separator: ", "))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            AgentStatus(text: row.disconnected ? "Disconnected" : row.status, tone: row.disconnected ? "neutral" : row.tone)
        }
        .frame(minHeight: 40)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("agent.\(row.name)")
        .opacity(row.disconnected ? 0.6 : 1)
        .contextMenu {
            Button("Show All Activity") { model.showActivity(of: row.name) }
            if let id = row.id, !row.disconnected {
                Divider()
                Button("Disconnect…", role: .destructive) {
                    model.disconnecting = .init(id: id, name: row.name, remote: row.remote)
                }
            }
        }
    }
}

/// "Waits for you", "Active now", "25 min ago": the words carry the meaning, the color
/// only repeats it.
struct AgentStatus: View {
    let text: String
    let tone: String

    var body: some View {
        HStack(spacing: 4) {
            if tone == "warning" { Image(systemName: "clock.fill").accessibilityHidden(true) }
            if tone == "good" { Image(systemName: "circle.fill").imageScale(.small).accessibilityHidden(true) }
            Text(text == "—" ? "Not used yet" : text)
        }
        .font(.callout)
        .foregroundStyle(color)
        .lineLimit(1)
    }

    private var color: Color {
        switch tone {
        case "good": .green
        case "warning": .orange
        case "critical": .red
        default: .secondary
        }
    }
}

/// The tile of an agent: the letter of its client in the client's color, with a cloud
/// badge for a remote agent. The colors of the egui `kit::agent_color`.
struct AgentTile: View {
    let name: String
    let client: String
    let remote: Bool
    let size: CGFloat

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
            .fill(fill.gradient)
            .frame(width: size, height: size)
            .overlay {
                Text(letter)
                    .font(.system(size: size * 0.46, weight: .semibold))
                    .foregroundStyle(.white)
            }
            .overlay(alignment: .bottomTrailing) {
                if remote {
                    Image(systemName: "cloud.fill")
                        .font(.system(size: size * 0.3))
                        .foregroundStyle(.white, .blue)
                        .padding(size * 0.06)
                        .background(Circle().fill(.blue))
                        .offset(x: size * 0.14, y: size * 0.14)
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Remote agent")
            .accessibilityHidden(!remote)
    }

    private var letter: String {
        String((name.first { $0.isLetter || $0.isNumber } ?? "A")).uppercased()
    }

    private var fill: Color {
        switch client {
        case "claude": Color(rgb: 0xD97757)
        case "codex": Color(rgb: 0x10A37F)
        case "t3": Color(rgb: 0x6E5AE6)
        default: remote ? Color(rgb: 0x24292F) : .gray
        }
    }
}

private struct RemoteAccessRow: View {
    let access: RemoteAccess

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "globe")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 28, height: 28)
                .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.blue.gradient))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text("Remote Access")
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            AgentStatus(text: access.on ? "On" : "Off", tone: access.on ? "good" : "neutral")
        }
        .frame(minHeight: 40)
        .accessibilityElement(children: .combine)
    }

    private var subtitle: String {
        if access.reading { return "Checking Tailscale…" }
        if let problem = access.problem { return problem.line }
        return access.on ? "Cloud agents can reach this Mac" : "For cloud agents on the internet"
    }
}

// MARK: - Detail

struct AgentDetailView: View {
    @Environment(AgentsModel.self) private var model

    var body: some View {
        page
            // Always an item here, so the list's button stays over the list: More of the
            // agents (off without one), nothing for an event of Activity.
            .toolbar {
                if model.mode == .agents {
                    ToolbarItem(placement: .primaryAction) { AgentMoreMenu(detail: shownAgent) }
                } else {
                    ToolbarPlaceholder()
                }
            }
    }

    /// The agent whose page shows, if any.
    private var shownAgent: AgentDetail? {
        guard model.mode == .agents, case .agent(let key) = model.selection, let detail = model.detail, detail.key == key else {
            return nil
        }
        return detail
    }

    @ViewBuilder private var page: some View {
        switch model.mode {
        case .activity:
            if let event = model.selectedEvent {
                ActivityDetailView(event: event)
            } else {
                ContentUnavailableView("No Event Selected", systemImage: "list.bullet.rectangle",
                                       description: Text("Select a run or a connection to see what happened."))
            }
        case .agents:
            switch model.selection {
            case .remoteAccess:
                if let access = model.listing?.remoteAccess {
                    RemoteAccessView(access: access)
                } else {
                    ContentUnavailableView("No Remote Access", systemImage: "globe",
                                           description: Text("This build of Apassy has no remote access."))
                }
            case .agent(let key):
                if let detail = model.detail, detail.key == key {
                    AgentPageView(detail: detail)
                } else {
                    ProgressView()
                }
            case nil:
                ContentUnavailableView("No Agent Selected", systemImage: "cpu",
                                       description: Text("Select an agent to see what it can use and what it did."))
            }
        }
    }
}

/// Show All Activity, Rotate Token…, and Disconnect… of the agent on screen.
private struct AgentMoreMenu: View {
    @Environment(AgentsModel.self) private var model
    let detail: AgentDetail?

    var body: some View {
        Menu {
            if let detail {
                let target = detail.id.map { AgentsModel.Target(id: $0, name: detail.name, remote: detail.remote) }
                Button("Show All Activity") { model.showActivity(of: detail.name) }
                if detail.thisMac, !detail.disconnected, !detail.remote, detail.canRotate, let target {
                    Button("Rotate Token…") { model.rotating = target }
                }
                if detail.editable, let target {
                    Divider()
                    Button("Disconnect…", role: .destructive) { model.disconnecting = target }
                }
            }
        } label: {
            Label("More", systemImage: "ellipsis")
        }
        .help("More actions for this agent")
        .disabled(detail == nil)
    }
}

/// The page of one agent. An agent of another Mac only shows: it changes on that Mac.
private struct AgentPageView: View {
    @Environment(AgentsModel.self) private var model
    let detail: AgentDetail

    @State private var note = ""

    private var target: AgentsModel.Target? {
        detail.id.map { AgentsModel.Target(id: $0, name: detail.name, remote: detail.remote) }
    }

    var body: some View {
        ScrollViewReader { proxy in
            page
                .task(id: detail.key) {
                    // Demo snapshots of the end of the page: `-ApassyDemoAgentsBottom`.
                    guard model.app.isDemo, CommandLine.arguments.contains("-ApassyDemoAgentsBottom") else { return }
                    try? await Task.sleep(for: .milliseconds(500))
                    proxy.scrollTo("note", anchor: .top)
                }
        }
    }

    private var page: some View {
        Form {
            Section {} header: {
                PageHeader(title: detail.name) {
                    AgentTile(name: detail.name, client: detail.client, remote: detail.remote, size: 52)
                } line: {
                    HStack(spacing: 6) {
                        Text(detail.line)
                        if detail.remote { TagLabel(text: "Remote") }
                        if detail.disconnected { TagLabel(text: "Disconnected") }
                    }
                }
                // The egui page's help button: the rows below say the rest.
                .help(detail.help.joined(separator: " "))
            }

            if detail.tokenExpired, let target {
                Section {
                    Label("The token expired. \(detail.name) cannot use credentials until it has a new one.",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Button("Rotate Token…") { model.rotating = target }
                }
            }

            Section {
                LabeledContent("Client", value: AgentClient(id: detail.client).name)
                LabeledContent("Mac", value: detail.envName)
                if let connected = detail.connectedAt {
                    LabeledContent("Connected") {
                        Text(AgentsTime.date(connected), format: .dateTime.day().month().year())
                    }
                }
                LabeledContent("Last use") {
                    if let last = detail.lastActive {
                        Text(AgentsTime.date(last), format: .relative(presentation: .named))
                    } else {
                        Text("Not used yet")
                    }
                }
                ForEach(detail.tiles, id: \.self) { tile in
                    LabeledContent(tile.label + (tile.label == "Runs" ? " (7 days)" : "")) {
                        Text([tile.value, tile.share.map { "(\($0))" }].compactMap { $0 }.joined(separator: " "))
                            .monospacedDigit()
                    }
                }
            }

            Section("Projects") {
                if detail.projects.isEmpty {
                    Text("No project yet.").foregroundStyle(.secondary)
                }
                ForEach(detail.projects, id: \.self) { project in
                    Label(project, systemImage: "folder")
                }
            }

            Section {
                if detail.runs.isEmpty {
                    Text("No runs in the last 7 days.").foregroundStyle(.secondary)
                }
                ForEach(detail.runs, id: \.self) { run in
                    RunRow(run: run)
                }
                Button("Show All Activity") { model.showActivity(of: detail.name) }
            } header: {
                Text("Recent Activity")
            }

            if let see = detail.canSee {
                CanSeeSection(detail: detail, see: see)
            }

            if !detail.programs.isEmpty, let id = detail.id {
                Section {
                    ForEach(detail.programs, id: \.self) { program in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(program.command).font(.body.monospaced())
                                Text("\(program.path) · \(program.project)")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            Spacer()
                            if detail.editable {
                                Button("Forget") { Task { await model.forgetProgram(id, program.id) } }
                                    .help("Its next capture asks you again")
                            }
                        }
                    }
                } header: {
                    Text("Allowed Programs")
                } footer: {
                    Text("Programs you allowed to capture a credential for this agent.")
                }
            }

            Section {
                if detail.editable, let id = detail.id {
                    TextEditor(text: $note)
                        .scrollContentBackground(.hidden)
                        .font(.body)
                        .frame(minHeight: 54)
                        .accessibilityLabel("Note for the bouncer")
                    HStack {
                        Spacer()
                        Button("Save Note") { Task { await model.saveNote(id, note) } }
                            .disabled(note.trimmingCharacters(in: .whitespacesAndNewlines)
                                == detail.note.trimmingCharacters(in: .whitespacesAndNewlines))
                    }
                } else {
                    Text(detail.note.isEmpty ? "No note." : detail.note)
                        .foregroundStyle(detail.note.isEmpty ? .secondary : .primary)
                }
            } header: {
                Text("Note for the Bouncer").id("note")
            } footer: {
                Text(detail.thisMac
                     ? "A hint, not a limit. For example: CI agent for Acme, only the Stripe test key."
                     : "Change it on \(detail.envName).")
            }

            if detail.thisMac, !detail.disconnected {
                Section {
                    if detail.remote {
                        LabeledContent("Access", value: "Renews while it stays connected")
                    } else {
                        LabeledContent(detail.tokenExpired ? "Expired" : "Valid until") {
                            if let end = detail.tokenEnd {
                                Text(AgentsTime.date(end), format: .dateTime.day().month().year())
                            } else {
                                Text("No end")
                            }
                        }
                        if let days = detail.tokenLifetimeDays {
                            LabeledContent("New tokens last", value: days == 1 ? "1 day" : "\(days) days")
                        }
                        if detail.canRotate, let target {
                            Button("Rotate Token…") { model.rotating = target }
                        }
                    }
                } header: {
                    Text("Access Token")
                } footer: {
                    if !detail.remote {
                        Text("A new token stops the old one at once. Change the lifetime with “apassy agent lifetime DAYS”.")
                    }
                }
            }

            if detail.editable, let target {
                Section {
                    Button("Disconnect \(detail.name)…", role: .destructive) { model.disconnecting = target }
                        .foregroundStyle(.red)
                } footer: {
                    Text(detail.remote
                         ? "Its access stops at once. To come back it must connect again and be allowed."
                         : "Its token stops working at once. You can connect it again later.")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(detail.name)
        .task(id: detail.key + "\u{1}" + detail.note) { note = detail.note }
    }
}

private struct RunRow: View {
    let run: AgentDetail.Run

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            OutcomeMark(mark: run.mark)
            VStack(alignment: .leading, spacing: 2) {
                Text(run.first)
                    .font(run.mono ? .body.monospaced() : .body)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(run.second).font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Text(AgentsTime.date(run.at), format: .relative(presentation: .named))
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }
}

/// The mark of an outcome; the text next to it says the outcome.
struct OutcomeMark: View {
    let mark: String

    var body: some View {
        let (symbol, color): (String, Color) = switch mark {
        case "waits": ("clock.fill", .orange)
        case "denied": ("xmark.octagon.fill", .red)
        case "allowed_bouncer": ("checkmark.circle.fill", .green)
        case "allowed": ("checkmark.circle.fill", .blue)
        default: ("arrow.left.arrow.right.circle.fill", .secondary)
        }
        Image(systemName: symbol)
            .foregroundStyle(color)
            .frame(width: 18)
            .accessibilityHidden(true)
    }
}

/// What an agent of this Mac can see: the names it may use, and its exceptions.
private struct CanSeeSection: View {
    @Environment(AgentsModel.self) private var model
    let detail: AgentDetail
    let see: AgentDetail.CanSee

    var body: some View {
        Section {
            if see.all {
                Label("The names of all credentials", systemImage: "key")
            } else if see.nothing {
                Label("No credentials yet", systemImage: "key.slash")
                    .foregroundStyle(.secondary)
            }
            ForEach(see.rows, id: \.self) { row in
                HStack {
                    Label(row.name, systemImage: symbol(row.kind))
                    Spacer()
                    if row.kind != "only" {
                        Text(row.kind == "never" ? "Never" : "Always asks")
                            .foregroundStyle(.secondary)
                    }
                    if detail.editable, let id = detail.id {
                        Button {
                            Task { await model.removeException(id, row) }
                        } label: {
                            Label("Remove", systemImage: "minus.circle")
                        }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless)
                        .help(row.kind == "only" ? "Remove: it no longer sees this credential"
                              : "Remove the exception (asks you to confirm that it’s you)")
                    }
                }
            }
            if detail.editable, let id = detail.id {
                Button("Choose Credentials…") {
                    model.choosing = .init(id: id, name: detail.name, remote: detail.remote)
                }
            }
        } header: {
            Text("What It Can See")
        } footer: {
            Text("It sees the names, never the values. Every use still asks the bouncer.")
        }
    }

    private func symbol(_ kind: String) -> String {
        switch kind {
        case "never": "nosign"
        case "always_ask": "questionmark.circle"
        default: "key"
        }
    }
}

// MARK: - Remote access

private struct RemoteAccessView: View {
    @Environment(AgentsModel.self) private var model
    let access: RemoteAccess

    var body: some View {
        Form {
            Section {
                Toggle("Remote Access", isOn: Binding(
                    get: { access.on },
                    set: { on in Task { await model.setRemoteAccess(on) } }
                ))
                .disabled(!access.enabled)
                if access.reading {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Checking Tailscale…").foregroundStyle(.secondary)
                    }
                }
                if let address = access.address {
                    AddressRow(title: "MCP address", address: address)
                }
                if let problem = access.problem {
                    HStack {
                        Label(problem.line, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(problem.tone == "critical" ? .red : .orange)
                        Spacer()
                        if let fix = problem.button {
                            if let link = fix.link, let url = URL(string: link), link.hasPrefix("https://") {
                                Link(fix.label, destination: url)
                            } else {
                                Button(fix.label) { Task { await model.fix(fix) } }
                            }
                        }
                    }
                }
                if access.noRemoteAgents {
                    Text("No remote agent connected yet. Give it the address: it asks to connect, and you allow it in Decisions.")
                        .foregroundStyle(.secondary)
                }
            } footer: {
                Text(access.help.joined(separator: " "))
            }

            if let connect = access.connect {
                Section {
                    Toggle("Apassy Connect", isOn: Binding(
                        get: { connect.on },
                        set: { on in Task { await model.setConnectRoute(on) } }
                    ))
                    .disabled(!connect.enabled)
                    LabeledContent("Status") {
                        AgentStatus(text: connect.line, tone: connect.tone)
                    }
                    if let address = connect.address {
                        AddressRow(title: "Connect address", address: address)
                    }
                    if let certificate = connect.certificate {
                        Label(certificate, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                } footer: {
                    Text(access.connectHelp.joined(separator: " "))
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Remote Access")
    }
}

/// An address of this Mac (no secret): selectable, with Copy.
private struct AddressRow: View {
    let title: String
    let address: String

    var body: some View {
        LabeledContent(title) {
            HStack(spacing: 6) {
                Text(address)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
                CopyPlainButton(text: address)
            }
        }
    }
}

/// Copy text that is no secret (an address, a command) to the clipboard.
struct CopyPlainButton: View {
    let text: String
    @State private var copied = false

    var body: some View {
        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            copied = true
        } label: {
            Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.borderless)
        .help(copied ? "Copied" : "Copy")
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }
}

// The menu commands of Agents ("Connect an Agent…", ⌘3) are in `AppMenuCommands`.
