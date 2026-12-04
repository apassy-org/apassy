import AppKit
import SwiftUI

extension View {
    /// The sheets and dialogs of Agents over the main window: "Connect an Agent", the
    /// one-time token, "Choose Credentials", Disconnect, and Rotate. A sheet closes
    /// before its owner check, which is a sheet of its own (`ownerCheckSheet`).
    func agentsSheets() -> some View {
        modifier(AgentsSheets())
    }
}

private struct AgentsSheets: ViewModifier {
    @Environment(AgentsModel.self) private var model

    func body(content: Content) -> some View {
        @Bindable var model = model
        content
            .sheet(isPresented: $model.showingConnect, onDismiss: { Task { await model.runPending() } }) {
                ConnectAgentSheet().ownerCheckSheet(window: "sheet")
            }
            .sheet(isPresented: $model.showingToken) {
                AgentTokenSheet().ownerCheckSheet(window: "sheet")
            }
            .sheet(item: $model.choosing, onDismiss: { Task { await model.runPending() } }) { target in
                ChooseCredentialsSheet(target: target).ownerCheckSheet(window: "sheet")
            }
            .confirmationDialog(
                "Disconnect “\(model.disconnecting?.name ?? "")”?",
                isPresented: Binding(get: { model.disconnecting != nil }, set: { if !$0 { model.disconnecting = nil } }),
                presenting: model.disconnecting
            ) { target in
                Button("Disconnect", role: .destructive) { Task { await model.disconnect(target) } }
                Button("Cancel", role: .cancel) {}
            } message: { target in
                Text(target.remote
                     ? "Its access stops at once. To come back it must connect again and be allowed."
                     : "Its token stops working at once. You can connect the agent again later.")
            }
            .confirmationDialog(
                "Rotate the Token of “\(model.rotating?.name ?? "")”?",
                isPresented: Binding(get: { model.rotating != nil }, set: { if !$0 { model.rotating = nil } }),
                presenting: model.rotating
            ) { target in
                Button("Rotate Token") { Task { await model.rotate(target) } }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("The old token stops working at once. After you confirm, Apassy saves the new token in the settings of the client.")
            }
    }
}

/// The steps of connecting: the dots on top of both sheets.
private struct StepHeader: View {
    let step: Int
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                ForEach(1...3, id: \.self) { index in
                    Capsule()
                        .fill(index <= step ? AnyShapeStyle(.tint) : AnyShapeStyle(.quaternary))
                        .frame(width: index == step ? 22 : 8, height: 6)
                }
                Text("Step \(step) of 3")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 4)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Step \(step) of 3")
            Text(title).font(.headline)
            Text(subtitle)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: - Step 1: choose the client

private struct ConnectAgentSheet: View {
    @Environment(AgentsModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var client: AgentClient = .claude
    @State private var name = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            StepHeader(step: 1, title: "Connect an Agent",
                       subtitle: "Choose the client. Apassy sets it up; there is nothing else to configure.")
            List(AgentClient.allCases, selection: Binding(get: { client }, set: { if let new = $0 { choose(new) } })) { client in
                HStack(spacing: 10) {
                    AgentTile(name: client.name, client: client.rawValue, remote: false, size: 30)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(client.name)
                        Text(client.detail).font(.callout).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 3)
                .tag(client)
            }
            .listStyle(.bordered)
            .alternatingRowBackgrounds(.disabled)
            // The four clients, without an empty band below them.
            .frame(height: 186)

            Form {
                TextField("Name", text: $name, prompt: Text(client.agentName))
            }
            .formStyle(.columns)

            Label("You confirm once that it’s you. Then the bouncer decides each use, and a question waits up to 5 minutes for you.",
                  systemImage: "lock.shield")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Connect \(client.name)") {
                    model.pendingConnect = (client, name.trimmingCharacters(in: .whitespacesAndNewlines))
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    /// A name that the owner did not type follows the client.
    private func choose(_ new: AgentClient) {
        if AgentClient.allCases.contains(where: { $0.agentName == name }) { name = "" }
        client = new
    }
}

// MARK: - Steps 2 and 3: the token, the settings, the first request

/// The new token: Apassy saves the client's settings at once (Claude Code, Codex,
/// T3 Code); for another client the sheet shows the token and the MCP configuration one
/// time. The token lives only in this sheet's state and goes with it.
private struct AgentTokenSheet: View {
    @Environment(AgentsModel.self) private var model
    @State private var token: FreshToken?
    @State private var status: TokenStatus?
    @State private var setupHost = "claude"
    @State private var manual = false

    private var client: AgentClient { AgentClient(id: token?.host ?? "other") }
    private var hostName: String { setupHost == "codex" ? "Codex" : "Claude Code" }
    private var connected: Bool { status?.firstUse == true }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let token {
                StepHeader(step: connected ? 3 : 2, title: "Connect \(token.agentName)",
                           subtitle: client == .other
                           ? "Use this token in the client. Apassy shows it one time."
                           : "Apassy saves the settings of \(client.name). Then start it with the command below.")
                if token.rotated {
                    Label("The old token no longer works.", systemImage: "info.circle")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if client == .other {
                            secrets(token)
                            Text("Add this server to your client. Give it a tool time-out of at least 330 seconds: a question waits up to 5 minutes for you. On another computer, set APASSY_AGENT_TOKEN to the token.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            setup(token)
                            DisclosureGroup("Manual Setup", isExpanded: $manual) {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text("Apassy shows this token one time. Keep it private.")
                                        .font(.callout)
                                        .foregroundStyle(.secondary)
                                    secrets(token)
                                }
                                .padding(.top, 6)
                            }
                        }
                    }
                }
                .frame(maxHeight: 360)
                .fixedSize(horizontal: false, vertical: true)
                Divider()
                waiting(token)
            } else {
                ProgressView("Getting the new token…")
                    .frame(maxWidth: .infinity, minHeight: 120)
            }
            HStack {
                Spacer()
                Button(connected || status?.saved == true || client == .other ? "Done" : "Close") {
                    token = nil
                    Task { await model.finishToken() }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520)
        // Escape does not discard the one-time token.
        .interactiveDismissDisabled()
        .task {
            token = await model.loadToken()
            if token == nil { model.showingToken = false }
            while !Task.isCancelled, token != nil {
                if let new = await model.tokenStatus() {
                    if status == nil { setupHost = new.setupHost }
                    status = new
                }
                try? await Task.sleep(for: .seconds(status?.busy == true ? 0.5 : 2))
            }
        }
        .onDisappear { token = nil }
    }

    @ViewBuilder
    private func setup(_ token: FreshToken) -> some View {
        if let status {
            if status.busy {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Saving the settings of \(hostName)…")
                }
            } else if status.saved {
                Label("Connection settings saved.", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
            } else {
                if let error = status.error {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Picker("Client", selection: $setupHost) {
                        Text("Claude Code").tag("claude")
                        Text("Codex").tag("codex")
                    }
                    .fixedSize()
                    Button(status.error == nil ? "Save Settings" : "Try Again") {
                        Task { await model.setUpAgain(setupHost) }
                    }
                }
            }
        }
        if let command = token.launchCommand {
            VStack(alignment: .leading, spacing: 6) {
                Text("Start \(client == .codex ? "Codex" : "Claude Code") in the Apassy sandbox:")
                CodeBlock(text: command, secret: false) {}
                    .help("The time-out of 660 seconds covers the 5 minutes that a question waits for you.")
                Text(checkStep)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var checkStep: String {
        switch client {
        case .codex: "Then in Codex, run /hooks and trust the Apassy hook, and run /mcp to check that Apassy is connected. Keep Apassy open and the vault unlocked."
        case .t3: "T3 Code starts Claude Code with these settings; for Codex sessions, connect Codex too. In Claude Code, run /mcp to check that Apassy is connected."
        default: "Then in Claude Code, run /mcp to check that Apassy is connected. Keep Apassy open and the vault unlocked."
        }
    }

    /// The token and the MCP configuration: shown, never selectable; Copy goes through
    /// Apassy's clipboard, which clears it after 30 seconds.
    @ViewBuilder
    private func secrets(_ token: FreshToken) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Token").font(.headline)
            CodeBlock(text: token.token, secret: true) { Task { await model.copyToken("token") } }
        }
        VStack(alignment: .leading, spacing: 6) {
            Text("MCP Configuration").font(.headline)
            CodeBlock(text: token.config, secret: true) { Task { await model.copyToken("config") } }
        }
    }

    @ViewBuilder
    private func waiting(_ token: FreshToken) -> some View {
        if connected {
            Label("\(token.agentName) made its first request. The bouncer decides each use; a question shows in Decisions.",
                  systemImage: "checkmark.seal.fill")
                .foregroundStyle(.green)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            HStack(alignment: .top, spacing: 10) {
                ProgressView().controlSize(.small)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Waiting for the first request…")
                    Text("Ask the agent to use a credential. You can close this sheet; the agent stays connected.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

/// A monospaced block with Copy. A secret is not selectable: its Copy goes through the
/// backend (`copy`); other text copies here.
private struct CodeBlock: View {
    let text: String
    let secret: Bool
    let copy: () -> Void
    @State private var copied = false

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Group {
                if secret {
                    Text(text)
                } else {
                    Text(text).textSelection(.enabled)
                }
            }
            .font(.callout.monospaced())
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
            Button {
                if secret {
                    copy()
                } else {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(text, forType: .string)
                }
                copied = true
            } label: {
                Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .help(secret ? "Copy (clears in 30 seconds)" : "Copy")
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(.quinary))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(.separator))
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }
}

// MARK: - Choose Credentials

/// The credentials the agent may see by name. Removing goes at once; adding gives
/// access, so it asks for Touch ID after the sheet closes.
private struct ChooseCredentialsSheet: View {
    @Environment(AgentsModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let target: AgentsModel.Target

    @State private var items: [AgentChoices.Item]?
    @State private var chosen: Set<UInt64> = []
    @State private var search = ""

    private var before: Set<UInt64> { Set(items?.filter(\.chosen).map(\.id) ?? []) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Choose What \(target.name) Can See").font(.headline)
            Text("It sees the names, never the values. Every use still asks the bouncer.")
                .foregroundStyle(.secondary)
            TextField("Search", text: $search, prompt: Text("Search"))
                .textFieldStyle(.roundedBorder)
            List {
                ForEach(shown) { item in
                    Toggle(isOn: Binding(
                        get: { chosen.contains(item.id) },
                        set: { on in if on { chosen.insert(item.id) } else { chosen.remove(item.id) } }
                    )) {
                        HStack(spacing: 8) {
                            ProviderTile(name: item.name, service: item.service, kind: item.kind, size: 22)
                            Text(item.name)
                        }
                    }
                    .toggleStyle(.checkbox)
                }
            }
            .listStyle(.bordered)
            .frame(height: 280)
            .overlay {
                if items == nil {
                    ProgressView()
                } else if shown.isEmpty {
                    ContentUnavailableView.search(text: search)
                }
            }
            if !chosen.subtracting(before).isEmpty {
                Label("Adding credentials asks you to confirm that it’s you.", systemImage: "lock.shield")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save") {
                    if chosen != before { model.pendingChoice = (target.id, chosen) }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(items == nil)
            }
        }
        .padding(20)
        .frame(width: 460)
        .task {
            let loaded = await model.choices(target.id)
            items = loaded
            chosen = Set(loaded.filter(\.chosen).map(\.id))
        }
    }

    private var shown: [AgentChoices.Item] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        return (items ?? []).filter { query.isEmpty || $0.name.lowercased().contains(query) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}
