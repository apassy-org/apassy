import ApassyMacKit
import SwiftUI

struct AddAgentSheet: View {
    let model: AgentsModel
    var vault: String?
    /// It stays here, so a look at the other place does not lose the steps.
    @State private var online = OnlineAgentSetup()

    var body: some View {
        VStack(spacing: 0) {
            header
            switch model.addPlace {
            case .local: local
            case .remote: OnlineAgentView(setup: $online, vault: vault) { Task { await model.dismissAdd() } }
            }
        }
        .frame(width: DS.sheet, height: 500)
        .onExitCommand { Task { await model.dismissAdd() } }
    }

    private var header: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: model.addPlace == .local ? "square-terminal" : "link", size: DS.lead)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text("Add an agent")
                    .font(.system(size: 15, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                Text(model.addPlace == .local ? "It runs on this Mac." : "It runs online and connects to this Mac.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: DS.s2)
            Picker("Where the agent runs", selection: Binding(
                get: { model.addPlace }, set: { model.setAddPlace($0) }
            )) {
                ForEach(AgentPlace.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .disabled(!model.canChangeAddPlace)
        }
        .padding(.horizontal, DS.s5)
        .padding(.top, DS.s5)
        .padding(.bottom, DS.s2)
    }

    private var local: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    content
                } footer: {
                    switch model.add.phase {
                    case .choosing, .checking, .writing:
                        Text(hostFooter).font(.callout).foregroundStyle(.secondary)
                    default:
                        EmptyView()
                    }
                }
            }
            .formStyle(.grouped)

            footer
                .padding(.horizontal, DS.s5)
                .frame(maxWidth: .infinity, minHeight: DS.tray)
                .frame(height: model.ownerCheck?.method == .touchID ? DS.tray : nil)
                .background {
                    if model.ownerCheck != nil {
                        Rectangle().fill(.quaternary)
                    }
                }
                .background(.background)
        }
    }

    @ViewBuilder private var content: some View {
        switch model.add.phase {
        case .done(let token?, let command):
            AgentTokenView(token: token, command: command)
        case .done:
            Label {
                Text("\(model.add.host.title) is ready for its first request.")
            } icon: {
                Icon(name: "circle-check")
            }
        case .failed(_, let message):
            Label {
                Text(message)
            } icon: {
                Icon(name: "circle-alert")
            }
            .foregroundStyle(Color.productionText)
            .fixedSize(horizontal: false, vertical: true)
        case .otherVault(let message):
            Label {
                Text(message)
            } icon: {
                Icon(name: "circle-alert")
            }
            .fixedSize(horizontal: false, vertical: true)
        case .cancelled:
            Text("Agent setup was cancelled.")
        case .choosing, .checking, .writing:
            choices.disabled(model.add.inProgress)
        }
    }

    private var choices: some View {
        ForEach(model.hosts) { option in
            Button {
                model.choose(option.host)
            } label: {
                HStack(spacing: DS.s3) {
                    Tile(icon: "square-terminal").accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text(option.host.title).fontWeight(.medium)
                        Text(option.reason ?? description(option.host))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: DS.s2)
                    if model.add.host == option.host {
                        Icon(name: "check").foregroundStyle(Color.accentColor)
                    }
                }
                .padding(DS.s2)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!option.available)
            .accessibilityAddTraits(model.add.host == option.host ? .isSelected : [])
        }
    }

    @ViewBuilder private var footer: some View {
        if let check = model.ownerCheck {
            switch check.method {
            case .touchID:
                let title = "Touch ID to set up \(model.add.host.title)"
                HStack(spacing: DS.s3) {
                    TouchIDGlyph(check: check, model: model, label: title, simulated: model.simulated)
                    OwnerCheckStrip(check: check, model: model, title: title)
                }
            case .passphrase:
                PassphraseRow(action: action, check: check, model: model)
            case .unknown:
                Button("Cancel") { Task { await model.dismissAdd() } }
            }
        } else {
            HStack {
                switch model.add.phase {
                case .checking, .writing:
                    ProgressView().controlSize(.small)
                    Text(isWriting ? "Saving host settings…" : "Waiting for the owner check…")
                    Spacer()
                    Button("Cancel") { Task { await model.dismissAdd() } }
                case .choosing:
                    Spacer()
                    Button("Cancel") { Task { await model.dismissAdd() } }
                    PrimaryButton(title: action, enabled: model.hosts.contains { $0.available && $0.host == model.add.host }) {
                        Task { await model.startSetup() }
                    }
                case .otherVault:
                    Spacer()
                    Button("Cancel") { Task { await model.dismissAdd() } }
                        .keyboardShortcut(.cancelAction)
                    // Not the default action: the current connection stops working.
                    Button("Replace", role: .destructive) { Task { await model.replaceConnection() } }
                case .done, .failed, .cancelled:
                    Spacer()
                    PrimaryButton(title: "Done") { Task { await model.dismissAdd() } }
                }
            }
        }
    }

    private var isWriting: Bool {
        if case .writing = model.add.phase { return true }
        return false
    }

    private var action: String {
        model.add.host == .other ? "Add Agent" : "Set Up \(model.add.host.title)"
    }

    private var hostFooter: String {
        switch model.add.host {
        case .claudeCode: "Apassy adds its MCP server and prompt hook to Claude Code."
        case .codex: "Apassy adds its MCP server and prompt hook to Codex. Use /hooks to trust the hook."
        case .t3Code: "Apassy adds its MCP server and prompt hook through Claude Code."
        case .other, .unknown: "Add the token and MCP server to a client on this Mac. The token does not work online."
        }
    }

    private func description(_ host: AgentHost) -> String {
        switch host {
        case .claudeCode, .codex: "MCP server and prompt hook"
        case .t3Code: "MCP server and prompt hook, through Claude Code"
        case .other, .unknown: "Token for another MCP client on this Mac"
        }
    }
}
