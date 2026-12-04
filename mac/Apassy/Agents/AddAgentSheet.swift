import ApassyMacKit
import SwiftUI

struct AddAgentSheet: View {
    let model: AgentsModel

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s4) {
            Text("Add Agent").font(.title2.bold())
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
            case .cancelled:
                Text("Agent setup was cancelled.")
            case .choosing, .checking, .writing:
                choices.disabled(model.add.inProgress)
            }
            Divider()
            footer
        }
        .padding(DS.s5)
        .frame(width: DS.sheet)
        .onExitCommand { Task { await model.dismissAdd() } }
    }

    private var choices: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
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
                        Icon(name: model.add.host == option.host ? "check" : "circle")
                            .foregroundStyle(model.add.host == option.host ? Color.accentColor : .secondary)
                            .accessibilityHidden(true)
                    }
                    .padding(DS.s2)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(!option.available)
                .accessibilityAddTraits(model.add.host == option.host ? .isSelected : [])
            }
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

    private func description(_ host: AgentHost) -> String {
        switch host {
        case .claudeCode, .codex: "MCP server and prompt hook"
        case .t3Code: "MCP server and prompt hook, through Claude Code"
        case .other, .unknown: "Token for manual MCP setup"
        }
    }
}
