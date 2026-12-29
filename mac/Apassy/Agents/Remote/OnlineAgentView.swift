import AppKit
import ApassyMacKit
import SwiftUI

/// The steps of the Add Agent sheet for an agent that runs online: the app, the connection of
/// this Mac, and what to do in the app. The owner allows the agent on its own card.
struct OnlineAgentView: View {
    @Binding var setup: OnlineAgentSetup
    var vault: String?
    let close: () -> Void
    private static let tokenSteps = "token-steps"
    private static let newAgents = "new-agents"

    @Environment(RemoteModel.self) private var remote: RemoteModel?
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var copied: String?

    private var snapshot: RemoteSnapshot? { remote?.snapshot }
    private var address: String? { snapshot?.shownAddress }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { scroll in
                ScrollView {
                    VStack(alignment: .leading, spacing: DS.s4) { content }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, DS.s5)
                        .padding(.vertical, DS.s3)
                }
                // The token steps open below the edge of the sheet.
                .onChange(of: setup.usesToken) { _, shown in
                    if shown { withAnimation { scroll.scrollTo(Self.tokenSteps, anchor: .top) } }
                }
                .onChange(of: setup.addedAgents.map(\.id)) { _, ids in
                    if !ids.isEmpty { scroll.scrollTo(Self.newAgents, anchor: .top) }
                }
            }
            Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
            footer
                .padding(.horizontal, DS.s5)
                .frame(maxWidth: .infinity, minHeight: DS.tray)
        }
        .onAppear {
            remote?.setPageVisible(true)
            cancelCheck()
        }
        .onDisappear {
            remote?.setPageVisible(false)
            cancelCheck()
        }
        .onChange(of: snapshot, initial: true) { _, next in setup.observe(next, vault: vault) }
        .onChange(of: vault) { _, next in setup.observe(snapshot, vault: next) }
        .modifier(RemoteCredentialPresenter(model: remote, fromSetup: true))
    }

    @ViewBuilder private var content: some View {
        switch setup.step {
        case .choosing: choices
        case .connection: connection
        case .instructions:
            instructions
            if !setup.addedAgents.isEmpty { added }
        case .added:
            if setup.addedAgents.isEmpty {
                note("The agent was removed.")
            } else {
                added
            }
        }
    }

    // MARK: Steps

    @ViewBuilder private var choices: some View {
        R9Card {
            ForEach(OnlineAgent.allCases) { agent in
                if agent != OnlineAgent.allCases.first { divider }
                let selected = setup.agent == agent
                Button { setup.choose(agent) } label: {
                    HStack(spacing: DS.s3) {
                        Tile(icon: agent == .other ? "link" : "bot").accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: DS.s0_5) {
                            Text(agent.title).fontWeight(.medium).foregroundStyle(R9.fg)
                            Text(agent.summary).font(.callout).foregroundStyle(R9.mut)
                        }
                        Spacer(minLength: DS.s2)
                        if selected { Icon(name: "check").foregroundStyle(R9.link) }
                    }
                    .modifier(RemoteRow())
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        note(OnlineAgent.untested)
    }

    @ViewBuilder private var connection: some View {
        R9SectionHeader("First, a public address for this Mac")
        if let remote, let snapshot, snapshot.available, snapshot.unlocked {
            R9Card { RemoteAccessRows(model: remote, state: snapshot, openConnect: openAccount) }
            if let message = remote.message { problem(message) }
        } else if remote == nil || snapshot?.available == false {
            problem("This copy of Apassy cannot use remote access.")
        } else if snapshot?.unlocked == false {
            problem("Unlock the vault first.")
        } else if let message = remote?.message {
            problem(message)
            Button("Try Again") { Task { await remote?.reload() } }
        } else {
            ProgressView().frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder private var instructions: some View {
        if let address = setup.address {
            VStack(alignment: .leading, spacing: DS.s2) {
                R9SectionHeader("MCP address")
                R9Card { copyRow(address, label: "Copy address").modifier(RemoteRow()) }
            }
            VStack(alignment: .leading, spacing: DS.s2) {
                R9SectionHeader("In \(setup.agent.title)")
                R9Card {
                    let steps = setup.agent.steps(address: address)
                    ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                        if index > 0 { divider }
                        stepRow(index + 1, step)
                    }
                    divider
                    stepRow(steps.count + 1, .approval)
                }
                ForEach(setup.agent.cautions(address: address), id: \.text) { note($0.text, help: $0.help) }
            }
            if let token = setup.agent.tokenFallback(address: address) {
                DisclosureGroup("No OAuth in the app? Use a token", isExpanded: $setup.usesToken) { fallback(token) }
                    .font(.callout)
                    .id(Self.tokenSteps)
            }
        } else {
            problem("The address stopped working.")
            Button("Check Connection") { setup.repairConnection() }
        }
    }

    private func fallback(_ token: OnlineAgent.TokenFallback) -> some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            R9Card {
                stepRow(1, .install)
                Button("Open Tools Settings") { router?.openSettings(section: SettingsSection.tools.rawValue) }
                    .modifier(RemoteRow())
                divider
                stepRow(2, .run(token.commands))
                divider
                stepRow(3, token.use)
            }
            note("The token works for \(OnlineAgent.tokenDays) days. Do not paste it into a chat.")
        }
        .padding(.top, DS.s2)
    }

    private var added: some View {
        R9Card {
            ForEach(setup.addedAgents) { agent in
                if agent.id != setup.addedAgents.first?.id { divider }
                HStack(spacing: DS.s2) {
                    Icon(name: "circle-check").foregroundStyle(Color.successText).accessibilityHidden(true)
                    Text(verbatim: "\(agent.name) is added.").lineLimit(1).help(agent.name)
                    Spacer(minLength: DS.s1)
                    if let remote {
                        Button("Choose Credentials…") { remote.chooseCredentials(agent, fromSetup: true) }
                            .fixedSize()
                            .disabled(remote.changing || snapshot?.unlocked != true)
                            .accessibilityLabel("Choose credentials for \(agent.name)")
                    }
                }
                .modifier(RemoteRow())
            }
        }
        .id(Self.newAgents)
    }

    // MARK: Parts

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }

    private func note(_ text: String, help: String? = nil) -> some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
            .help(help ?? "")
            .accessibilityHint(help ?? "")
    }

    private func problem(_ text: String) -> some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(R9.bad)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func stepRow(_ number: Int, _ step: OnlineAgent.Step) -> some View {
        HStack(alignment: .top, spacing: DS.s3) {
            Text("\(number)").font(.callout.monospacedDigit()).foregroundStyle(R9.mut)
            VStack(alignment: .leading, spacing: DS.s1) {
                HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                    Text(step.text)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(step.help ?? "")
                        .accessibilityHint(step.help ?? "")
                    Spacer(minLength: DS.s2)
                    if let link = step.link {
                        Link("Open…", destination: link)
                            .font(.callout)
                            .fixedSize()
                            .accessibilityLabel("Open \(link.host() ?? "the website")")
                    }
                }
                if let text = step.copy { copyRow(text, label: "Copy text of step \(number)") }
            }
        }
        .modifier(RemoteRow())
    }

    private func copyRow(_ text: String, label: String) -> some View {
        HStack(spacing: DS.s2) {
            Text(verbatim: text)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: DS.s2)
            Button(copied == text ? "Copied" : "Copy") {
                NSPasteboard.general.clearContents()
                if NSPasteboard.general.setString(text, forType: .string) { copied = text }
            }
            .fixedSize()
            .accessibilityLabel(label)
            .accessibilityValue(copied == text ? "Copied" : "")
        }
    }

    private var footer: some View {
        HStack(spacing: DS.s2) {
            switch setup.step {
            case .choosing:
                Spacer()
                cancel
                PrimaryButton(title: "Continue") { setup.next(snapshot) }
            case .connection:
                back
                Spacer()
                cancel
                PrimaryButton(title: "Continue", enabled: address != nil) { setup.next(snapshot) }
            case .instructions:
                back
                if setup.addedAgents.isEmpty && setup.address != nil {
                    ProgressView().controlSize(.small)
                    Text("Waiting for the agent…").font(.callout).foregroundStyle(R9.mut)
                }
                Spacer()
                Button("Close", action: close)
            case .added:
                Spacer()
                PrimaryButton(title: "Done", action: close)
            }
        }
    }

    private var back: some View {
        Button("Back") {
            cancelCheck()
            setup.back()
        }
    }
    private var cancel: some View { Button("Cancel", action: close) }

    /// Only the connection step shows the owner check. It must not wait where nobody sees it.
    private func cancelCheck() {
        guard let remote, let check = remote.ownerCheck?.checkID else { return }
        Task { await remote.cancel(checkID: check) }
    }

    private func openAccount() { router?.openSettings(section: SettingsSection.connect.rawValue) }
}
