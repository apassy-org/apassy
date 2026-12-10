import AppKit
import ApassyMacKit
import Observation
import SwiftUI

struct RemoteRoot: View, AppDomain {
    @MainActor @Observable fileprivate final class Domain {
        var model: RemoteModel?
    }

    private static let domain = Domain()

    @Environment(RemoteModel.self) private var model: RemoteModel?

    static func start(_ context: DomainContext) {
        domain.model = RemoteModel(core: context.core)
    }

    static func receive(_ event: CoreEvent) async {
        domain.model?.receive(event)
    }

    static func stop() {
        domain.model?.stop()
        domain.model = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        RemoteEnvironment()
    }

    var body: some View {
        if let model {
            RemoteSection(model: model)
                .onAppear { model.setPageVisible(true) }
                .onDisappear {
                    model.setPageVisible(false)
                    let checkID = model.ownerCheck?.checkID
                    Task { await model.cancel(checkID: checkID) }
                }
        }
    }

    private struct RemoteEnvironment: ViewModifier {
        func body(content: Content) -> some View {
            content.environment(RemoteRoot.domain.model)
        }
    }
}

struct RemoteSection: View {
    let model: RemoteModel

    private struct Removal {
        let agent: RemoteSnapshot.Agent
        let sessionRevision: Int
    }

    /// Three agents and the start of the next one.
    private static let agentsHeightLimit: CGFloat = 148

    @State private var removal: Removal?
    @State private var agentsHeight: CGFloat = 0
    @State private var migrationPin: String?

    var body: some View {
        if let state = model.snapshot, state.available, state.unlocked {
            VStack(alignment: .leading, spacing: DS.s2) {
                Text("Remote Agents").font(.headline)
                HStack(spacing: DS.s2) {
                    Text("Remote access").accessibilityHidden(true)
                    Spacer(minLength: DS.s2)
                    Toggle("Remote access", isOn: Binding(
                        get: { state.routeOn },
                        set: { on in Task { await model.setEnabled(on) } }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(model.changing || (!state.routeOn && (!state.loaded || state.problem?.preventsEnable == true)))
                }
                Text("Cloud agents can reach this Mac from the internet through Tailscale Funnel while the vault is unlocked. You approve each agent and each run.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if state.starting || !state.loaded {
                    HStack(spacing: DS.s2) {
                        ProgressView().controlSize(.small)
                        Text(state.starting ? "Remote access is starting…" : "Apassy is checking remote access…")
                            .font(.callout)
                    }
                } else if let problem = state.problem {
                    problemRow(problem)
                } else if let address = state.address {
                    HStack(alignment: .top, spacing: DS.s2) {
                        VStack(alignment: .leading, spacing: DS.s1) {
                            if state.agents.isEmpty {
                                Text("Give this address to a cloud agent.").foregroundStyle(.secondary)
                            }
                            Text(address).textSelection(.enabled)
                        }
                        Spacer(minLength: DS.s2)
                        Button("Copy Address") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(address, forType: .string)
                        }
                        .fixedSize()
                    }
                    .font(.callout)
                }

                if let check = model.ownerCheck {
                    ownerCheck(check)
                }

                if let pin = state.identityPin {
                    VStack(alignment: .leading, spacing: DS.s1) {
                        Text("Node identity").font(.callout.weight(.semibold))
                        Text(pin).font(.caption.monospaced()).textSelection(.enabled)
                        if state.identityMigrated == true {
                            Text("Node identity upgraded. Every previously paired device must pair again. Open Devices and use Add a Device.")
                                .font(.callout).foregroundStyle(.secondary)
                        } else {
                            Button("Upgrade Node Identity…") { migrationPin = pin }
                                .disabled(model.changing)
                        }
                    }
                }

                if !state.agents.isEmpty {
                    agentList(state.agents)
                }

                if let message = model.message {
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(Color.productionText)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(DS.s3)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.bar)
            .onChange(of: model.sessionRevision) {
                removal = nil
                migrationPin = nil
            }
            .confirmationDialog("Upgrade node identity?", isPresented: Binding(
                get: { migrationPin != nil },
                set: { shown in if !shown { migrationPin = nil } }
            ), titleVisibility: .visible, presenting: migrationPin) { pin in
                Button("Upgrade Node Identity", role: .destructive) {
                    Task { await model.migrateIdentity(pin: pin) }
                }
                Button("Cancel", role: .cancel) {}
            } message: { pin in
                Text("Replace the node identity with fingerprint \(pin)? Every paired device must pair again using Devices > Add a Device. Apassy will require a fresh owner check.")
            }
            .confirmationDialog("Remove remote agent?", isPresented: Binding(
                get: { removal != nil },
                set: { shown in if !shown { removal = nil } }
            ), titleVisibility: .visible, presenting: removal) { selected in
                Button("Remove", role: .destructive) {
                    Task {
                        guard selected.sessionRevision == model.sessionRevision else { return }
                        await model.remove(selected.agent.id)
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { selected in
                Text("This stops remote access for \(selected.agent.name). The agent must connect again and you must approve it before it can use remote access.")
            }
        }
    }

    /// The list scrolls after about three agents: the switch and the local agents stay in
    /// the window at its minimum size.
    private func agentList(_ agents: [RemoteSnapshot.Agent]) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s2) {
                ForEach(agents) { agent in
                    HStack {
                        VStack(alignment: .leading, spacing: DS.s1) {
                            Text(agent.name)
                            if let used = agent.lastUsedAt {
                                Text("Last used: \(Date(timeIntervalSince1970: TimeInterval(used)).formatted(date: .abbreviated, time: .shortened))")
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("Never used").foregroundStyle(.secondary)
                            }
                        }
                        .font(.callout)
                        Spacer()
                        Button("Remove") {
                            removal = Removal(agent: agent, sessionRevision: model.sessionRevision)
                        }
                        .disabled(model.changing)
                        .accessibilityLabel("Remove \(agent.name)")
                    }
                }
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { agentsHeight = $0 }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: min(agentsHeight, Self.agentsHeightLimit))
    }

    @ViewBuilder
    private func ownerCheck(_ check: OwnerCheck) -> some View {
        let title = check.title
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: title, simulated: model.simulated)
                OwnerCheckStrip(check: check, model: model, title: title)
            }
        case .passphrase:
            VStack(alignment: .leading, spacing: DS.s1) {
                Text(title).font(.callout.weight(.semibold))
                PassphraseRow(action: "Confirm", check: check, model: model).id(check.checkID)
            }
        case .unknown:
            Button("Cancel", role: .cancel) {
                Task { await model.cancel(checkID: check.checkID) }
            }
        }
    }

    private func problemRow(_ problem: RemoteSnapshot.Problem) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
            Text(problemLine(problem))
                .font(.callout)
                .foregroundStyle(Color.productionText)
                .fixedSize(horizontal: false, vertical: true)
                .layoutPriority(1)
            Spacer(minLength: DS.s2)
            problemButton(problem).fixedSize()
        }
    }

    private func problemLine(_ problem: RemoteSnapshot.Problem) -> String {
        switch problem.kind {
        case .notInstalled: "Install Tailscale to use remote access."
        case .notConnected: "Tailscale is not connected. Connect it, then check again."
        case .policy: "Your Tailscale settings do not permit Funnel. Turn it on in the Tailscale admin console."
        case .portTaken: "Another app uses port \(String(problem.port ?? 8443))."
        case .httpsPublic: "Turn off the existing Tailscale Funnel on port 443 before you start remote access."
        case .failed: "Remote access could not start. \(problem.message ?? "Check that Tailscale is running, then try again.")"
        }
    }

    @ViewBuilder
    private func problemButton(_ problem: RemoteSnapshot.Problem) -> some View {
        switch problem.kind {
        case .notInstalled:
            Link("Get Tailscale…", destination: URL(string: "https://tailscale.com/download/mac")!)
        case .policy:
            Link("Open Admin Console…", destination: adminURL(problem.link))
        case .portTaken where problem.alternative != nil:
            if let port = problem.alternative {
                Button("Use Port \(String(port))") { Task { await model.retry(port: port) } }
                    .disabled(model.changing)
            }
        default:
            Button("Check Again") { Task { await model.retry() } }
                .disabled(model.changing)
        }
    }

    private func adminURL(_ link: String?) -> URL {
        if let link, let url = URL(string: link), url.scheme == "https",
           ["login.tailscale.com", "tailscale.com"].contains(url.host) {
            return url
        }
        return URL(string: "https://login.tailscale.com/admin/acls/file")!
    }
}
