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
    @Environment(AppRouter.self) private var router: AppRouter?
    @Environment(\.devicesAccount) private var account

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
            RemoteSection(
                model: model, planActive: account?.snapshot?.plan?.carriesRemoteAccess == true,
                openConnect: { router?.openSettings(section: "connect") }
            )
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

/// Agents that reach this Mac through remote access. They are separate from the agents of this Mac.
struct RemoteSection: View {
    let model: RemoteModel
    var planActive = false
    var openConnect: () -> Void = {}

    private struct Removal {
        let agent: RemoteSnapshot.Agent
        let sessionRevision: Int
    }

    @State private var removal: Removal?

    var body: some View {
        if let state = model.snapshot {
            if state.available, state.unlocked {
                content(state)
            } else {
                ContentUnavailableView {
                    Text("Remote access is not available")
                } description: {
                    Text(state.unlocked ? "This copy of Apassy cannot use remote access." : "Unlock the vault first.")
                }
            }
        } else if let message = model.message {
            ContentUnavailableView {
                Text("Remote access is not available")
            } description: {
                Text(message)
            } actions: {
                Button("Try Again") { Task { await model.reload() } }
            }
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func content(_ state: RemoteSnapshot) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s5) {
                VStack(alignment: .leading, spacing: DS.s2) {
                    R9SectionHeader("Remote access")
                    R9Card { access(state) }
                }
                if !state.agents.isEmpty {
                    VStack(alignment: .leading, spacing: DS.s2) {
                        R9SectionHeader("Remote agents")
                        R9Card {
                            ForEach(state.agents) { agent in
                                if agent.id != state.agents.first?.id { divider }
                                agentRow(agent)
                            }
                        }
                    }
                }
                if let message = model.message {
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(R9.bad)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s3)
        }
        .onChange(of: model.sessionRevision) { removal = nil }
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

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }

    @ViewBuilder private func access(_ state: RemoteSnapshot) -> some View {
        let route = state.shownRoute(planActive: planActive)
        HStack(alignment: .center, spacing: DS.s3) {
            Text("Cloud agents can reach this Mac from the internet through \(route.title) while the vault is unlocked. You approve each agent and each run.")
                .font(.callout)
                .foregroundStyle(R9.mut)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: DS.s2)
            Toggle("Remote access", isOn: Binding(
                get: { state.routeOn },
                set: { on in Task { await model.setEnabled(on, route: state.route == nil ? route : nil) } }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .disabled(model.changing || (!state.routeOn && !state.canEnable(on: route)))
        }
        .modifier(RemoteRow())

        divider
        routeRow(state, route: route).modifier(RemoteRow())

        if state.starting || !state.loaded {
            divider
            HStack(spacing: DS.s2) {
                ProgressView().controlSize(.small)
                Text(state.starting ? "Remote access is starting…" : "Apassy is checking remote access…")
                    .font(.callout)
            }
            .modifier(RemoteRow())
        } else if let problem = state.problem(on: route) {
            divider
            problemRow(problem).modifier(RemoteRow())
        } else if route == .connect, let connect = state.connect, state.route == .connect,
                  let line = connectLine(connect, routeOn: state.routeOn) {
            divider
            connectRow(connect, line: line).modifier(RemoteRow())
        }
        if state.problem(on: route) == nil, !state.starting, state.connect?.state != .notOnConnect || route == .funnel,
           let address = state.address {
            divider
            HStack(spacing: DS.s2) {
                VStack(alignment: .leading, spacing: DS.s1) {
                    if state.agents.isEmpty {
                        Text("Give this address to a cloud agent.").foregroundStyle(R9.mut)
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
            .modifier(RemoteRow())
        }

        if let check = model.ownerCheck {
            divider
            ownerCheck(check).modifier(RemoteRow())
        }
    }

    private func routeRow(_ state: RemoteSnapshot, route: RemoteSnapshot.Route) -> some View {
        HStack(spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text("Connect through").font(.callout)
                if state.connect?.available != true, route == .funnel {
                    Text("Apassy Connect needs an account and a plan, but no Tailscale.")
                        .font(.system(size: 12))
                        .foregroundStyle(R9.mut)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: DS.s2)
            if state.connect?.available != true, route == .funnel {
                Button("Set Up Connect…", action: openConnect).fixedSize()
            } else {
                Picker("Connect through", selection: Binding(
                    get: { route },
                    set: { next in if next != route { Task { await model.choose(next) } } }
                )) {
                    ForEach(RemoteSnapshot.Route.allCases) { Text($0.title).tag($0) }
                }
                .labelsHidden()
                .fixedSize()
                .disabled(model.changing)
            }
        }
    }

    /// What the owner must know about Connect. Nil: it works, and the address says the rest.
    private func connectLine(_ connect: RemoteSnapshot.Connect, routeOn: Bool) -> String? {
        if !connect.available { return "This Mac has no Apassy Connect account." }
        return switch connect.state {
        case .notOnConnect: "Your Apassy Connect account has no plan for remote access."
        case .connecting: "Connecting to Apassy Connect…"
        case .reconnecting: "Reconnecting: \(connect.why ?? "Apassy Connect cannot be reached")."
        case .on where !routeOn: "This Mac is connected to Apassy Connect. Turn on remote access to let cloud agents reach it."
        case .on: connect.certificate.map { "Agents cannot connect yet: \($0)." }
        case .off: nil
        }
    }

    private func connectRow(_ connect: RemoteSnapshot.Connect, line: String) -> some View {
        HStack(spacing: DS.s2) {
            if connect.available, connect.state == .connecting { ProgressView().controlSize(.small) }
            Text(line)
                .font(.callout)
                .foregroundStyle(connect.state == .notOnConnect ? R9.bad : R9.mut)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: DS.s2)
            if connect.state == .notOnConnect {
                Button("Open Connect Settings…", action: openConnect).fixedSize()
            }
        }
    }

    private func agentRow(_ agent: RemoteSnapshot.Agent) -> some View {
        HStack(spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(agent.name).font(.system(size: 13, weight: .medium)).foregroundStyle(R9.fg)
                Text(agent.lastUsedAt.map { "Last used: \(agentTime(TimeInterval($0)))" } ?? "Never used")
                    .font(.system(size: 12))
                    .foregroundStyle(R9.mut)
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: DS.s2)
            Button("Remove") {
                removal = Removal(agent: agent, sessionRevision: model.sessionRevision)
            }
            .disabled(model.changing)
            .accessibilityLabel("Remove \(agent.name)")
        }
        .modifier(RemoteRow())
    }

    @ViewBuilder
    private func ownerCheck(_ check: OwnerCheck) -> some View {
        let title = "Turn on remote access from the internet"
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: title, simulated: model.simulated)
                OwnerCheckStrip(check: check, model: model, title: title)
            }
        case .passphrase:
            VStack(alignment: .leading, spacing: DS.s1) {
                Text(title).font(.callout.weight(.semibold))
                PassphraseRow(action: "Turn On", check: check, model: model).id(check.checkID)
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
                .foregroundStyle(R9.bad)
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
            HStack(spacing: DS.s2) {
                Link("Open Admin Console…", destination: adminURL(problem.link))
                checkAgain
            }
        case .portTaken where problem.alternative != nil:
            if let port = problem.alternative {
                Button("Use Port \(String(port))") { Task { await model.retry(port: port) } }
                    .disabled(model.changing)
            }
        default:
            checkAgain
        }
    }

    private var checkAgain: some View {
        Button("Check Again") { Task { await model.retry() } }
            .disabled(model.changing)
    }

    private func adminURL(_ link: String?) -> URL {
        if let link, let url = URL(string: link), url.scheme == "https",
           ["login.tailscale.com", "tailscale.com"].contains(url.host) {
            return url
        }
        return URL(string: "https://login.tailscale.com/admin/acls/file")!
    }
}

private extension RemoteSnapshot.Route {
    var title: String {
        switch self {
        case .connect: "Apassy Connect"
        case .funnel: "Tailscale Funnel"
        }
    }
}

private struct RemoteRow: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s2)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
    }
}
