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
                .task { await model.reload() }
                .onDisappear {
                    Task { await model.cancel(checkID: model.ownerCheck?.checkID) }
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

    @State private var removal: Removal?

    var body: some View {
        if let state = model.snapshot, state.available, state.unlocked {
            VStack(alignment: .leading, spacing: DS.s2) {
                Toggle("Remote access", isOn: Binding(
                    get: { state.routeOn },
                    set: { on in Task { await model.setEnabled(on) } }
                ))
                .toggleStyle(.switch)
                .disabled(model.changing || (!state.routeOn && (!state.loaded || state.problem?.preventsEnable == true)))

                if let problem = state.problem {
                    problemRow(problem)
                } else if state.starting || !state.loaded {
                    ProgressView(state.starting ? "The node starts." : "Apassy checks remote access.")
                        .controlSize(.small)
                } else if let address = state.address {
                    HStack(spacing: DS.s2) {
                        Text(address).textSelection(.enabled)
                        Spacer(minLength: DS.s2)
                        Button("Copy Address") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(address, forType: .string)
                        }
                    }
                    .font(.callout)
                }

                if let message = model.message {
                    Text(message).font(.callout).foregroundStyle(Color.productionText)
                }
                if let check = model.ownerCheck {
                    ownerCheck(check)
                }

                if !state.agents.isEmpty {
                    ScrollView {
                        VStack(alignment: .leading, spacing: DS.s2) {
                            ForEach(state.agents) { agent in
                                HStack {
                                    Text(agent.name).lineLimit(1)
                                    Spacer()
                                    Button("Remove") {
                                        removal = Removal(agent: agent, sessionRevision: model.sessionRevision)
                                    }
                                        .disabled(model.changing)
                                        .accessibilityLabel("Remove \(agent.name)")
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 128)
                    .defaultScrollAnchor(.top)
                }
            }
            .padding(DS.s3)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.bar)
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
                Text("\(selected.agent.name) must connect again to use remote access.")
            }
        }
    }

    @ViewBuilder
    private func ownerCheck(_ check: OwnerCheck) -> some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: check.title, simulated: model.simulated)
                OwnerCheckStrip(check: check, model: model, title: check.title)
            }
        case .passphrase:
            PassphraseRow(action: "Turn On", check: check, model: model).id(check.checkID)
        case .unknown:
            Button("Cancel", role: .cancel) {
                Task { await model.cancel(checkID: check.checkID) }
            }
        }
    }

    private func problemRow(_ problem: RemoteSnapshot.Problem) -> some View {
        HStack(spacing: DS.s2) {
            Text(problemLine(problem))
                .font(.callout)
                .foregroundStyle(Color.productionText)
                .lineLimit(1)
                .help(problemLine(problem))
            Spacer(minLength: DS.s2)
            problemButton(problem)
        }
    }

    private func problemLine(_ problem: RemoteSnapshot.Problem) -> String {
        switch problem.kind {
        case .notInstalled: "Tailscale is not installed."
        case .notConnected: "Tailscale is not connected."
        case .policy: "The tailnet policy blocks Funnel."
        case .portTaken: "Another app uses port \(problem.port ?? 8443)."
        case .httpsPublic: "Funnel makes port 443 public."
        case .failed: problem.message ?? "The node cannot start."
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
                Button("Use Port \(port)") { Task { await model.retry(port: port) } }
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
