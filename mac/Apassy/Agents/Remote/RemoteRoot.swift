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
    @Environment(AgentsModel.self) private var agents: AgentsModel?

    static func start(_ context: DomainContext) {
        domain.model = RemoteModel(core: context.core, simulated: ConnectRoot.simulated)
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
                model: model, openConnect: { router?.openSettings(section: "connect") },
                // The Add Agent sheet over this page shows the check.
                showsOwnerCheck: !(agents?.isAdding == true && agents?.addPlace == .remote)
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
    var openConnect: () -> Void = {}
    var showsOwnerCheck = true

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
                    R9Card {
                        RemoteAccessRows(
                            model: model, state: state, openConnect: openConnect, showsOwnerCheck: showsOwnerCheck
                        )
                    }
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
        .modifier(RemoteCredentialPresenter(model: model, fromSetup: false))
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
            Text("\(selected.agent.name) must connect again and get your approval.")
        }
    }

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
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
            Button("Choose Credentials…") { model.chooseCredentials(agent) }
                .disabled(model.changing)
                .accessibilityLabel("Choose credentials for \(agent.name)")
            Button("Remove") {
                removal = Removal(agent: agent, sessionRevision: model.sessionRevision)
            }
            .disabled(model.changing)
            .accessibilityLabel("Remove \(agent.name)")
        }
        .modifier(RemoteRow())
    }
}
