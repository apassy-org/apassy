import ApassyMacKit
import Observation
import SwiftUI

struct AgentsRoot: View, AppDomain {
    static let isAvailable = true
    @MainActor @Observable fileprivate final class Domain {
        var model: AgentsModel?
    }

    private static let domain = Domain()
    let session: SessionModel

    @Environment(AgentsModel.self) private var model: AgentsModel?

    static func start(_ context: DomainContext) {
        domain.model = AgentsModel(core: context.core)
    }

    static func receive(_ event: CoreEvent) async {
        await domain.model?.receive(event)
    }

    static func stop() {
        domain.model?.stop()
        domain.model = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        AgentsEnvironment()
    }

    var body: some View {
        if let model, session.session?.state == .unlocked {
            VStack(spacing: 0) {
                AgentsContent(model: model)
                    .task { await model.reload() }
                RemoteRoot()
            }
        }
    }

    private struct AgentsEnvironment: ViewModifier {
        func body(content: Content) -> some View {
            content.environment(AgentsRoot.domain.model)
        }
    }
}

struct AgentsContent: View {
    private struct Removal: Identifiable {
        let id: UInt64
        let name: String
    }

    let model: AgentsModel
    @State private var removal: Removal?

    var body: some View {
        Group {
            if !model.loaded {
                ProgressView()
            } else if model.agents.isEmpty {
                ContentUnavailableView {
                    Label { Text("No agents yet") } icon: { Icon(name: "square-terminal", size: DS.iconLead) }
                } description: {
                    Text("Add Claude Code, Codex or T3 Code. Apassy sets it up and checks it works.")
                } actions: {
                    Button("Add Agent…", action: model.showAdd)
                        .disabled(model.hosts.isEmpty)
                }
            } else {
                DomainListDetail {
                    AgentsList(model: model, remove: requestRemoval)
                } detail: {
                    if let detail = model.detail {
                        AgentDetailView(detail: detail, exceptionEditor: model.exceptionEditor) {
                            removal = Removal(id: detail.id, name: detail.name)
                        }
                        .id(detail.id)
                    } else {
                        ContentUnavailableView {
                            Label { Text("Select an agent") } icon: {
                                Icon(name: "square-terminal", size: DS.iconLead)
                            }
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle("Agents")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button(action: model.showAdd) { Icon(name: "plus") }
                    .help("Add Agent…")
                    .accessibilityLabel("Add Agent…")
                    .disabled(model.hosts.isEmpty)
            }
        }
        .sheet(item: $removal) { item in
            RemoveAgentSheet(name: item.name, message: model.message, cancel: { removal = nil }) {
                let removed = await model.remove(item.id)
                if removed { removal = nil }
                return removed
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let message = model.message, !model.isAdding, removal == nil {
                Text(message)
                    .foregroundStyle(Color.productionText)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(DS.s3)
                    .background(.bar)
            }
        }
    }

    private func requestRemoval() {
        guard let id = model.selection, let selected = model.agents.first(where: { $0.id == id }) else { return }
        removal = Removal(id: id, name: selected.name)
    }
}


struct AgentSetupPresentation: ViewModifier {
    @Environment(AgentsModel.self) private var model: AgentsModel?

    func body(content: Content) -> some View {
        content.sheet(isPresented: Binding(
            get: { model?.isAdding == true },
            set: { shown in if !shown { Task { await model?.dismissAdd() } } }
        )) {
            if let model {
                AddAgentSheet(model: model)
                    .onDisappear { Task { await model.dismissAdd() } }
            }
        }
    }
}
