#if DEBUG
import ApassyMacKit
import SwiftUI

private enum AgentsPreviewState: String, CaseIterable, Identifiable {
    case empty, list, waiting, ready, untrusted, choosing
    case checking, passphrase, writing, done, token, failed, cancelled, remove

    var id: String { rawValue }

    var scenario: FakeAgents.Scenario {
        switch self {
        case .list: .list
        case .waiting: .waiting
        case .ready: .ready
        case .untrusted: .untrusted
        case .writing: .writing
        case .token: .other
        case .failed: .conflict
        default: .empty
        }
    }

    var sheet: Bool {
        switch self {
        case .choosing, .checking, .passphrase, .writing, .done, .token, .failed, .cancelled: true
        default: false
        }
    }

    var outcome: OwnerCheckOutcome? {
        switch self {
        case .passphrase: .usePassphrase
        case .writing, .done, .token, .failed: .passed
        case .cancelled: .cancelled
        default: nil
        }
    }
}

private struct AgentsPreview: View {
    @State private var state = AgentsPreviewState.list

    var body: some View {
        VStack {
            Picker("Preview", selection: $state) {
                ForEach(AgentsPreviewState.allCases) { state in
                    Text(state.rawValue.capitalized).tag(state)
                }
            }
            .padding(DS.s3)
            AgentPreviewScene(state: state)
                .id(state)
        }
        .frame(width: 720, height: 610)
    }
}

private struct AgentPreviewScene: View {
    let state: AgentsPreviewState
    @State private var model: AgentsModel?

    var body: some View {
        Group {
            if state == .remove {
                RemoveAgentSheet(name: "Codex", cancel: {}, remove: {})
            } else if let model {
                if state.sheet {
                    AddAgentSheet(model: model)
                } else {
                    AgentsContent(model: model)
                }
            }
        }
        .task {
            let transport = await FakeAgents.transport(state.scenario)
            let core = MacCore(transport: transport)
            let model = AgentsModel(core: core, simulated: true)
            self.model = model
            await model.reload()
            if state.sheet {
                model.showAdd()
                model.choose(state == .token ? .other : .codex)
                if state != .choosing { await model.startSetup() }
            } else {
                await model.select(model.agents.first?.id)
            }
            for await event in core.events {
                if let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(event.utf8)) {
                    await model.receive(event)
                }
            }
        }
        .task(id: model?.ownerCheck?.checkID) {
            guard let model, let check = model.ownerCheck, check.method == .touchID,
                  let outcome = state.outcome else { return }
            await model.finishTouch(check.checkID, outcome: outcome)
        }
    }
}

#Preview("Agents states · Light") {
    AgentsPreview().preferredColorScheme(.light)
}

#Preview("Agents states · Dark") {
    AgentsPreview().preferredColorScheme(.dark)
}
#endif
rg -n 'error:|warning:|passed after|Test run' /tmp/apassy-s4-swift.log | cut -c1-240 | tail -22
tail -17 /tmp/apassy-s4-nextest.log
git status --short