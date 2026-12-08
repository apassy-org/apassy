import ApassyMacKit
import SwiftUI

struct EmptyVaultView: View {
    let filtered: Bool
    @Environment(\.newCredential) private var newCredential
    @Environment(AgentsModel.self) private var agents: AgentsModel?

    var body: some View {
        ContentUnavailableView {
            Label {
                Text(filtered ? "No matching credentials" : "No credentials yet")
            } icon: {
                Icon(name: filtered ? "search" : "key-round", size: 28)
            }
        } description: {
            if !filtered {
                Text("Add a credential or connect an agent.")
            }
        } actions: {
            if !filtered {
                Button("New Credential") { newCredential?.wrappedValue = true }
                    .disabled(newCredential == nil)
                if let agents {
                    Button("Add Agent…") { agents.showAdd() }
                    .disabled(agents.hosts.isEmpty)
                }
            }
        }
        .task(id: filtered) {
            if !filtered, let agents, !agents.loaded { await agents.reload() }
        }

    }
}

#if DEBUG
private struct EmptyVaultPreview: View {
    @State private var model: AgentsModel?
    @State private var newCredential = false

    var body: some View {
        EmptyVaultView(filtered: false)
            .modifier(AgentSetupPresentation())
            .environment(model)
            .environment(\.newCredential, $newCredential)
            .task {
                let model = AgentsModel(core: MacCore(transport: FakeTransport(state: .unlocked)), simulated: true)
                self.model = model
                await model.reload()
            }
    }
}

#Preview("Empty vault · Light") {
    EmptyVaultPreview()
        .frame(width: DS.list, height: 350)
        .preferredColorScheme(.light)
}

#Preview("Empty vault · Dark") {
    EmptyVaultPreview()
        .frame(width: DS.list, height: 350)
        .preferredColorScheme(.dark)
}
#endif
