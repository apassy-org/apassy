import ApassyMacKit
import SwiftUI

struct EmptyVaultView: View {
    let filtered: Bool
    /// Off in the list page, whose footer has the same actions.
    var showsVaultActions = false
    @Environment(\.newCredential) private var newCredential
    @Environment(\.vaultActions) private var vaultActions
    @Environment(AgentsModel.self) private var agents: AgentsModel?

    var body: some View {
        ContentUnavailableView {
            Label {
                Text(filtered ? "No matching credentials" : "No credentials yet")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(R9.fg)
                    .accessibilityAddTraits(.isHeader)
            } icon: {
                Icon(name: filtered ? "search" : "key-round", size: 28)
                    .foregroundStyle(R9.mut)
            }
        } description: {
            if !filtered {
                Text("Add a credential or connect an agent.")
                    .font(.system(size: 14))
                    .foregroundStyle(R9.mut)
            }
        } actions: {
            if !filtered {
                // One above the other: the list column can be too narrow for a row of buttons.
                VStack(spacing: DS.s2) {
                    Button { newCredential?.wrappedValue = true } label: {
                        Text("New Credential").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(newCredential == nil)
                    if showsVaultActions {
                        Button { vaultActions?.newFolder?() } label: {
                            Text("New Folder…").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .disabled(vaultActions?.newFolder == nil)
                    }
                    if let agents {
                        Button { agents.showAdd() } label: {
                            Text("Add Agent…").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .disabled(agents.hosts.isEmpty)
                    }
                }
                .frame(maxWidth: 200)
                if showsVaultActions, let vaultActions {
                    HStack(spacing: DS.s4) {
                        Button(vaultActions.shareTitle, action: vaultActions.share)
                            .disabled(!vaultActions.canShare)
                        Button("Join Shared Vault…", action: vaultActions.join)
                            .fixedSize()
                    }
                    .buttonStyle(.link)
                    .font(.system(size: 13))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(maxWidth: 440)
                    .padding(.top, DS.s2)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(R9.bg)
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
