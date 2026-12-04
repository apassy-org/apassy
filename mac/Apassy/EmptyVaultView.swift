import ApassyMacKit
import SwiftUI

struct EmptyVaultView: View {
    let filtered: Bool
    @Environment(\.newCredential) private var newCredential

    var body: some View {
        ContentUnavailableView {
            Label {
                Text(filtered ? "No matching credentials" : "No credentials yet")
            } icon: {
                Icon(name: filtered ? "search" : "key-round", size: 28)
            }
        } description: {
            if !filtered {
                Text("Agents ask for what they need, or add one yourself.")
            }
        } actions: {
            if !filtered {
                Button("New Credential") { newCredential?.wrappedValue = true }
                    .disabled(newCredential == nil)
            }
        }
    }
}

#if DEBUG
#Preview("Empty vault · Light") {
    FixturePreview { model in
        EmptyVaultView(filtered: !model.query.isEmpty)
    }
    .frame(width: DS.list, height: 350)
    .preferredColorScheme(.light)
}

#Preview("Empty vault · Dark") {
    FixturePreview { model in
        EmptyVaultView(filtered: !model.query.isEmpty)
    }
    .frame(width: DS.list, height: 350)
    .preferredColorScheme(.dark)
}
#endif
