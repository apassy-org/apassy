import ApassyMacKit
import SwiftUI

struct LockedView: View {
    let model: SessionModel
    var automaticUnlock: Binding<AutomaticUnlock>?

    var body: some View {
        ContentUnavailableView {
            Label {
                if model.isLocking {
                    Text("Locking… Sending the last changes.")
                } else {
                    Text("\(model.session?.vault?.name ?? "Vault") is locked")
                }
            } icon: {
                Icon(name: "lock", size: 28)
            }
        } description: {
            if !model.isLocking {
                Text("Agents’ requests wait until you unlock.")
            }
        } actions: {
            if !model.isLocking {
                UnlockView(model: model, offersSyncedVaults: true, automaticUnlock: automaticUnlock)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle("All credentials")
    }
}

#if DEBUG
#Preview("Locked vault · Light") {
    FixturePreview(state: .locked) { LockedView(model: $0) }
        .frame(width: DS.detailMin, height: 420)
        .preferredColorScheme(.light)
}

#Preview("Locked vault · Dark") {
    FixturePreview(state: .locked) { LockedView(model: $0) }
        .frame(width: DS.detailMin, height: 420)
        .preferredColorScheme(.dark)
}
#endif
