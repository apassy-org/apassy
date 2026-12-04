import ApassyMacKit
import SwiftUI

struct LockedView: View {
    let model: SessionModel

    var body: some View {
        ContentUnavailableView {
            Label {
                Text("\(model.session?.vault?.name ?? "Vault") is locked")
            } icon: {
                Icon(name: "lock", size: 28)
            }
        } description: {
            Text("Agent requests wait until you unlock the vault.")
        } actions: {
            UnlockView(model: model)
        }
    }
}

#if DEBUG
#Preview("Locked vault · Light") {
    FixturePreview(state: .locked) { LockedView(model: $0) }
        .frame(width: DS.list, height: 420)
        .preferredColorScheme(.light)
}

#Preview("Locked vault · Dark") {
    FixturePreview(state: .locked) { LockedView(model: $0) }
        .frame(width: DS.list, height: 420)
        .preferredColorScheme(.dark)
}
#endif
