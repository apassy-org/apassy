import ApassyMacKit
import SwiftUI

struct EmptyView: View {
    let filtered: Bool

    var body: some View {
        ContentUnavailableView {
            Label {
                Text(filtered ? "No matching credentials" : "No credentials yet")
            } icon: {
                Icon(name: filtered ? "search" : "key-round", size: 28)
            }
        }
    }
}

#if DEBUG
#Preview("Empty vault · Light") {
    FixturePreview { model in
        EmptyView(filtered: !model.query.isEmpty)
    }
    .frame(width: DS.list, height: 350)
    .preferredColorScheme(.light)
}

#Preview("Empty vault · Dark") {
    FixturePreview { model in
        EmptyView(filtered: !model.query.isEmpty)
    }
    .frame(width: DS.list, height: 350)
    .preferredColorScheme(.dark)
}
#endif
