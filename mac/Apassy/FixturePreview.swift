#if DEBUG
import ApassyMacKit
import SwiftUI

struct FixturePreview<Content: View>: View {
    @State private var model: SessionModel
    private let content: (SessionModel) -> Content

    init(state: Session.State = .unlocked, @ViewBuilder content: @escaping (SessionModel) -> Content) {
        _model = State(initialValue: SessionModel(core: MacCore(transport: FakeTransport(state: state))))
        self.content = content
    }

    var body: some View {
        content(model)
            .task { await model.load() }
    }
}
#endif
