#if DEBUG
import ApassyMacKit
import SwiftUI

private struct RemotePreview: View {
    @State private var state: FakeRemote.State = .off
    @State private var model: RemoteModel?

    var body: some View {
        VStack {
            Picker("Preview", selection: $state) {
                ForEach(FakeRemote.State.allCases) { state in
                    Text(state.rawValue).tag(state)
                }
            }
            if let model { RemoteSection(model: model, planActive: true) }
        }
        .padding(DS.s3)
        .frame(width: 520, height: 300)
        .task(id: state) {
            let fake = await FakeRemote.transport(state)
            let core = MacCore(transport: fake)
            let next = RemoteModel(core: core, simulated: true)
            model = next
            await next.reload()
            for await event in core.events {
                if let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(event.utf8)) {
                    next.receive(event)
                }
            }
            await fake.prepareToClose()
            next.stop()
        }
    }
}

#Preview("Remote access · Light") {
    RemotePreview().preferredColorScheme(.light)
}

#Preview("Remote access · Dark") {
    RemotePreview().preferredColorScheme(.dark)
}
#endif
