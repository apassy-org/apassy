#if DEBUG
import ApassyMacKit
import SwiftUI

private struct HistoryPreview: View {
    @State private var model: HistoryModel
    let decision: String

    init(_ decision: String, locked: Bool = false) {
        self.decision = decision
        let core = MacCore(transport: FakeTransport(state: locked ? .locked : .unlocked))
        _model = State(initialValue: HistoryModel(core: core))
    }

    var body: some View {
        HistoryContent(model: model, simulatedTouchID: true)
            .frame(width: 710, height: 610)
            .task {
                await model.show()
                await model.select(decision)
            }
    }
}

#Preview("Asked · Light") { HistoryPreview("d:812").preferredColorScheme(.light) }
#Preview("Asked · Dark") { HistoryPreview("d:812").preferredColorScheme(.dark) }
#Preview("Automatic · Light") { HistoryPreview("d:811").preferredColorScheme(.light) }
#Preview("Automatic · Dark") { HistoryPreview("d:811").preferredColorScheme(.dark) }
#Preview("Denied · Light") { HistoryPreview("d:810").preferredColorScheme(.light) }
#Preview("Denied · Dark") { HistoryPreview("d:810").preferredColorScheme(.dark) }
#Preview("Exception · Light") { HistoryPreview("d:809").preferredColorScheme(.light) }
#Preview("Exception · Dark") { HistoryPreview("d:809").preferredColorScheme(.dark) }
#Preview("Always ask · Light") { HistoryPreview("d:808").preferredColorScheme(.light) }
#Preview("Always ask · Dark") { HistoryPreview("d:808").preferredColorScheme(.dark) }
#Preview("Production · Light") { HistoryPreview("d:807").preferredColorScheme(.light) }
#Preview("Production · Dark") { HistoryPreview("d:807").preferredColorScheme(.dark) }
#Preview("Multiple credentials · Light") { HistoryPreview("d:806").preferredColorScheme(.light) }
#Preview("Multiple credentials · Dark") { HistoryPreview("d:806").preferredColorScheme(.dark) }
#Preview("Access request · Light") { HistoryPreview("r:7").preferredColorScheme(.light) }
#Preview("Access request · Dark") { HistoryPreview("r:7").preferredColorScheme(.dark) }
#Preview("Locked · Light") { HistoryPreview("d:812", locked: true).preferredColorScheme(.light) }
#Preview("Locked · Dark") { HistoryPreview("d:812", locked: true).preferredColorScheme(.dark) }
#endif
