#if DEBUG
import ApassyMacKit
import SwiftUI

private struct HistoryPreview: View {
    @State private var model: HistoryModel
    @State private var questions: QuestionsModel
    private let route: HistoryRouteKey
    private let width: CGFloat

    /// `decision` opens a decision. Without it, the page shows only its rows.
    init(
        decision: UInt64? = nil, script: FakeTransport.QuestionScript? = nil, locked: Bool = false,
        width: CGFloat = 1080
    ) {
        let core = MacCore(transport: FakeTransport(state: locked ? .locked : .unlocked, questions: script))
        _model = State(initialValue: HistoryModel(core: core))
        _questions = State(initialValue: QuestionsModel(core: core))
        route = HistoryRouteKey(filter: decision.map { "entry=\($0)" })
        self.width = width
    }

    var body: some View {
        HistoryContent(model: model, questions: questions, route: route, simulatedTouchID: true)
            .frame(width: width, height: 690)
            .task {
                await questions.load()
                await model.show(route: route.destination)
            }
    }
}

#Preview("Queue · Light") { HistoryPreview(script: .queue).preferredColorScheme(.light) }
#Preview("Queue · Dark") { HistoryPreview(script: .queue).preferredColorScheme(.dark) }
#Preview("Production waits · Narrow") { HistoryPreview(script: .production, width: 760).preferredColorScheme(.dark) }
#Preview("No requests · Light") { HistoryPreview().preferredColorScheme(.light) }
#Preview("No requests · Dark") { HistoryPreview().preferredColorScheme(.dark) }
#Preview("Asked · Light") { HistoryPreview(decision: 812).preferredColorScheme(.light) }
#Preview("Asked · Dark") { HistoryPreview(decision: 812).preferredColorScheme(.dark) }
#Preview("Automatic · Light") { HistoryPreview(decision: 811).preferredColorScheme(.light) }
#Preview("Denied · Dark") { HistoryPreview(decision: 810).preferredColorScheme(.dark) }
#Preview("Exception · Light") { HistoryPreview(decision: 809).preferredColorScheme(.light) }
#Preview("Always ask · Dark") { HistoryPreview(decision: 808).preferredColorScheme(.dark) }
#Preview("Production · Light") { HistoryPreview(decision: 807).preferredColorScheme(.light) }
#Preview("Multiple credentials · Dark") { HistoryPreview(decision: 806).preferredColorScheme(.dark) }
#Preview("Locked · Light") { HistoryPreview(locked: true).preferredColorScheme(.light) }
#endif
