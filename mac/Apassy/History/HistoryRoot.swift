import ApassyMacKit
import SwiftUI

struct HistoryRoot: View, AppDomain {
    static let isAvailable = true
    private static var model: HistoryModel?

    let session: SessionModel
    var filter: String?
    var routeSequence: UInt64 = 0

    @Environment(HistoryModel.self) private var history: HistoryModel?

    static func start(_ context: DomainContext) {
        guard model == nil else { return }
        let model = HistoryModel(core: context.core)
        self.model = model
        model.start()
    }

    static func stop() {
        model?.stop()
        model = nil
    }

    static func receive(_ event: CoreEvent) async {
        model?.receive(event)
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return HistoryEnvironment(model: model)
    }

    private struct RouteKey: Equatable {
        let filter: String?
        let sequence: UInt64
    }

    var body: some View {
        if let history {
            HistoryContent(model: history)
                .task(id: RouteKey(filter: filter, sequence: routeSequence)) {
                    await history.show(route: HistoryRoute(filter))
                    while !Task.isCancelled {
                        do { try await Task.sleep(for: .seconds(10)) } catch { break }
                        await history.load()
                    }
                }
                .onDisappear { history.hide() }
        }
    }
}

private struct HistoryEnvironment: ViewModifier {
    let model: HistoryModel?

    func body(content: Content) -> some View {
        content.environment(model)
    }
}

struct HistoryContent: View {
    let model: HistoryModel
    var simulatedTouchID = false

    var body: some View {
        HSplitView {
            HistoryListView(model: model)
                .frame(minWidth: DS.listMin, idealWidth: DS.list, maxWidth: DS.listMax)
            Group {
                if let detail = model.detail {
                    HistoryDetailView(detail: detail, model: model, simulatedTouchID: simulatedTouchID).id(detail.id)
                } else if let selected = model.selected, !selected.detail {
                    Form {
                        Section {
                            HistoryStatus(
                                outcome: selected.outcome, device: selected.device, timestamp: model.timestamp(selected.at)
                            )
                            if let text = selected.text { Text(text).textSelection(.enabled) }
                        }
                    }
                    .formStyle(.grouped)
                } else if let error = model.error {
                    ContentUnavailableView { Text(error) }
                } else if model.selected != nil {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    Color.clear
                }
            }
            .frame(minWidth: DS.detailMin, maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle("History")
        .onChange(of: model.message) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
    }
}
