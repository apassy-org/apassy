import ApassyMacKit
import SwiftUI

/// The Requests page: the requests that wait and the decisions of the past.
struct HistoryRoot: View, AppDomain {
    static let isAvailable = true
    private static var model: HistoryModel?

    let session: SessionModel
    var filter: String?
    var routeSequence: UInt64 = 0

    @Environment(HistoryModel.self) private var history: HistoryModel?
    @Environment(QuestionsModel.self) private var questions: QuestionsModel?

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

    var body: some View {
        if let history {
            let route = HistoryRouteKey(filter: filter, sequence: routeSequence)
            HistoryContent(model: history, questions: questions, route: route)
                .task(id: route) {
                    await history.show(route: route.destination)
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

/// What opened the page. The sequence lets the same route open again.
struct HistoryRouteKey: Equatable {
    var filter: String?
    var sequence: UInt64 = 0

    var destination: HistoryRoute? { HistoryRoute(filter) }
}

struct HistoryContent: View {
    let model: HistoryModel
    /// Nil when the page has no queue, for example in a preview of the decisions.
    var questions: QuestionsModel?
    var route = HistoryRouteKey()
    var simulatedTouchID = false

    @State private var filters = R9RequestFilters()
    @State private var isSearching = false
    /// The key of the decision whose details are open. The model also selects a decision by itself,
    /// and that must not open one.
    @State private var opened: String?
    @State private var lastRead: Date?
    @FocusState private var focus: R9RequestFocus?

    /// An owner check belongs to the open decision, so the page must not change below it.
    private var isBusy: Bool { model.isChecking || model.isSending }

    private var agent: String? {
        model.agent ?? (model.agentID == nil ? nil : model.agentLabel)
    }

    private var waiting: [R9WaitingRequest] {
        guard let questions, filters.showsWaiting else { return [] }
        return questions.waiting
            .map { R9WaitingRequest($0, deadline: questions.deadline(for: $0.id)) }
            .filter { request in filters.matches(request.words) && (agent == nil || request.agent == agent) }
            .sorted { ($0.deadline ?? .distantFuture) < ($1.deadline ?? .distantFuture) }
    }

    private var days: [HistoryDay] {
        guard filters.showsDecisions else { return [] }
        return model.groups.compactMap { group in
            let entries = group.entries.filter(filters.matches)
            return entries.isEmpty ? nil : HistoryDay(day: group.day, entries: entries)
        }
    }

    var body: some View {
        let waiting = self.waiting
        let days = self.days
        VStack(spacing: 0) {
            R9RequestFilterBar(
                filters: filters, agents: model.agents, agent: agent,
                isSearching: $isSearching, focus: $focus, apply: apply,
                selectAgent: { name in Task { await model.setAgent(name) } }
            )
            .disabled(isBusy)
            .padding(.horizontal, DS.s4)
            HistoryListView(
                model: model, waiting: waiting, days: days, filters: filters, hasQueue: questions != nil,
                queueIsEmpty: questions?.waiting.isEmpty != false, lastRead: lastRead,
                opened: $opened, focus: $focus
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            HistoryCheckBar(model: model, simulatedTouchID: simulatedTouchID)
            R9RequestFooter(
                waiting: questions?.waiting.count ?? 0,
                decisions: filters.showsDecisions ? days.reduce(0) { $0 + $1.entries.count } : nil,
                hasMore: model.more, refresh: refresh
            )
        }
        .background(R9.bg)
        .onAppear { focus = .table }
        .onChange(of: route, initial: true) { _, route in follow(route.destination) }
        .onChange(of: model.filter, initial: true) { _, filter in
            if filter != filters.core { filters.adopt(filter) }
        }
        .onChange(of: model.selection) { _, selection in
            if let selection, selection != opened { opened = nil }
        }
        .onChange(of: model.isLoading) { _, loading in
            if !loading, model.error == nil { lastRead = .now }
        }
        .onChange(of: model.message) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
    }

    private func apply(_ next: R9RequestFilters) {
        guard next != filters else { return }
        filters = next
        let core = next.core
        if core != model.filter { Task { await model.setFilter(core) } }
    }

    /// Shows what a notification, the menu, or an agent page asked for. No filter may hide it.
    private func follow(_ destination: HistoryRoute?) {
        guard let destination else { return }
        filters.query = ""
        isSearching = false
        switch destination {
        case .entry(let id):
            filters.adopt(model.filter)
            opened = HistoryDay.key(id)
        case .agent:
            filters.adopt(.all)
            opened = nil
        }
    }

    private func refresh() {
        Task {
            await questions?.load()
            await model.load(force: true)
        }
    }
}

/// The decisions of one day that match the filters.
struct HistoryDay {
    let day: HistoryPresentation.Day
    let entries: [HistoryEntry]

    /// The key of a decision in the list (docs/contracts/mac-core-v1/history.md).
    static func key(_ decision: UInt64) -> String { "d:\(decision)" }
}
