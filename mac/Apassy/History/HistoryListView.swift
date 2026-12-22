import ApassyMacKit
import SwiftUI

/// The table of the Requests page. A request opens in the request panel, a decision opens in place.
struct HistoryListView: View {
    let model: HistoryModel
    let waiting: [R9WaitingRequest]
    let days: [HistoryDay]
    let filters: R9RequestFilters
    let hasQueue: Bool
    /// No request waits, with or without the filters.
    let queueIsEmpty: Bool
    let lastRead: Date?
    @Binding var opened: String?
    let focus: FocusState<R9RequestFocus?>.Binding

    @State private var current: R9RequestRowID?
    /// The row on which Return went down. The row opens when the key goes up: the request panel takes
    /// the keyboard, and a Return that repeats there could allow the request.
    @State private var armed: R9RequestRowID?
    @State private var isCompact = false

    private var isBusy: Bool { model.isChecking || model.isSending }
    private var isFocused: Bool { focus.wrappedValue == .table }

    private var rows: [R9RequestRowID] {
        var rows = waiting.map { R9RequestRowID.waiting($0.id) }
        for day in days { rows += day.entries.map { R9RequestRowID.decision($0.key) } }
        return rows
    }

    /// The details of a decision that a route opened and that is not on the loaded pages.
    private var detached: PastDetail? {
        guard filters.showsDecisions, model.selected == nil, let detail = model.detail,
              opened == HistoryDay.key(detail.id) else { return nil }
        return detail
    }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if hasQueue, filters.showsWaiting { queue }
                    if filters.showsDecisions { decisions }
                }
                .padding(.horizontal, DS.s6)
                .padding(.bottom, DS.s4)
            }
            .focusable()
            // The current row shows the focus.
            .focusEffectDisabled()
            .focused(focus, equals: .table)
            .onKeyPress(keys: [.upArrow, .downArrow], phases: [.down, .repeat]) { press in
                move(press.key == .downArrow ? 1 : -1, proxy)
            }
            .onKeyPress(keys: [.return], phases: .all) { press in returnKey(press) }
            .onChange(of: isFocused) { _, focused in
                if focused, current == nil { current = rows.first }
                if !focused { armed = nil }
            }
            .onChange(of: rows.isEmpty) { _, empty in
                if !empty, isFocused, current == nil { current = rows.first }
            }
            .onChange(of: model.selection) { _, selection in
                guard let selection, selection == opened else { return }
                current = .decision(selection)
                proxy.scrollTo(R9RequestRowID.decision(selection))
            }
        }
        .onGeometryChange(for: Bool.self) { $0.size.width < R9RequestLayout.compactWidth } action: { isCompact = $0 }
    }

    // MARK: Requests that wait

    @ViewBuilder private var queue: some View {
        if !waiting.isEmpty {
            title("Waiting · \(waiting.count)")
            R9RequestColumns(
                isCompact: isCompact, origin: "Mac", status: "Context", time: "Time left", order: "shortest first"
            )
            ForEach(waiting) { request in
                R9WaitingRow(
                    request: request, isCompact: isCompact, isCurrent: isCurrent(.waiting(request.id))
                ) { open(.waiting(request.id)) }
                .id(R9RequestRowID.waiting(request.id))
            }
        } else if !queueIsEmpty {
            if filters.scope == .waiting { empty("No matching requests") }
        } else if !filters.isNarrowed || filters.scope == .waiting {
            VStack(spacing: DS.s2) {
                Icon(name: "circle-check", size: 32).foregroundStyle(R9.ok)
                Text("No requests waiting")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(R9.fg)
                if let lastRead {
                    Text("Updated at \(lastRead.formatted(date: .omitted, time: .shortened))")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, DS.s5)
            .accessibilityElement(children: .combine)
        }
    }

    // MARK: Decisions

    @ViewBuilder private var decisions: some View {
        if let error = model.error { failure(error) }
        if let detached { detachedDecision(detached) }
        if days.isEmpty {
            if model.isLoading, model.entries.isEmpty {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity).padding(DS.s6)
            } else if model.error == nil {
                empty(model.noneYet ? "No decisions yet" : "No matching decisions")
            }
        }
        ForEach(days, id: \.day) { day in
            title(day.day.rawValue)
            if day.day == days.first?.day {
                R9RequestColumns(
                    isCompact: isCompact, origin: "Decided by", status: "Decision", time: "Decided at",
                    order: "newest first"
                )
            }
            ForEach(day.entries, id: \.key) { entry in
                decision(entry).id(R9RequestRowID.decision(entry.key))
            }
        }
        if model.more {
            Button("Show More") { Task { await model.showMore() } }
                .buttonStyle(R9SecondaryButtonStyle())
                .disabled(model.isLoading || isBusy)
                .frame(maxWidth: .infinity)
                .padding(.top, DS.s4)
        }
    }

    private func decision(_ entry: HistoryEntry) -> some View {
        let isOpen = opened == entry.key
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        return VStack(spacing: 0) {
            R9DecisionRow(
                entry: entry, timestamp: model.timestamp(entry.at), isCompact: isCompact,
                isCurrent: isCurrent(.decision(entry.key)), isOpen: isOpen
            ) { open(.decision(entry.key)) }
            if isOpen {
                if let detail = model.detail, entry.detail, detail.id == entry.id {
                    HistoryDetailView(detail: detail, model: model)
                } else if !entry.detail {
                    HistoryTextRow(text: entry.text ?? entry.reason)
                } else if model.error == nil {
                    ProgressView().controlSize(.small).frame(maxWidth: .infinity, minHeight: R9.rowHeight)
                }
            }
        }
        .background(isOpen ? R9.panel : .clear, in: shape)
        .overlay { shape.strokeBorder(isOpen ? R9.edge : .clear).allowsHitTesting(false) }
        .padding(.vertical, isOpen ? DS.s1 : 0)
    }

    private func detachedDecision(_ detail: PastDetail) -> some View {
        let outcome = detail.facts.outcome
        return R9Card {
            HStack(spacing: DS.s3) {
                R9Identity(
                    symbol: "key-round",
                    title: detail.facts.credentials.isEmpty ? "Decision" : detail.facts.credentials.joined(separator: ", "),
                    subtitle: [detail.facts.agent, model.timestamp(detail.facts.at)]
                        .filter { !$0.isEmpty }.joined(separator: " · ")
                )
                Spacer(minLength: DS.s2)
                R9RequestMark(
                    text: HistoryPresentation.status(outcome, device: detail.facts.device).label,
                    tint: outcome.tint, icon: outcome.icon
                )
                IconButton(icon: "x", label: "Close Details") { opened = nil }.disabled(isBusy)
            }
            .padding(.horizontal, DS.s4)
            HistoryDetailView(detail: detail, model: model)
        }
        .padding(.top, DS.s4)
    }

    // MARK: Text

    private func title(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(R9.fg)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, DS.s1)
            .padding(.top, DS.s5)
            .padding(.bottom, DS.s1)
            .accessibilityAddTraits(.isHeader)
    }

    private func empty(_ text: String) -> some View {
        VStack(spacing: DS.s1) {
            Text(verbatim: text).font(.system(size: 15, weight: .medium)).foregroundStyle(R9.fg)
            if model.more, filters.isNarrowed, filters.showsDecisions {
                Text("Older decisions are not loaded.").font(.system(size: 13)).foregroundStyle(R9.mut)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(DS.s6)
        .accessibilityElement(children: .combine)
    }

    private func failure(_ error: String) -> some View {
        let time = lastRead.map { "Last updated at \($0.formatted(date: .omitted, time: .shortened))." }
        return R9RequestAlarm(title: error, text: time ?? "").padding(.top, DS.s4)
    }

    // MARK: Actions

    private func isCurrent(_ row: R9RequestRowID) -> Bool { isFocused && current == row }

    private func open(_ row: R9RequestRowID) {
        current = row
        switch row {
        case .waiting(let id):
            Task { await CardsRoot.panel?.summon(id: id) }
        case .decision(let key):
            guard !isBusy else { return }
            focus.wrappedValue = .table
            if opened == key {
                opened = nil
            } else {
                opened = key
                Task { await model.select(key) }
            }
        }
    }

    private func move(_ step: Int, _ proxy: ScrollViewProxy) -> KeyPress.Result {
        let rows = self.rows
        guard !rows.isEmpty else { return .ignored }
        armed = nil
        if let index = current.flatMap(rows.firstIndex(of:)) {
            current = rows[min(max(index + step, 0), rows.count - 1)]
        } else {
            current = step > 0 ? rows.first : rows.last
        }
        if let current { proxy.scrollTo(current) }
        return .handled
    }

    private func returnKey(_ press: KeyPress) -> KeyPress.Result {
        guard press.modifiers.isDisjoint(with: [.command, .control, .option, .shift]) else { return .ignored }
        if press.phase == .down {
            armed = current.flatMap { rows.contains($0) ? $0 : nil }
        } else if press.phase == .up {
            if let armed, armed == current { open(armed) }
            armed = nil
        }
        return .handled
    }
}
