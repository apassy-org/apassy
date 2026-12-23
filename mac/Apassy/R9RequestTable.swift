import ApassyMacKit
import SwiftUI

/// A row that the owner can go to with the arrow keys.
enum R9RequestRowID: Hashable {
    case waiting(UInt64)
    case decision(String)
}

enum R9RequestLayout {
    /// Below this width, a table shows the secondary columns below the name.
    static let compactWidth: CGFloat = 960
}

/// The columns of the Requests page. The header rows and the data rows use the same widths. In a
/// narrow window, two columns go away and the rows show their values below the name.
struct R9RequestGrid<Subject: View, Agent: View, Project: View, Origin: View, Status: View, Time: View>: View {
    let isCompact: Bool
    /// Nil keeps the space of the chevron empty.
    var chevron: Angle?
    @ViewBuilder let subject: Subject
    @ViewBuilder let agent: Agent
    @ViewBuilder let project: Project
    @ViewBuilder let origin: Origin
    @ViewBuilder let status: Status
    @ViewBuilder let time: Time

    var body: some View {
        HStack(spacing: DS.s3) {
            subject.frame(maxWidth: .infinity, alignment: .leading)
            agent.frame(width: 120, alignment: .leading)
            if !isCompact {
                project.frame(width: 108, alignment: .leading)
                origin.frame(width: 116, alignment: .leading)
            }
            status.frame(width: 140, alignment: .leading)
            time.frame(width: 104, alignment: .trailing)
            Icon(name: "chevron-right", size: DS.signifier)
                .foregroundStyle(R9.mut)
                .rotationEffect(chevron ?? .zero)
                .opacity(chevron == nil ? 0 : 1)
        }
        .padding(.horizontal, DS.s4)
    }
}

/// The names of the columns.
struct R9RequestColumns: View {
    let isCompact: Bool
    let origin: String
    let status: String
    let time: String
    /// The order of the rows, for VoiceOver.
    let order: String

    var body: some View {
        R9RequestGrid(isCompact: isCompact) {
            Text("Credential")
        } agent: {
            Text("Agent")
        } project: {
            Text("Project")
        } origin: {
            Text(verbatim: origin)
        } status: {
            Text(verbatim: status)
        } time: {
            Text(verbatim: time).accessibilityLabel("\(time), \(order)")
        }
        .font(.system(size: 13))
        .foregroundStyle(R9.mut)
        .lineLimit(1)
        .frame(minHeight: 34)
        .overlay(alignment: .bottom) { R9RequestDivider() }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Columns")
    }
}

/// The name of a request and the text below it.
struct R9RequestName: View {
    let icon: String
    let title: String
    let subtitle: Text?

    var body: some View {
        HStack(spacing: DS.s3) {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(R9.raised)
                .frame(width: 36, height: 36)
                .overlay { Icon(name: icon, size: 20).foregroundStyle(R9.mut) }
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(verbatim: title)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(R9.fg)
                    .help(title)
                subtitle?.font(.system(size: 13)).foregroundStyle(R9.mut)
            }
            .lineLimit(1)
        }
    }
}

/// A text of a secondary column.
struct R9RequestCell: View {
    let text: String
    var isMuted = true

    var body: some View {
        Text(verbatim: text.isEmpty ? "—" : text)
            .font(.system(size: 14))
            .foregroundStyle(isMuted ? R9.mut : R9.fg)
            .lineLimit(1)
            .truncationMode(.middle)
            .help(text)
    }
}

/// A word with an optional icon. The color only supports the word.
struct R9RequestMark: View {
    let text: String
    let tint: Color
    var icon: String?

    var body: some View {
        HStack(spacing: DS.s1_5) {
            if let icon { Icon(name: icon, size: DS.signifier) }
            Text(verbatim: text).lineLimit(2).fixedSize(horizontal: false, vertical: true)
        }
        .font(.system(size: 14))
        .foregroundStyle(tint)
        .help(text)
    }
}

/// A row of the table as one button.
struct R9RequestRowButton<Label: View>: View {
    /// The arrow keys are on this row.
    let isCurrent: Bool
    let minHeight: CGFloat
    let action: () -> Void
    @ViewBuilder let label: Label

    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovered = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        Button(action: action) {
            label
                .padding(.vertical, DS.s2)
                .frame(maxWidth: .infinity, minHeight: minHeight)
                .background(isCurrent ? R9.selection : (isHovered && isEnabled ? R9.raised : .clear), in: shape)
                .overlay { shape.strokeBorder(isCurrent ? R9.outline : .clear) }
                .contentShape(shape)
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }
}

struct R9WaitingRow: View {
    let request: R9WaitingRequest
    let isCompact: Bool
    let isCurrent: Bool
    let open: () -> Void

    var body: some View {
        R9RequestRowButton(isCurrent: isCurrent, minHeight: 66, action: open) {
            R9RequestGrid(isCompact: isCompact, chevron: .zero) {
                R9RequestName(icon: request.icon, title: request.title, subtitle: subtitle)
            } agent: {
                R9RequestCell(text: request.agent, isMuted: false)
            } project: {
                R9RequestCell(text: request.project)
            } origin: {
                R9RequestCell(text: request.mac)
            } status: {
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    ForEach(request.marks) { R9RequestMark(text: $0.text, tint: $0.tint, icon: $0.icon) }
                }
            } time: {
                if let deadline = request.deadline {
                    R9RequestTimer(deadline: deadline)
                } else {
                    R9RequestCell(text: "")
                }
            }
        }
        .accessibilityLabel(spoken)
        .accessibilityHint(request.readOnly ? "Shows the request." : "Opens the request to answer it.")
    }

    private var subtitle: Text? {
        let place = isCompact ? [request.project, request.mac] : []
        let words = (place + [request.subtitle]).filter { !$0.isEmpty }
        return words.isEmpty ? nil : Text(verbatim: words.joined(separator: " · "))
    }

    private var spoken: String {
        let time = request.deadline.map { "expires at \($0.formatted(date: .omitted, time: .shortened))" }
        let words = [request.agent, request.title, request.project, request.mac, request.subtitle]
            + request.marks.map(\.text) + [time ?? ""]
        return words.filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

struct R9DecisionRow: View {
    let entry: HistoryEntry
    let timestamp: String
    let isCompact: Bool
    let isCurrent: Bool
    let isOpen: Bool
    let open: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        R9RequestRowButton(isCurrent: isCurrent, minHeight: 60, action: open) {
            R9RequestGrid(isCompact: isCompact, chevron: .degrees(isOpen ? 90 : 0)) {
                R9RequestName(icon: "key-round", title: title, subtitle: subtitle)
            } agent: {
                R9RequestCell(text: entry.agent ?? "", isMuted: false)
            } project: {
                R9RequestCell(text: entry.project)
            } origin: {
                R9RequestCell(text: entry.outcome.decider(device: entry.device) ?? "")
            } status: {
                R9RequestMark(text: entry.outcome.word, tint: entry.outcome.tint, icon: entry.outcome.icon)
            } time: {
                Text(verbatim: timestamp)
                    .font(.system(size: 13))
                    .monospacedDigit()
                    .foregroundStyle(R9.mut)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
        }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: isOpen)
        .accessibilityLabel(spoken)
        .accessibilityValue(isOpen ? "Expanded" : "Collapsed")
    }

    private var title: String {
        entry.credential.flatMap { $0.isEmpty ? nil : $0 } ?? "Credential request"
    }

    private var subtitle: Text? {
        let place = isCompact ? [entry.project, entry.outcome.decider(device: entry.device) ?? ""] : []
        let text = (place + [entry.reason]).filter { !$0.isEmpty }.joined(separator: " · ")
        guard entry.production else { return text.isEmpty ? nil : Text(verbatim: text) }
        let mark = Text(verbatim: "Production").foregroundStyle(R9.warn)
        return text.isEmpty ? mark : Text("\(mark)\(Text(verbatim: " · \(text)"))")
    }

    private var spoken: String {
        [
            entry.agent ?? "", title, entry.project, entry.production ? "Production" : "",
            HistoryPresentation.status(entry.outcome, device: entry.device).label, timestamp, entry.reason,
        ].filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

/// The filters and the search of the Requests page. The search field opens on demand.
struct R9RequestFilterBar: View {
    let filters: R9RequestFilters
    let agents: [String]
    /// The name of the agent that limits the table. Nil for all agents.
    let agent: String?
    @Binding var isSearching: Bool
    let focus: FocusState<R9RequestFocus?>.Binding
    let apply: (R9RequestFilters) -> Void
    let selectAgent: (String?) -> Void

    var body: some View {
        HStack(spacing: DS.s2) {
            HStack(spacing: DS.s1) {
                ForEach(R9RequestScope.allCases) { scope in chip(scope) }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Requests")
            Spacer(minLength: DS.s2)
            moreFilters
            search
        }
        .padding(.horizontal, DS.s2)
        .frame(minHeight: 52)
        .overlay(alignment: .bottom) { R9RequestDivider() }
    }

    private func chip(_ scope: R9RequestScope) -> some View {
        let selected = filters.scope == scope
        let shape = RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
        return Button {
            var next = filters
            next.scope = scope
            apply(next)
        } label: {
            Text(scope.title)
                .font(.system(size: 14, weight: selected ? .medium : .regular))
                .foregroundStyle(selected ? R9.link : R9.mut)
                .padding(.horizontal, DS.s3)
                .frame(minHeight: 30)
                .background(selected ? R9.selection : .clear, in: shape)
                .contentShape(shape)
        }
        .buttonStyle(.plain)
        .fixedSize()
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var moreFilters: some View {
        let active = [agent, filters.decider == .anyone ? nil : "Decided by \(filters.decider.title)"].compactMap { $0 }
        return Menu {
            Picker("Decided By", selection: Binding(
                get: { filters.decider },
                set: { value in
                    var next = filters
                    next.decider = value
                    apply(next)
                }
            )) {
                ForEach(R9RequestDecider.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.inline)
            Picker("Agent", selection: Binding(get: { agent }, set: { selectAgent($0) })) {
                Text("All Agents").tag(nil as String?)
                ForEach(agentNames, id: \.self) { Text(verbatim: $0).tag(Optional($0)) }
            }
            .pickerStyle(.inline)
        } label: {
            Text(verbatim: active.isEmpty ? "Filter" : active.joined(separator: " · "))
        }
        .menuStyle(.button)
        .buttonStyle(.borderless)
        .font(.system(size: 14))
        .tint(active.isEmpty ? R9.mut : R9.link)
        .lineLimit(1)
        .frame(maxWidth: 260, alignment: .trailing)
        .fixedSize(horizontal: true, vertical: false)
        .accessibilityLabel("Filter")
        .accessibilityValue(active.isEmpty ? "None" : active.joined(separator: ", "))
    }

    /// A route can select an agent that the loaded decisions do not name.
    private var agentNames: [String] {
        guard let agent, !agents.contains(agent) else { return agents }
        return [agent] + agents
    }

    private var search: some View {
        HStack(spacing: DS.s1) {
            Button(action: openSearch) {
                Icon(name: "search")
                    .foregroundStyle(isSearching ? R9.link : R9.mut)
                    .frame(width: DS.iconButton, height: DS.iconButton)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .keyboardShortcut("f", modifiers: .command)
            .help("Search Requests (⌘F)")
            .accessibilityLabel("Search requests")
            if isSearching {
                TextField("Search requests", text: Binding(get: { filters.query }, set: { setQuery($0) }))
                    .textFieldStyle(.plain)
                    .font(.system(size: 14))
                    .foregroundStyle(R9.fg)
                    .frame(width: 160)
                    .focused(focus, equals: .search)
                    .onAppear { focus.wrappedValue = .search }
                    .onSubmit { focus.wrappedValue = .table }
                    .onExitCommand(perform: escape)
                IconButton(icon: "x", label: "Close Search", action: closeSearch)
            }
        }
        .background(isSearching ? R9.panel : .clear, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(isSearching ? R9.outline : .clear)
        }
    }

    private func setQuery(_ query: String) {
        guard query != filters.query else { return }
        var next = filters
        next.query = query
        apply(next)
    }

    private func openSearch() {
        isSearching = true
        focus.wrappedValue = .search
    }

    /// Escape first clears the text and then closes the field.
    private func escape() {
        if filters.query.isEmpty { closeSearch() } else { setQuery("") }
    }

    private func closeSearch() {
        setQuery("")
        isSearching = false
        focus.wrappedValue = .table
    }
}

enum R9RequestFocus: Hashable { case table, search }

/// The refresh button, the counts, and the keys of the table.
struct R9RequestFooter: View {
    /// All requests that wait, also when a filter hides them.
    let waiting: Int
    /// The decisions in the table. Nil when the filter shows no decisions.
    let decisions: Int?
    let hasMore: Bool
    let refresh: () -> Void

    var body: some View {
        HStack(spacing: DS.s4) {
            Button(action: refresh) {
                HStack(spacing: DS.s1_5) {
                    Icon(name: "refresh-cw", size: DS.signifier)
                    Text("Refresh")
                    key("⌘R")
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .keyboardShortcut("r", modifiers: .command)
            .accessibilityLabel("Refresh")
            Spacer(minLength: DS.s2)
            Text(verbatim: status).monospacedDigit().foregroundStyle(R9.fg)
            HStack(spacing: DS.s1) {
                Text("Navigate").padding(.trailing, DS.s0_5)
                key("↑")
                key("↓")
            }
            .accessibilityHidden(true)
            HStack(spacing: DS.s1) {
                Text("Open").padding(.trailing, DS.s0_5)
                key("↩")
            }
            .accessibilityHidden(true)
        }
        .font(.system(size: 13))
        .foregroundStyle(R9.mut)
        .lineLimit(1)
        .padding(.horizontal, DS.s6)
        .frame(minHeight: 44)
        .overlay(alignment: .top) { R9RequestDivider() }
    }

    private var status: String {
        let queue = "\(waiting) waiting"
        guard let decisions else { return queue }
        return "\(queue) · \(decisions)\(hasMore ? "+" : "") \(decisions == 1 && !hasMore ? "decision" : "decisions")"
    }

    private func key(_ name: String) -> some View {
        Text(verbatim: name)
            .font(.system(size: 11))
            .padding(.horizontal, DS.s1)
            .frame(minWidth: DS.s5, minHeight: DS.s5)
            .overlay { RoundedRectangle(cornerRadius: DS.rSm, style: .continuous).strokeBorder(R9.edge) }
    }
}
