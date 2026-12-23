import ApassyMacKit
import Observation
import SwiftUI

struct AgentsRoot: View, AppDomain {
    static let isAvailable = true
    @MainActor @Observable fileprivate final class Domain {
        var model: AgentsModel?
    }

    private static let domain = Domain()
    let session: SessionModel

    @Environment(AgentsModel.self) private var model: AgentsModel?

    static func start(_ context: DomainContext) {
        domain.model = AgentsModel(core: context.core)
        domain.model?.exceptionEditor.session = context.session
    }

    static func receive(_ event: CoreEvent) async {
        await domain.model?.receive(event)
    }

    static func stop() {
        domain.model?.stop()
        domain.model = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        AgentsEnvironment()
    }

    var body: some View {
        if let model, session.session?.state == .unlocked {
            AgentsContent(model: model) { RemoteRoot() }
        }
    }

    private struct AgentsEnvironment: ViewModifier {
        func body(content: Content) -> some View {
            content.environment(AgentsRoot.domain.model)
        }
    }
}

/// The page of the agents: the Bouncer report and the table, or the details of one agent.
/// Remote agents have their own section, because they are not agents of this Mac.
struct AgentsContent<Remote: View>: View {
    private enum Section: CaseIterable, Identifiable {
        case local, remote

        var id: Self { self }
        var title: String { self == .local ? "This Mac" : "Remote" }
    }

    private struct Removal: Identifiable {
        let id: UInt64
        let name: String
    }

    let model: AgentsModel
    @ViewBuilder let remote: Remote

    @State private var section = Section.local
    @State private var filter = AgentFilter.all
    @State private var query = ""
    @State private var searching = false
    @State private var highlighted: UInt64?
    @State private var removal: Removal?
    @FocusState private var focus: Focus?

    private enum Focus { case search, table }

    private var rows: [AgentTableRow] { model.rows(filter: filter, query: query) }

    var body: some View {
        VStack(spacing: 0) {
            if let id = model.selection {
                detail(id)
            } else {
                page
            }
            message
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(R9.bg)
        .task {
            model.setReportVisible(true)
            await model.reload()
        }
        .onDisappear { model.setReportVisible(false) }
        .onReceive(
            NotificationCenter.default.publisher(for: .NSCalendarDayChanged).receive(on: RunLoop.main)
        ) { _ in
            Task { await model.reloadReport() }
        }
        .onChange(of: model.selection) { old, new in
            if new != nil {
                // A finished setup opens its agent, also from the remote section.
                section = .local
            } else if let old {
                highlighted = model.agents.contains { $0.id == old } ? old : nil
                focus = .table
            }
        }
        .sheet(item: $removal) { item in
            RemoveAgentSheet(name: item.name, message: model.message, cancel: { removal = nil }) {
                let removed = await model.remove(item.id)
                if removed { removal = nil }
                return removed
            }
        }
    }

    // MARK: List

    private var page: some View {
        VStack(spacing: 0) {
            sectionBar
            switch section {
            case .local: local
            case .remote:
                remote.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            }
            footer
        }
    }

    private var sectionBar: some View {
        HStack(spacing: DS.s2) {
            Picker("Agents", selection: $section) {
                ForEach(Section.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .accessibilityLabel("Agents")
            Spacer(minLength: DS.s2)
            if section == .local, !model.agents.isEmpty {
                if searching {
                    searchField
                }
                ForEach(AgentFilter.allCases) { filterButton($0) }
                Button(action: search) {
                    Icon(name: "search")
                        .foregroundStyle(searching ? R9.link : R9.mut)
                        .frame(width: DS.iconButton, height: DS.iconButton)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .keyboardShortcut("f", modifiers: .command)
                .help("Search Agents (⌘F)")
                .accessibilityLabel("Search Agents")
            }
        }
        .padding(.horizontal, R9.inset)
        .frame(minHeight: R9.rowHeight)
    }

    private var searchField: some View {
        HStack(spacing: DS.s1) {
            TextField("Search agents", text: $query)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .focused($focus, equals: .search)
                .onExitCommand(perform: endSearch)
                .onSubmit { focus = .table }
                .accessibilityLabel("Search agents on this Mac")
            Button(action: endSearch) {
                Icon(name: "x", size: 12).frame(width: 20, height: 20).contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .help(query.isEmpty ? "Close Search" : "Clear Search")
            .accessibilityLabel(query.isEmpty ? "Close Search" : "Clear Search")
        }
        .padding(.horizontal, DS.s2)
        .frame(minWidth: 120, maxWidth: 220, minHeight: 30)
        .background(R9.raised, in: RoundedRectangle(cornerRadius: DS.rLg))
        .overlay { RoundedRectangle(cornerRadius: DS.rLg).strokeBorder(focus == .search ? R9.outline : R9.edge) }
        .onAppear { focus = .search }
    }

    private func filterButton(_ value: AgentFilter) -> some View {
        let selected = filter == value
        return Button { filter = value } label: {
            Text(value.title)
                .font(.system(size: 13, weight: selected ? .medium : .regular))
                .foregroundStyle(selected ? R9.link : R9.mut)
                .padding(.horizontal, DS.s3)
                .frame(minHeight: 30)
                .background(selected ? R9.selection : .clear, in: RoundedRectangle(cornerRadius: DS.rLg))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .fixedSize()
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder private var local: some View {
        if !model.loaded {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.agents.isEmpty {
            ContentUnavailableView {
                Label { Text("No agents yet") } icon: { Icon(name: "square-terminal", size: DS.iconLead) }
            } description: {
                Text("Add Claude Code, Codex or T3 Code. Apassy sets it up and checks it works.")
            } actions: {
                Button("Add Agent…", action: model.showAdd)
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(model.hosts.isEmpty)
            }
            .frame(maxHeight: .infinity)
        } else {
            BouncerReportView(model: model)
                .padding(.horizontal, R9.inset)
                .padding(.bottom, DS.s3)
            Rectangle().fill(R9.stroke).frame(height: 1)
            AgentsList(rows: rows, selection: $highlighted, open: open, remove: requestRemoval)
                .focused($focus, equals: .table)
                .frame(minHeight: 100, maxHeight: .infinity)
                .overlay {
                    if rows.isEmpty {
                        ContentUnavailableView {
                            Text("No matching agents")
                        } actions: {
                            Button("Show All Agents") {
                                query = ""
                                filter = .all
                            }
                        }
                        .background(R9.bg)
                    }
                }
                .onChange(of: rows.map(\.id)) { _, ids in
                    // Delete and Return must not act on a hidden row.
                    if let highlighted, !ids.contains(highlighted) { self.highlighted = nil }
                }
        }
    }

    private var footer: some View {
        VStack(spacing: 0) {
            Rectangle().fill(R9.stroke).frame(height: 1)
            HStack(spacing: DS.s4) {
                Button(action: model.showAdd) {
                    Label { Text("Add Agent…") } icon: { Icon(name: "plus", size: DS.signifier) }
                }
                .buttonStyle(.borderless)
                .foregroundStyle(R9.fg)
                .disabled(model.hosts.isEmpty)
                Spacer(minLength: DS.s2)
                if section == .local, model.loaded {
                    Text(status).accessibilityLabel(status)
                    if !rows.isEmpty {
                        Text("Details ↩").accessibilityHidden(true)
                    }
                }
            }
            .font(.system(size: 13))
            .foregroundStyle(R9.mut)
            .padding(.horizontal, R9.inset)
            .frame(minHeight: 40)
        }
        .background(R9.panel)
    }

    private var status: String {
        let total = model.agents.count
        let shown = rows.count
        let noun = total == 1 ? "agent" : "agents"
        return shown == total ? "\(total) \(noun)" : "\(shown) of \(total) \(noun)"
    }

    // MARK: Details

    @ViewBuilder private func detail(_ id: UInt64) -> some View {
        HStack {
            Button { Task { await model.select(nil) } } label: {
                Label("Agents", systemImage: "chevron.left").font(.system(size: 13, weight: .medium))
            }
            .buttonStyle(.borderless)
            .keyboardShortcut("[", modifiers: .command)
            .help("Back to Agents (⌘[)")
            .accessibilityLabel("Back to Agents")
            Spacer()
        }
        .padding(.horizontal, R9.inset)
        .frame(minHeight: R9.rowHeight)
        if let detail = model.detail, detail.id == id {
            AgentDetailView(model: model, detail: detail) { requestRemoval(id) }
                .id(id)
        } else if model.message != nil {
            ContentUnavailableView("Details are not available", systemImage: "exclamationmark.triangle")
                .frame(maxHeight: .infinity)
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder private var message: some View {
        if let message = model.message, !model.isAdding, removal == nil {
            Text(message)
                .foregroundStyle(R9.bad)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, R9.inset)
                .padding(.vertical, DS.s2)
                .background(R9.dangerBg)
        }
    }

    // MARK: Actions

    private func open(_ id: UInt64) {
        Task { await model.select(id) }
    }

    private func search() {
        searching = true
        focus = .search
    }

    /// The first time clears the text, the second time closes the field.
    private func endSearch() {
        if query.isEmpty {
            searching = false
            focus = .table
        } else {
            query = ""
            focus = .search
        }
    }

    private func requestRemoval(_ id: UInt64) {
        guard let agent = model.agents.first(where: { $0.id == id }) else { return }
        removal = Removal(id: id, name: agent.name)
    }
}

extension AgentsContent where Remote == EmptyView {
    init(model: AgentsModel) {
        self.init(model: model) { EmptyView() }
    }
}

struct AgentSetupPresentation: ViewModifier {
    @Environment(AgentsModel.self) private var model: AgentsModel?

    func body(content: Content) -> some View {
        content.sheet(isPresented: Binding(
            get: { model?.isAdding == true },
            set: { shown in if !shown { Task { await model?.dismissAdd() } } }
        )) {
            if let model {
                AddAgentSheet(model: model)
                    .onDisappear { Task { await model.dismissAdd() } }
            }
        }
    }
}
