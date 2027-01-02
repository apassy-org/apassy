import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI
import UIKit

/// Source-qualified navigation in Requests.
enum DecisionRoute: Hashable {
    case access(String, history: Bool)
    /// A credential request of an agent (ADR 0049), by its request identity.
    case credential(String)
    /// A declaration request of an agent (ADR 0053), by its request identity.
    case declaration(String)
    /// A question through the relay, by its vault-qualified request identity.
    case question(String)
    case history(String)
    /// A run of the Mac on this Wi-Fi, as the owner opened it: the detail keeps that version.
    case run(sourceID: String, run: PendingRun)

    func hash(into hasher: inout Hasher) {
        switch self {
        case .access(let identity, let history): hasher.combine("access-\(identity)-\(history)")
        case .credential(let identity): hasher.combine("credential-\(identity)")
        case .declaration(let identity): hasher.combine("declaration-\(identity)")
        case .question(let qid): hasher.combine("question-\(qid)")
        case .history(let id): hasher.combine("history-\(id)")
        case .run(let sourceID, let run): hasher.combine("run-\(sourceID)-\(run.id)-\(run.digest)")
        }
    }
}

/// Tells when its place in the view tree enters a window.
private struct WindowProbe: UIViewRepresentable {
    let onEnter: @MainActor () -> Void

    func makeUIView(context: Context) -> ProbeView { ProbeView(onEnter: onEnter) }
    func updateUIView(_ view: ProbeView, context: Context) {}

    final class ProbeView: UIView {
        private let onEnter: @MainActor () -> Void

        init(onEnter: @escaping @MainActor () -> Void) {
            self.onEnter = onEnter
            super.init(frame: .zero)
            isUserInteractionEnabled = false
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("init(coder:) is not available") }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard window != nil else { return }
            // After the update of SwiftUI that adds this view, not in it.
            Task { onEnter() }
        }
    }
}

/// The Requests tab: what waits, then the history, in one list, as on the Mac.
struct DecisionsView: View {
    @Environment(RootModel.self) private var root: RootModel?
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    let questions: QuestionsModel?
    let companion: AppModel
    var onSettings: (() -> Void)?
    /// Parent tab selection and sheet presentation/dismissal gate.
    var isPresented = false
    @State private var path: [DecisionRoute] = []
    @State private var showsConnect = false
    /// The tabs are in a window (`connectSheet`).
    @State private var isInWindow = false
    /// The device link that another flow read, for "Connect this iPhone" (`RootModel.connectRequest`).
    @State private var connectCode: String?
    @State private var showsMac = false
    @State private var localSheetPresented = false
    /// What the owner chose; `active` is what narrows the list now.
    @State private var filter = RequestsFilter()
    @State private var showsSearch = false
    @State private var isEditingSearch = false
    @State private var position = ScrollPosition(edge: .top)
    /// A finger moves the list, or it still runs on.
    @State private var isScrolling = false
    /// All the cards, or the row that says that nothing waits, are on the screen, with room for one more.
    @State private var waitingIsOnScreen = true
    /// The history that the list shows (`takeHistory`).
    @State private var history = RequestsHistoryIndex()
    @State private var clearVault: RequestHistoryVault?
    @State private var refresher = RequestsRefresher()
    @State private var heldRuns: [String: PendingRun] = [:]
    @State private var heldAccess: [String: AccessRequest] = [:]
    @State private var heldRunDates: [String: Date] = [:]
    @State private var runReceipts: [String: RequestsLocalReceipt] = [:]
    @State private var accessReceipts: [String: RequestsLocalReceipt] = [:]

    private var session: SessionModel? {
        if case .paired(let session) = companion.phase { return session }
        return nil
    }

    /// The vaults that a filter can name: those with requests, then those that only the history knows.
    private var scopes: [RequestsVaultScope] {
        guard let questions else { return [] }
        return RequestsVaultScope.options(
            questions.contexts.map { (id: $0.vaultID, name: $0.vaultName) }
                + questions.historyVaults.map { (id: $0.vaultID, name: $0.vaultName) })
    }

    /// The chosen vault while it is still in the list, so a vault that left never hides requests.
    private var scope: RequestsVaultScope? {
        let scopes = self.scopes
        return scopes.count > 1 ? scopes.first { $0.id == filter.vaultID } : nil
    }

    private var active: RequestsFilter {
        var active = filter
        active.vaultID = scope?.id
        return active
    }

    /// The active filters of the menu, each with a way to remove it. The search shows in its field.
    private var filters: [RequestsFilterStrip.Filter] {
        var filters: [RequestsFilterStrip.Filter] = []
        if let scope { filters.append(.init(name: scope.name) { filter.vaultID = nil }) }
        if filter.kind != .all { filters.append(.init(name: filter.kind.rawValue) { filter.kind = .all }) }
        return filters
    }

    private func clearFilters() {
        filter = RequestsFilter()
        showsSearch = false
    }

    private var historySource: RequestsHistorySource {
        RequestsHistorySource(vaults: questions?.historyVaults ?? [], access: questions?.access.history ?? [])
    }

    /// The history to draw now: never rows of a vault that locked, also before `takeHistory` ran.
    private var shownHistory: RequestsHistoryIndex {
        let source = historySource
        return source.canWait(shown: history.source) ? history : RequestsHistoryIndex(source)
    }

    /// Show the history that the model has. While the list moves, a new read waits until it stands
    /// still, so no row goes away under the finger; the rows of a vault that locked go at once.
    private func takeHistory() {
        let source = historySource
        guard source != history.source, !isScrolling || !source.canWait(shown: history.source) else { return }
        history = RequestsHistoryIndex(source)
    }

    /// The sheet waits for the window. Requests can be the first tab that shows, after a launch or
    /// after another flow. UIKit then drops a sheet that opens before the tabs are in the window.
    private var connectSheet: Binding<Bool> {
        Binding(get: { showsConnect && isInWindow }, set: { showsConnect = $0 })
    }

    /// "Connect this iPhone": the scanner of a Connect code, except in the demo.
    private func connect() {
        if root?.isDemo == true { root?.showNotAvailableInDemo() } else { showsConnect = true }
    }

    /// "Connect this iPhone" asked from another flow (the Wi-Fi pairing that the Mac no longer
    /// offers): it opens here once the sheet of the Mac on Wi-Fi has closed.
    private func openConnectRequest() {
        guard root?.connectRequest != nil, !showsConnect else { return }
        if showsMac {
            showsMac = false
            return
        }
        connectCode = root?.takeConnectRequest()?.code
        connect()
    }

    /// The list replaces the banner of a push only while a new request would show on the screen.
    private var requestsListVisible: Bool {
        scenePhase == .active && waitingIsOnScreen && !active.canHideWaiting && path.isEmpty && !showsConnect
            && !showsMac && !localSheetPresented && clearVault == nil
            && questions?.unlockPrompt == nil && session?.actionError == nil
    }

    var body: some View {
        updates
            // A generic push identifies no request. Return to the list and refresh it; picking a
            // newer request could make an old alert appear to authorize something unrelated.
            .onChange(of: questions?.focusRequests ?? 0, initial: true) { _, requests in
                guard requests > 0, let questions else { return }
                path = []
                // The alert can be about any request.
                clearFilters()
                position.scrollTo(edge: .top)
                Task { _ = await questions.takeFocus(stillFree: { true }) }
            }
            .onChange(of: questions?.phase) { _, phase in
                if phase == .locked { clearFilters() }
            }
            // Words that were typed for a vault do not stay after it locked.
            .onChange(of: openHistoryVaults) { old, current in
                if !old.isSubset(of: current) {
                    filter.query = ""
                    showsSearch = false
                }
            }
            .onChange(of: session?.requestSourceID) { _, _ in
                path = []
                heldRuns.removeAll()
                heldAccess.removeAll()
                heldRunDates.removeAll()
                runReceipts.removeAll()
                accessReceipts.removeAll()
            }
            .alert(
                "Apassy could not finish",
                isPresented: Binding(
                    get: { session?.actionError != nil },
                    set: { if !$0 { session?.actionError = nil } })
            ) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(session?.actionError ?? "")
            }
    }

    private var openHistoryVaults: Set<String> {
        Set((questions?.historyVaults ?? []).filter { $0.availability == .available }.map(\.vaultID))
    }

    /// The navigation of the tab, without its sheets.
    private var pages: some View {
        NavigationStack(path: $path) {
            VStack(spacing: 0) {
                if showsSearch || !filter.query.isEmpty {
                    R9SearchField(
                        text: $filter.query, isEditing: $isEditingSearch, prompt: "Search requests",
                        alwaysOffersDone: true, onDone: { showsSearch = false }
                    )
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                }
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    list(now: context.date)
                }
            }
            .r9SurfaceBackground()
            // The tab says "Requests"; the bar does not say it again.
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
            .confirmationDialog(
                "Clear \(clearVault?.vaultName ?? "this vault’s") history on this iPhone?",
                isPresented: Binding(get: { clearVault != nil }, set: { if !$0 { clearVault = nil } }),
                titleVisibility: .visible, presenting: clearVault
            ) { vault in
                Button("Clear History", role: .destructive) {
                    guard let questions, questions.clearableHistoryVaults.contains(where: { $0.vaultID == vault.vaultID })
                    else { return }
                    Task { await questions.clearLocalHistory(vaultID: vault.vaultID) }
                }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("This deletes saved request metadata from this iPhone. It does not change any permissions or Mac records.")
            }
            .navigationDestination(for: DecisionRoute.self) { route in
                switch route {
                case .access(let identity, let history):
                    if let questions { AccessRequestDetailView(model: questions.access, identity: identity, history: history).id(identity) }
                case .credential(let identity):
                    if let questions { CredentialRequestDetailView(model: questions.credentials, identity: identity).id(identity) }
                case .declaration(let identity):
                    if let questions { DeclarationRequestDetailView(model: questions.declarations, identity: identity).id(identity) }
                case .question(let identity):
                    if let questions { QuestionDetailView(model: questions, requestIdentity: identity).id(identity) }
                case .history(let id):
                    if let questions { RequestHistoryDetailView(model: questions, entryID: id) }
                case .run(let sourceID, let run):
                    if let session, session.requestSourceID == sourceID {
                        RunDetailView(session: session, run: run, presentation: .pushed)
                    } else {
                        ContentUnavailableView("This run no longer waits", systemImage: "clock")
                    }
                }
            }
        }
    }

    private var sheets: some View {
        pages
        .background { WindowProbe { isInWindow = true }.frame(width: 0, height: 0) }
        .sheet(isPresented: connectSheet, onDismiss: {
            localSheetPresented = false
            connectCode = nil
            if let root { root.connectSheetDismissed() } else { questions?.dismissAttach() }
        }) {
            if let questions {
                ConnectQuestionsView(model: questions, initialCode: connectCode)
                    .onAppear { localSheetPresented = true }
            }
        }
        .onChange(of: root?.connectRequest, initial: true) { openConnectRequest() }
        .sheet(isPresented: $showsMac, onDismiss: {
            localSheetPresented = false
            openConnectRequest()
        }) {
            ApprovalsView(app: companion)
                .r9Sheet()
                .presentationDragIndicator(.visible)
                .onAppear { localSheetPresented = true }
        }
        // The passphrase of a locked vault, for its questions only: the vault on screen stays.
        .sheet(
            item: Binding(get: { questions?.unlockPrompt }, set: { questions?.unlockPrompt = $0 }),
            onDismiss: {
                localSheetPresented = false
                questions?.unlockPromptClosed()
            }
        ) { locked in
            if let questions {
                QuestionsUnlockSheet(model: questions, locked: locked)
                    .onAppear { localSheetPresented = true }
            }
        }
    }

    /// What the model and the list tell each other.
    private var updates: some View {
        sheets
        #if targetEnvironment(simulator)
        .onAppear {
            if ProcessInfo.processInfo.arguments.contains("-ApassyPreviewVault"), UserDefaults.standard.string(forKey: "ApassyConnectLink") != nil { showsConnect = true }
        }
        #endif
        .onAppear {
            questions?.setRequestsPresented(isPresented)
            questions?.setRequestsVisible(requestsListVisible)
        }
        // `-ApassyOpen access:<request id>`: in the Simulator, and in the demo of every build (screenshots).
        .task { if LaunchRoutes.enabled(isDemo: root?.isDemo == true) { await openAccessFromLaunchArgument() } }
        .task { await questions?.refreshHistory() }
        .onDisappear { questions?.setRequestsVisible(false) }
        .onChange(of: historySource, initial: true) { takeHistory() }
        .onChange(of: isScrolling) { takeHistory() }
        // A new filter starts at its first row.
        .onChange(of: active) { position.scrollTo(edge: .top) }
        .onChange(of: isPresented, initial: true) { _, presented in
            questions?.setRequestsPresented(presented)
        }
        .onChange(of: requestsListVisible) { _, visible in questions?.setRequestsVisible(visible) }
    }

    /// `-ApassyOpen access:<request id>`: the detail of that access request, once Requests has read
    /// it (waiting first, then the history).
    private func openAccessFromLaunchArgument() async {
        guard let route = UserDefaults.standard.string(forKey: "ApassyOpen"), route.hasPrefix("access:"),
            let questions
        else { return }
        let wanted = String(route.dropFirst("access:".count))
        for _ in 0..<50 {
            if let request = questions.access.requests.first(where: { $0.card.request_id == wanted }) {
                path = [.access(request.id, history: false)]
                return
            }
            if let request = questions.access.history.first(where: { $0.card.request_id == wanted }) {
                path = [.access(request.id, history: true)]
                return
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    // MARK: The list

    /// The pull and the Refresh button.
    private func refresh() async {
        await refresher.refresh(questions: questions, session: session)
    }

    private func list(now: Date) -> some View {
        let active = self.active
        let history = shownHistory
        let feed = RequestsFeed(entries(now: now), history: history, filter: active)
        return RequestsFeedList(position: $position, isScrolling: $isScrolling) {
            notificationsOffRow
            RequestsFilterStrip(filters: filters)
            VStack(alignment: .leading, spacing: 12) { waiting(feed, filter: active, now: now) }
                .onGeometryChange(for: Bool.self) { waiting in
                    // The deadline decides the place of a new card, so all of this part must be on
                    // the screen, with room for the name of one more card below it.
                    guard let screen = waiting.bounds(of: .named("requests.list")) else { return false }
                    return screen.minY <= 0 && screen.maxY >= waiting.size.height + 2 * R9.rowHeight
                } action: {
                    waitingIsOnScreen = $0
                }
            lockedRows
            // ADR 0028 stage 1: the state of the Mac on Wi-Fi shows only in Settings › Devices.
            if let questions, let error = questions.refreshError, !feed.isEmpty, questions.unreachableNodes.isEmpty {
                RequestsStatusCard(
                    symbol: "exclamationmark.triangle", title: "Couldn’t refresh",
                    text: [
                        error,
                        questions.lastUpdated.map { "Last updated \($0.formatted(date: .omitted, time: .shortened))" },
                    ].compactMap { $0 }.joined(separator: "\n")
                ) {
                    Button("Retry") { Task { await questions.refresh(manual: true) } }.buttonStyle(RequestsLinkButtonStyle())
                }
            }
            notices
        } history: {
            if let questions {
                RequestsHistorySection(
                    model: questions, index: history, filter: active, cardKeys: feed.cardKeys,
                    shownAbove: Set(questions.lockedVaults.map(\.id) + unavailableVaults.map(\.vaultID)),
                    hasCards: !feed.cards.isEmpty, today: Calendar.current.startOfDay(for: now)
                )
                .equatable()
            }
        }
        .refreshable { await refresh() }
    }

    /// The vaults whose requests could not be read. A node that does not answer is not one of them:
    /// one quiet line says it (`notices`).
    private var unavailableVaults: [QuestionsVault] {
        questions.map { model in model.contexts.filter { $0.error != nil && !model.isUnreachableNode($0) } } ?? []
    }

    /// The header and the cards, or one row that says why there is none.
    @ViewBuilder
    private func waiting(_ feed: RequestsFeed<QueueSource>, filter: RequestsFilter, now: Date) -> some View {
        if feed.cards.contains(where: { $0.state != .ended }) {
            // The header stays while an answered card waits for Done: the card does not move.
            R9SectionHeader(feed.waitingCount > 0 ? "Waiting · \(feed.waitingCount)" : "Waiting")
        } else if feed.isIdle {
            // A vault that is locked or that did not answer can have requests.
            if questions?.lockedVaults.isEmpty ?? true, unavailableVaults.isEmpty { emptyWaiting }
        } else if let scope, filter.showsWaiting, filter.search.isEmpty {
            nothingWaits("No requests waiting in \(scope.name)")
        }
        ForEach(feed.cards) { entry in card(entry, now: now) }
        // A filter changes what shows, never what waits: an agent is blocked until the answer.
        if feed.hiddenCount > 0 {
            RequestsStatusCard(
                symbol: "line.3.horizontal.decrease",
                title: feed.hiddenCount == 1
                    ? "1 more request outside this filter" : "\(feed.hiddenCount) more requests outside this filter"
            ) {
                Button("Show All", action: clearFilters).buttonStyle(RequestsLinkButtonStyle())
            }
            .accessibilityIdentifier("requests.hiddenByFilter")
        }
    }

    private func nothingWaits(_ text: String) -> some View {
        VStack(spacing: 8) {
            Image(systemName: "checkmark.circle")
                .font(.title2)
                .foregroundStyle(R9.ok)
                .accessibilityHidden(true)
            Text(verbatim: text)
                .font(.headline)
                .foregroundStyle(R9.fg)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 16)
    }

    @ViewBuilder
    private var lockedRows: some View {
        if let questions, questions.phase != .locked {
            let stored = questions.faceIDLocked
            if !stored.isEmpty {
                FaceIDLockedRow(vaults: stored,
                    opening: stored.contains { questions.opening.contains($0.id) }) {
                    Task { await questions.unlockFaceIDTapped() }
                }
            }
            ForEach(questions.passphraseLocked) { locked in
                LockedVaultRow(locked: locked, opening: questions.opening.contains(locked.id)) {
                    Task { await questions.unlockTapped(locked) }
                }
            }
        }
    }

    // MARK: The queue

    private enum QueueSource {
        case decision(WaitingDecision)
        case access(RelayAccessRequest)
        case credential(RelayCredentialRequest)
        case declaration(RelayDeclarationRequest)
        /// An access request of the Mac on Wi-Fi.
        case wifiAccess(AccessRequest)
        /// A question that ended. The history shows it, unless it has no row for it.
        case ended(RemoteQuestion)
    }

    /// Every request that the sources of the queue have. `RequestsFeed` sorts them and leaves out
    /// what the history shows.
    private func entries(now: Date) -> [RequestsEntry<QueueSource>] {
        var rows = waitingRows(now: now).map { decision in
            switch decision.source {
            case .question(let question):
                entry(question, source: .decision(decision),
                    state: questions?.isWaiting(question, at: now) == true ? .waiting : .held)
            case .run(let run):
                RequestsEntry(
                    id: "decision:\(decision.id)", source: QueueSource.decision(decision), key: nil, vaultID: nil,
                    deadline: decision.deadline,
                    state: heldRuns[run.id] == nil || isRefused(runReceipts[runKey(run)]) ? .waiting : .held,
                    words: [decision.title, decision.agent, decision.subtitle, session?.macName ?? ""])
            }
        }
        if let questions {
            let shown = Set(rows.map(\.id))
            rows += questions.questions.filter { question in
                !shown.contains("decision:\(question.requestIdentity)") && !questions.isWaiting(question, at: now)
                    && !questions.closedReceipts.contains(question.requestIdentity)
            }
            .map { entry($0, source: .ended($0), state: .ended) }
            rows += questions.access.requests.map { request in
                let c = request.card
                let deadline = Date(timeIntervalSince1970: TimeInterval(c.expires_at))
                let ended = request.receipt != nil || request.state != "open" || deadline <= now
                let waits = Decisions.isWaiting(request, sent: questions.access.isSent(request), at: now)
                return RequestsEntry(
                    id: "access:\(request.id)", source: .access(request),
                    key: RequestKey(vaultID: request.vault_id, qid: c.qid, teamID: request.queueTeam), vaultID: request.vault_id,
                    deadline: deadline, state: ended ? .ended : waits ? .waiting : .held,
                    words: [c.item.name, c.agent.name, c.project?.label, c.asker.name, c.action, c.vault_name]
                        .compactMap { $0 })
            }
            let waiting = Set(questions.credentials.waiting(at: now).map(\.id))
            rows += questions.credentials.requests.map { request in
                let c = request.card
                let deadline = Date(timeIntervalSince1970: TimeInterval(c.expires_at))
                let ended = request.receipt != nil || request.state != "open" || deadline <= now
                return RequestsEntry(
                    id: "credential:\(request.id)", source: .credential(request),
                    key: RequestKey(vaultID: request.vault_id, qid: c.qid, teamID: request.queueTeam), vaultID: request.vault_id,
                    deadline: deadline, state: ended ? .ended : waiting.contains(request.id) ? .waiting : .held,
                    words: [c.name, c.agent.name, c.project, c.asker.name, c.vault_name])
            }
            let undecided = Set(questions.declarations.waiting(at: now).map(\.id))
            rows += questions.declarations.requests.map { request in
                let c = request.card
                let deadline = Date(timeIntervalSince1970: TimeInterval(c.expires_at))
                let ended = request.receipt != nil || request.state != "open" || deadline <= now
                return RequestsEntry(
                    id: "declaration:\(request.id)", source: .declaration(request),
                    key: RequestKey(vaultID: request.vault_id, qid: c.qid, teamID: request.queueTeam), vaultID: request.vault_id,
                    deadline: deadline, state: ended ? .ended : undecided.contains(request.id) ? .waiting : .held,
                    words: [c.item.name, c.agent.name, c.project, c.asker.name, c.vault_name])
            }
        }
        rows += accessRows.map { request in
            RequestsEntry(
                id: "wifi:\(request.id)", source: .wifiAccess(request), key: nil, vaultID: nil, deadline: nil,
                state: heldAccess[request.id] == nil || isRefused(accessReceipts[accessKey(request)]) ? .waiting : .held,
                words: [request.itemName, AgentName.display(request.agent), session?.macName ?? ""])
        }
        return rows
    }

    private func entry(
        _ question: RemoteQuestion, source: QueueSource, state: RequestsEntry<QueueSource>.State
    ) -> RequestsEntry<QueueSource> {
        // Only an older core names no vault: then it lists the selected one.
        let vaultID = question.vaultID ?? questions?.vault?.vault?.id
        let names = question.card?.question.items.map(\.name) ?? []
        return RequestsEntry(
            id: "decision:\(question.requestIdentity)", source: source,
            key: vaultID.map { RequestKey(vaultID: $0, qid: question.qid, teamID: question.queueTeam) }, vaultID: vaultID,
            deadline: Date(timeIntervalSince1970: TimeInterval(question.expiresAt)), state: state,
            words: names + [
                question.credentialTitle, question.card?.run.agent,
                question.card.map { AgentName.display($0.run.agent) }, question.card?.question.project?.label,
                question.card?.question.action.rawValue, question.askerName, question.vaultName,
            ].compactMap { $0 })
    }

    /// The Mac did not take the denial: its request still waits.
    private func isRefused(_ receipt: RequestsLocalReceipt?) -> Bool {
        if case .failed = receipt { return true }
        return false
    }

    private func runKey(_ run: PendingRun) -> String { "\(session?.requestSourceID ?? ""):run:\(run.id):\(run.digest)" }
    private func accessKey(_ request: AccessRequest) -> String { "\(session?.requestSourceID ?? ""):access:\(request.id)" }

    @ViewBuilder
    private func card(_ entry: RequestsEntry<QueueSource>, now: Date) -> some View {
        switch entry.source {
        case .decision(let decision): decisionCard(decision, now: now)
        case .access(let request): accessCard(request, ended: entry.state == .ended)
        case .credential(let request): credentialCard(request, ended: entry.state == .ended, now: now)
        case .declaration(let request): declarationCard(request, ended: entry.state == .ended, now: now)
        case .wifiAccess(let request): wifiAccessCard(request)
        case .ended(let question): questionCard(question, ended: questions?.outcome(for: question), now: now)
        }
    }

    @ViewBuilder
    private func decisionCard(_ decision: WaitingDecision, now: Date) -> some View {
        switch decision.source {
        case .question(let question): questionCard(question, ended: nil, now: now)
        case .run(let run):
            if let session {
                let receiptKey = runKey(run)
                RequestsRunRow(session: session, run: run, now: now, deadline: decision.deadline,
                    hold: {
                        heldRuns[run.id] = run
                        heldRunDates[run.id] = decision.createdAt
                    },
                    dismissReceipt: {
                        heldRuns[run.id] = nil
                        heldRunDates[run.id] = nil
                        runReceipts[receiptKey] = nil
                    },
                    receipt: Binding(get: { runReceipts[receiptKey] ?? .idle },
                        set: { value in
                            guard self.session?.requestSourceID == session.requestSourceID else { return }
                            runReceipts[receiptKey] = value
                        }))
                    .id("\(session.requestSourceID):\(run.id):\(run.digest)")
            }
        }
    }

    @ViewBuilder
    private func questionCard(_ question: RemoteQuestion, ended: QuestionOutcome?, now: Date) -> some View {
        if let questions {
            if let connect = question.connect {
                ConnectRequestRow(model: questions, question: question, connect: connect, now: now, ended: ended)
            } else {
                RequestsWaitingRow(model: questions, question: question, now: now, ended: ended)
            }
        }
    }

    /// An access request through the relay. The hosts and the rules of its answers do not fit a
    /// card, so the answers are on its page.
    private func accessCard(_ request: RelayAccessRequest, ended: Bool) -> some View {
        let c = request.card
        return R9Card {
            RequestsRowLink(route: .access(request.id, history: false)) {
                // The agent by its name, with the Mac it runs on: two agents of the same name on
                // two Macs stay apart. The numeric id is for Exact identities only.
                RequestsRowSummary(
                    tile: .credential(AccessText.escaped(c.item.name)),
                    title: AccessText.escaped(c.item.name),
                    requester: AccessText.escaped(c.agent.name),
                    project: c.project.map { AccessText.escaped($0.label) },
                    vault: AccessText.escaped(c.vault_name),
                    device: AccessText.escaped(c.asker.name),
                    deadline: ended ? nil : Date(timeIntervalSince1970: TimeInterval(c.expires_at))
                ) {
                    RequestCardFacts(summary: RequestSummary(c, receipt: request.receipt))
                    if let receipt = request.receipt {
                        DecisionOutcomeLabel(
                            outcome: QuestionOutcome(
                                text: AccessRequestPresentation.outcome(receipt),
                                tone: RequestHistoryPresentation.tone(receipt)))
                        if let device = AccessRequestPresentation.answerDevice(receipt) {
                            Text(verbatim: "Answered on \(AccessText.escaped(device))")
                                .font(.footnote).foregroundStyle(R9.mut)
                        }
                    } else if ended {
                        DecisionOutcomeLabel(outcome: QuestionOutcome(text: "Access expired", tone: .neutral))
                    }
                }
            }
            .accessibilityIdentifier("access.request.\(c.request_id)")
        }
    }

    private func credentialCard(_ request: RelayCredentialRequest, ended: Bool, now: Date) -> some View {
        let c = request.card
        return R9Card {
            RequestsRowLink(route: .credential(request.id)) {
                RequestsRowSummary(
                    tile: .credential(AccessText.escaped(c.name)),
                    title: AccessText.escaped(c.name),
                    requester: AccessText.escaped(c.agent.name),
                    project: c.project.isEmpty ? nil : AccessText.escaped(c.project),
                    vault: AccessText.escaped(c.vault_name),
                    device: AccessText.escaped(c.asker.name),
                    deadline: ended ? nil : Date(timeIntervalSince1970: TimeInterval(c.expires_at))
                ) {
                    Text("Asks you for this credential")
                        .font(.subheadline.weight(.medium)).foregroundStyle(R9.mut)
                    if !c.purpose.isEmpty {
                        Text(verbatim: "The agent says: \(AccessText.escaped(c.purpose))")
                            .font(.body).foregroundStyle(R9.fg)
                    }
                    if let status = questions?.credentials.statusText(request, at: now) {
                        Text(verbatim: status).font(.subheadline).foregroundStyle(R9.fg)
                    }
                }
            }
            .accessibilityIdentifier("credential.request.\(c.request_id)")
        }
    }

    /// The values do not fit a card, so the answers are on its page.
    private func declarationCard(_ request: RelayDeclarationRequest, ended: Bool, now: Date) -> some View {
        let c = request.card
        let summary = DeclarationSummary(request, open: !ended)
        return R9Card {
            RequestsRowLink(route: .declaration(request.id)) {
                RequestsRowSummary(
                    tile: .credential(AccessText.escaped(c.item.name)),
                    title: AccessText.escaped(c.item.name),
                    requester: AccessText.escaped(c.agent.name),
                    project: c.project.isEmpty ? nil : AccessText.escaped(c.project),
                    vault: AccessText.escaped(c.vault_name),
                    device: AccessText.escaped(c.asker.name),
                    deadline: ended ? nil : Date(timeIntervalSince1970: TimeInterval(c.expires_at))
                ) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(verbatim: summary.headline)
                            .font(.title3.bold()).foregroundStyle(summary.isWeaker ? R9.warn : R9.fg)
                        if let environment = summary.environment {
                            Text(verbatim: environment.transition)
                                .font(.body.weight(.semibold)).foregroundStyle(R9.fg)
                                .accessibilityLabel("Environment, \(environment.spoken)")
                            if let note = environment.note {
                                Text(verbatim: note).font(.footnote).foregroundStyle(R9.mut)
                            }
                        }
                    }
                    Text(verbatim: "\(summary.reasonLabel): \(summary.reason)").font(.body).foregroundStyle(R9.fg)
                    ForEach(summary.effects, id: \.self) { effect in
                        Text(verbatim: effect).font(.subheadline).foregroundStyle(R9.fg)
                    }
                    if let status = questions?.declarations.statusText(request, at: now) {
                        Text(verbatim: status).font(.subheadline).foregroundStyle(R9.fg)
                    }
                }
            }
            .accessibilityIdentifier("declaration.request.\(c.request_id)")
        }
    }

    @ViewBuilder
    private func wifiAccessCard(_ request: AccessRequest) -> some View {
        if let session {
            let receiptKey = accessKey(request)
            RequestsAccessRow(session: session, request: request,
                hold: { heldAccess[request.id] = request },
                dismissReceipt: {
                    heldAccess[request.id] = nil
                    accessReceipts[receiptKey] = nil
                },
                receipt: Binding(get: { accessReceipts[receiptKey] ?? .idle },
                    set: { value in
                        guard self.session?.requestSourceID == session.requestSourceID else { return }
                        accessReceipts[receiptKey] = value
                    }))
                .id("\(session.requestSourceID):access:\(request.id)")
        }
    }

    /// The questions and the runs, with the rows that this iPhone answered until their Done.
    private func waitingRows(now: Date) -> [WaitingDecision] {
        let receipts = questions?.receiptQuestions ?? []
        let receiptIDs = Set(receipts.map(\.requestIdentity))
        // With the answered questions: the run of one of them must not come back as a card of its own.
        var rows = Decisions.waiting(
            questions: questions?.questions ?? [], session: session, namesVaults: questions?.namesVaults ?? false,
            now: now)
        rows.removeAll { decision in
            switch decision.source {
            case .question(let question): receiptIDs.contains(question.requestIdentity)
            case .run(let run): heldRuns[run.id] != nil
            }
        }
        rows += receipts.map { question in
            WaitingDecision(source: .question(question),
                createdAt: Date(timeIntervalSince1970: TimeInterval(question.createdAt)),
                deadline: Date(timeIntervalSince1970: TimeInterval(question.expiresAt)), vault: question.vaultLine)
        }
        let timeout = TimeInterval(session?.approvalTimeout ?? SessionModel.defaultApprovalTimeout)
        rows += heldRuns.values.map { run in
            // The same identity as before the answer, so the card stays where it was.
            WaitingDecision(source: .run(run), createdAt: heldRunDates[run.id],
                deadline: heldRunDates[run.id]?.addingTimeInterval(timeout),
                pairedDeviceID: session?.requestSourceID)
        }
        return rows
    }

    private var accessRows: [AccessRequest] {
        let live = (session?.accessRequests ?? []).filter { heldAccess[$0.id] == nil }
        return (live + Array(heldAccess.values)).sorted { $0.id < $1.id }
    }

    @ViewBuilder
    private var emptyWaiting: some View {
        switch questions?.phase {
        case .loading where session?.runs.isEmpty ?? true:
            ProgressView("Loading requests…").frame(maxWidth: .infinity).padding(.vertical, 24)
        case .locked:
            ContentUnavailableView("The vault is locked", systemImage: "lock",
                description: Text("Unlock to view its requests."))
        case .failed(let message):
            ContentUnavailableView {
                Label("Couldn’t refresh", systemImage: "exclamationmark.triangle")
            } description: { Text(message) } actions: {
                Button("Retry") { Task { await questions?.refresh(manual: true) } }
                    .buttonStyle(RequestsLinkButtonStyle())
            }
        case .off where session == nil && (questions?.lockedVaults.isEmpty ?? true):
            ContentUnavailableView {
                Label("No Mac connected", systemImage: "desktopcomputer")
            } description: { Text("Connect this iPhone to get requests away from your Mac.") } actions: {
                Button("Connect this iPhone") { connect() }.buttonStyle(RequestsLinkButtonStyle())
            }
        default:
            if filter.showsWaiting, filter.search.isEmpty { nothingWaits("No requests waiting") }
        }
    }

    /// One row while notifications are off and a vault sends its requests here: the way to turn
    /// them on stays on Requests, not only in Settings (review IOS-03).
    @ViewBuilder
    private var notificationsOffRow: some View {
        if let questions, root?.isDemo != true, questions.phase == .ready || questions.phase == .locked {
            if !questions.notificationsOn {
                notificationsOffCard(action: "Turn On") {
                    Task { await questions.setNotifications(true) }
                }
            } else if questions.notificationStatus == .denied {
                notificationsOffCard(action: "Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
            }
        }
    }

    private func notificationsOffCard(action: String, perform: @escaping () -> Void) -> some View {
        R9Card {
            Button(action: perform) {
                HStack(spacing: 12) {
                    Image(systemName: "bell.slash").foregroundStyle(R9.mut).frame(minWidth: 24)
                    Text("Notifications are off").foregroundStyle(R9.fg)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text(action).fontWeight(.medium).foregroundStyle(R9.link)
                }
                .font(.callout)
                .multilineTextAlignment(.leading)
                .padding(.horizontal, R9.inset)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
                .contentShape(.rect)
            }
            .buttonStyle(RequestsRowButtonStyle())
            .accessibilityIdentifier("requests.notificationsOff")
        }
    }

    /// The history part has the rows of the vaults that are off, unless a filter leaves them out.
    private var showsOffRows: Bool { active.showsHistory && active.vaultID == nil }

    @ViewBuilder
    private var notices: some View {
        if let questions {
            if let notice = questions.notice { DecisionNote(text: notice) }
            if let pending = questions.notificationsPendingText { DecisionNote(text: pending) }
            // ADR 0028 stage 1: one quiet line for each vault whose requests do not come through
            // the relay. Runs and access requests of the Mac on Wi-Fi still show above.
            // A vault whose history row says that its requests are off has the line there.
            let off = Set(questions.historyVaults.filter { questions.historyAvailability($0) == .off }.map(\.vaultName))
            ForEach(questions.wifiOnlyVaultNames.filter { !showsOffRows || !off.contains($0) }, id: \.self) { name in
                DecisionNote(text: questions.wifiOnlyLine(vault: name))
                    .accessibilityIdentifier("requests.wifiOnly")
            }
            ForEach(unavailableVaults) { vault in
                let history = questions.historyVaults.first { $0.vaultID == vault.vaultID }?.error
                RequestsStatusCard(
                    symbol: "exclamationmark.triangle", title: "\(vault.vaultName) is unavailable",
                    text: [vault.error, history.map(RequestsHistorySection.message)]
                        .compactMap { $0 }.joined(separator: "\n")
                ) {
                    Button("Retry") { Task { await questions.refresh(manual: true) } }
                        .buttonStyle(RequestsLinkButtonStyle())
                        .accessibilityLabel("Retry \(vault.vaultName) requests")
                }
            }
            // Plan S2–S3 unit N6: a node that does not answer, on Tailscale or through Apassy Connect,
            // is one quiet footer line, never a card.
            if let line = questions.unreachableLine {
                DecisionNote(text: line).accessibilityIdentifier("requests.tailscaleOff")
            }
            if questions.phase == .ready {
                ForEach(questions.contexts.filter { $0.error == nil && $0.status.enabled && !$0.status.hasKey }) { vault in
                    DecisionNote(
                        text: questions.namesVaults
                            ? "\(vault.vaultName) has no question key yet. Sync it with your Mac to read its questions."
                            : "This vault has no question key yet. Sync it with your Mac to read its questions.")
                }
            }
        }
    }

    // MARK: Toolbar

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        if let onSettings {
            ToolbarItem(placement: .topBarLeading) { SettingsButton(action: onSettings) }
        }
        RefreshToolbarItem(isRefreshing: refresher.isRefreshing) { Task { await refresh() } }
        ToolbarSpacer(.fixed, placement: .topBarTrailing)
        ToolbarItem(placement: .topBarTrailing) {
            RequestsOptionsMenu(
                model: questions, filter: $filter, scopes: scopes,
                active: filters.map(\.name) + (active.search.isEmpty ? [] : ["“\(active.search)”"]),
                macName: session?.macName,
                search: { showsSearch = true }, connect: { connect() }, showMac: { showsMac = true },
                clear: { clearVault = $0 })
        }
    }
}

/// A vault whose questions are not open now and whose passphrase is not stored behind Face ID (or
/// did not open it): one row with Unlock, which shows the passphrase sheet.
private struct LockedVaultRow: View {
    let locked: LockedVault
    let opening: Bool
    let unlock: () -> Void

    var body: some View {
        RequestsStatusCard(symbol: "lock", title: locked.text) {
            if opening {
                ProgressView()
                    .accessibilityLabel("Opening \(locked.name)")
            } else {
                Button("Unlock", action: unlock)
                    .buttonStyle(RequestsLinkButtonStyle())
                    .accessibilityLabel("Unlock \(locked.name)")
            }
        }
    }
}

/// The locked vaults whose passphrase is stored behind Face ID: one row, and one Face ID opens the
/// questions of them all. Face ID never asks by itself after a return to the app.
private struct FaceIDLockedRow: View {
    let vaults: [LockedVault]
    let opening: Bool
    let unlock: () -> Void

    var body: some View {
        RequestsStatusCard(symbol: "faceid", title: LockedVault.faceIDText(vaults)) {
            if opening {
                ProgressView()
                    .accessibilityLabel("Opening the locked vaults")
            } else {
                Button("Unlock", action: unlock)
                    .buttonStyle(RequestsLinkButtonStyle())
                    .accessibilityLabel("Unlock with Face ID")
            }
        }
    }
}

/// The passphrase of a locked vault, to read its questions. The core opens the vault, reads what
/// the questions need, and closes it again: the vault on screen does not change. The field is
/// cleared when the app leaves the screen and when the sheet closes.
struct QuestionsUnlockSheet: View {
    let model: QuestionsModel
    let locked: LockedVault
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var message: String?
    @FocusState private var focused: Bool

    private var working: Bool { model.opening.contains(locked.id) }

    var body: some View {
        NavigationStack {
            R9Form {
                Section {
                    SecureField("Passphrase", text: $passphrase)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.go)
                        .focused($focused)
                        .onSubmit(unlock)
                        .disabled(working)
                } header: {
                    R9SectionHeader("Passphrase of “\(locked.name)”")
                } footer: {
                    if let message {
                        Text(message).foregroundStyle(R9.bad)
                    } else {
                        Text("Apassy opens the questions of “\(locked.name)” only. The vault on screen stays as it is.")
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .r9SurfaceBackground()
            .navigationTitle("Unlock “\(locked.name)”")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        passphrase = ""
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if working {
                        ProgressView()
                    } else {
                        Button("Unlock", action: unlock)
                            .disabled(passphrase.isEmpty)
                    }
                }
            }
        }
        .r9Sheet()
        .presentationDetents([.medium])
        .onAppear { focused = true }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { passphrase = "" }
        }
        .onDisappear { passphrase = "" }
    }

    private func unlock() {
        let typed = passphrase
        guard !typed.isEmpty else { return }
        passphrase = ""
        message = nil
        Task { message = await model.unlockQuestions(locked, passphrase: typed) }
    }
}

#if DEBUG
    #Preview {
        let service = PreviewVaultService()
        let model = QuestionsModel(
            service: service, signers: TeamAnswerSigners(), push: nil, deviceName: "Test iPhone")
        DecisionsView(questions: model, companion: AppModel())
            .task {
                await service.setQuestions(enabled: true, questions: DecisionsPreview.questions())
                await model.refresh()
            }
    }
#endif
