import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI
import UIKit

/// Source-qualified navigation in Requests.
enum DecisionRoute: Hashable {
    case access(String, history: Bool)
    /// A credential request of an agent (ADR 0049), by its request identity.
    case credential(String)
    /// A question through the relay, by its vault-qualified request identity.
    case question(String)
    case history(String)
    /// A run of the Mac on this Wi-Fi, as the owner opened it: the detail keeps that version.
    case run(sourceID: String, run: PendingRun)

    func hash(into hasher: inout Hasher) {
        switch self {
        case .access(let identity, let history): hasher.combine("access-\(identity)-\(history)")
        case .credential(let identity): hasher.combine("credential-\(identity)")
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

/// Native Waiting / History destinations share the existing Requests navigation and pairing flows.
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
    @State private var destination = Destination.waiting
    @State private var historyQuery = ""
    @State private var historyFilter = RequestHistoryPresentation.Filter.all
    /// The vault that Waiting and History are narrowed to; nil shows all.
    @State private var scopeID: String?
    @State private var heldRuns: [String: PendingRun] = [:]
    @State private var heldAccess: [String: AccessRequest] = [:]
    @State private var heldRunDates: [String: Date] = [:]
    @State private var runReceipts: [String: RequestsLocalReceipt] = [:]
    @State private var accessReceipts: [String: RequestsLocalReceipt] = [:]

    private enum Destination: String, CaseIterable, Identifiable {
        case waiting = "Waiting", history = "History"
        var id: Self { self }
    }

    private var session: SessionModel? {
        if case .paired(let session) = companion.phase { return session }
        return nil
    }

    /// The vaults that a filter can name: those of Waiting, then those that only History knows.
    private var scopes: [RequestsVaultScope] {
        guard let questions else { return [] }
        return RequestsVaultScope.options(
            questions.contexts.map { (id: $0.vaultID, name: $0.vaultName) }
                + questions.historyVaults.map { (id: $0.vaultID, name: $0.vaultName) })
    }

    /// The chosen vault while it is still in the list, so a vault that left never hides requests.
    private var scope: RequestsVaultScope? {
        let scopes = self.scopes
        return scopes.count > 1 ? scopes.first { $0.id == scopeID } : nil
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

    private var requestsListVisible: Bool {
        scenePhase == .active && destination == .waiting && path.isEmpty && !showsConnect && !showsMac && !localSheetPresented
            && questions?.unlockPrompt == nil && session?.actionError == nil
    }

    var body: some View {
        NavigationStack(path: $path) {
            VStack(spacing: 0) {
                Picker("Requests view", selection: $destination) {
                    ForEach(Destination.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("requests.destination")
                .padding(.horizontal)
                .padding(.vertical, 8)
                if destination == .waiting {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        list(now: context.date)
                    }
                } else if let questions {
                    RequestsHistoryView(
                        model: questions, query: $historyQuery, filter: $historyFilter, scopes: scopes,
                        scopeID: Binding(get: { scope?.id }, set: { scopeID = $0 }))
                } else {
                    RequestsList {
                        ContentUnavailableView("History unavailable", systemImage: "lock")
                            .padding(.vertical, 48)
                    }
                }
            }
            .r9SurfaceBackground()
            // The tab says "Requests"; the bar does not say it again.
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
            .navigationDestination(for: DecisionRoute.self) { route in
                switch route {
                case .access(let identity, let history):
                    if let questions { AccessRequestDetailView(model: questions.access, identity: identity, history: history).id(identity) }
                case .credential(let identity):
                    if let questions { CredentialRequestDetailView(model: questions.credentials, identity: identity).id(identity) }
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
        .onDisappear { questions?.setRequestsVisible(false) }
        .onChange(of: isPresented, initial: true) { _, presented in
            questions?.setRequestsPresented(presented)
        }
        .onChange(of: requestsListVisible) { _, visible in questions?.setRequestsVisible(visible) }
        // A generic push identifies no request. Return to the list and refresh it; picking a
        // newer request could make an old alert appear to authorize something unrelated.
        .onChange(of: questions?.focusRequests ?? 0, initial: true) { _, requests in
            guard requests > 0, let questions else { return }
            path = []
            destination = .waiting
            // The alert can be about any vault.
            scopeID = nil
            Task { _ = await questions.takeFocus(stillFree: { true }) }
        }
        .onChange(of: questions?.phase) { _, phase in
            if phase == .locked {
                historyQuery = ""
                scopeID = nil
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

    /// `-ApassyOpen access:<request id>`: the detail of that access request, once Requests has read
    /// it (waiting first, then History).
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

    private func list(now: Date) -> some View {
        let all = queue(now: now)
        let shown = all.filter { scope == nil || $0.vaultID == scope?.id }
        let hidden = all.count - shown.count
        // A node that does not answer is no unavailable vault: one quiet line says it (`notices`).
        let hasUnavailableVaults = questions.map { model in
            model.contexts.contains { $0.error != nil && !model.isUnreachableNode($0) }
        } ?? false
        return RequestsList {
            notificationsOffRow
            if let scope {
                RequestsFilterStrip(filters: [.init(name: scope.name) { scopeID = nil }])
            }
            if all.isEmpty && (questions?.lockedVaults.isEmpty ?? true) && !hasUnavailableVaults {
                emptyWaiting.padding(.vertical, 48)
            } else if shown.isEmpty, let scope {
                ContentUnavailableView("No requests waiting in \(scope.name)", systemImage: "checkmark.circle")
                    .padding(.vertical, 24)
            }
            ForEach(shown) { entry in card(entry, now: now) }
            // A filter changes what shows, never what waits: an agent is blocked until the answer.
            if hidden > 0 {
                RequestsStatusCard(
                    symbol: "line.3.horizontal.decrease",
                    title: hidden == 1 ? "1 more request outside this filter" : "\(hidden) more requests outside this filter"
                ) {
                    Button("Show All") { scopeID = nil }.buttonStyle(RequestsLinkButtonStyle())
                }
                .accessibilityIdentifier("requests.hiddenByFilter")
            }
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
            // ADR 0028 stage 1: the state of the Mac on Wi-Fi shows only in Settings › Devices.
            if let questions, let error = questions.refreshError, !all.isEmpty, questions.unreachableNodes.isEmpty {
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
        }
        .refreshable {
            await questions?.refresh(manual: true)
            await session?.refresh()
        }
    }

    // MARK: The queue

    /// One request that waits, from any source, for one list.
    private struct QueueEntry: Identifiable {
        enum Source {
            case decision(WaitingDecision)
            case access(RelayAccessRequest)
            case credential(RelayCredentialRequest)
            /// An access request of the Mac on Wi-Fi.
            case wifiAccess(AccessRequest)
        }

        let id: String
        let source: Source
        /// The vault on this iPhone; nil for a request of the Mac on Wi-Fi, which names none.
        let vaultID: String?
        let deadline: Date?
        /// It ended, or this iPhone answered it on its page: after everything that waits.
        var ended = false
    }

    /// Everything that waits, the shortest time first. A request that the Mac gave no time goes
    /// after the others, and one that ended goes last. A card that this iPhone answered in the
    /// queue keeps its place until Done.
    private func queue(now: Date) -> [QueueEntry] {
        var rows = waitingRows(now: now).map { decision in
            var vaultID: String?
            if case .question(let question) = decision.source { vaultID = question.vaultID }
            return QueueEntry(
                id: "decision:\(decision.id)", source: .decision(decision), vaultID: vaultID,
                deadline: decision.deadline)
        }
        rows += (questions?.access.requests ?? []).map { request in
            let deadline = Date(timeIntervalSince1970: TimeInterval(request.card.expires_at))
            return QueueEntry(
                id: "access:\(request.id)", source: .access(request), vaultID: request.vault_id, deadline: deadline,
                ended: request.receipt != nil || request.state != "open" || deadline <= now)
        }
        rows += (questions?.credentials.requests ?? []).map { request in
            let deadline = Date(timeIntervalSince1970: TimeInterval(request.card.expires_at))
            return QueueEntry(
                id: "credential:\(request.id)", source: .credential(request), vaultID: request.vault_id,
                deadline: deadline, ended: request.receipt != nil || request.state != "open" || deadline <= now)
        }
        rows += accessRows.map { request in
            QueueEntry(id: "wifi:\(request.id)", source: .wifiAccess(request), vaultID: nil, deadline: nil)
        }
        // The Mac reports the time of a run in whole seconds at each poll, so its deadline moves by
        // a second. Steps of five seconds keep two cards from changing places under a finger.
        let step = { (entry: QueueEntry) -> Double in
            entry.deadline.map { ($0.timeIntervalSince1970 / 5).rounded() } ?? .infinity
        }
        return rows.sorted {
            if $0.ended != $1.ended { return !$0.ended }
            let lhs = step($0)
            let rhs = step($1)
            return lhs == rhs ? $0.id < $1.id : lhs < rhs
        }
    }

    @ViewBuilder
    private func card(_ entry: QueueEntry, now: Date) -> some View {
        switch entry.source {
        case .decision(let decision): decisionCard(decision, now: now)
        case .access(let request): accessCard(request, ended: entry.ended)
        case .credential(let request): credentialCard(request, ended: entry.ended, now: now)
        case .wifiAccess(let request): wifiAccessCard(request)
        }
    }

    @ViewBuilder
    private func decisionCard(_ decision: WaitingDecision, now: Date) -> some View {
        switch decision.source {
        case .question(let question):
            if let questions {
                if let connect = question.connect {
                    ConnectRequestRow(model: questions, question: question, connect: connect, now: now)
                } else {
                    RequestsWaitingRow(model: questions, question: question, now: now)
                }
            }
        case .run(let run):
            if let session {
                let receiptKey = "\(session.requestSourceID):run:\(run.id):\(run.digest)"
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
                    DecisionSubtitle(
                        detail: "Access · \(c.action.map { AccessText.escaped($0).capitalized } ?? "Action not reported")",
                        environment: AccessText.escaped(c.item.environment).capitalized)
                        .font(.subheadline.weight(.medium))
                    if !c.reason.isEmpty {
                        Text(verbatim: "The agent says: \(AccessText.escaped(c.reason))")
                            .font(.body).foregroundStyle(R9.fg).lineLimit(4)
                    }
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
                            .font(.body).foregroundStyle(R9.fg).lineLimit(4)
                    }
                    if let status = questions?.credentials.statusText(request, at: now) {
                        Text(verbatim: status).font(.subheadline).foregroundStyle(R9.fg)
                    }
                }
            }
            .accessibilityIdentifier("credential.request.\(c.request_id)")
        }
    }

    @ViewBuilder
    private func wifiAccessCard(_ request: AccessRequest) -> some View {
        if let session {
            let receiptKey = "\(session.requestSourceID):access:\(request.id)"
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
        var rows = Decisions.waiting(
            questions: (questions?.questions ?? []).filter { !receiptIDs.contains($0.requestIdentity) },
            session: session, namesVaults: questions?.namesVaults ?? false, now: now)
        rows.removeAll { decision in
            if case .run(let run) = decision.source { return heldRuns[run.id] != nil }
            return false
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
            ProgressView("Loading requests…").frame(maxWidth: .infinity)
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
                Label("Connect a Mac", systemImage: "desktopcomputer")
            } description: { Text("Approve requests on this iPhone.") } actions: {
                Button("Connect this iPhone") { connect() }.buttonStyle(RequestsLinkButtonStyle())
            }
        default:
            ContentUnavailableView {
                Label("No requests waiting", systemImage: "checkmark.circle")
            } actions: {
                Button("View History") { destination = .history }.buttonStyle(RequestsLinkButtonStyle())
            }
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

    @ViewBuilder
    private var notices: some View {
        if let questions {
            if let notice = questions.notice { DecisionNote(text: notice) }
            if let pending = questions.notificationsPendingText { DecisionNote(text: pending) }
            // ADR 0028 stage 1: one quiet line for each vault whose requests do not come through
            // the relay. Runs and access requests of the Mac on Wi-Fi still show above.
            ForEach(questions.wifiOnlyVaultNames, id: \.self) { name in
                DecisionNote(text: Decisions.wifiOnlyLine(vault: name))
                    .accessibilityIdentifier("requests.wifiOnly")
            }
            ForEach(questions.contexts.filter { $0.error != nil && !questions.isUnreachableNode($0) }) { vault in
                RequestsStatusCard(
                    symbol: "exclamationmark.triangle", title: "\(vault.vaultName) is unavailable", text: vault.error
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
            ToolbarItem(placement: .topBarLeading) {
                Button(action: onSettings) {
                    Label("Settings", systemImage: "gearshape")
                }
                .tint(R9.fg)
            }
        }
        // The Mac makes no new Wi-Fi pairing codes (ADR 0028): "Mac on Wi-Fi" shows only while one
        // is paired, and the menu only when it has an item. Two vaults or more add the filter.
        if destination == .waiting, questions?.canConnect == true || session != nil || scopes.count > 1 {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    if let questions, questions.canConnect {
                        Button("Connect this iPhone", systemImage: "qrcode.viewfinder") { connect() }
                    }
                    if let session {
                        Button("\(session.macName) on Wi-Fi", systemImage: "wifi") { showsMac = true }
                    }
                    RequestsScopePicker(scopes: scopes, scopeID: Binding(get: { scope?.id }, set: { scopeID = $0 }))
                } label: {
                    Label("Request options", systemImage: scope == nil ? "ellipsis" : "line.3.horizontal.decrease")
                }
                .tint(R9.fg)
                .accessibilityValue(scope.map { "Only \($0.name)" } ?? "")
            }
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
