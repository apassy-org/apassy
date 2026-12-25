import ApassyVaultKit
import SwiftUI

/// The Agents tab, and Agent Access in Settings, on the relay feed (contract relay-feed-v1): the
/// report that each Mac publishes for each unlocked vault. A Mac opens its decisions and its agents
/// (`MacReportView`). Read only, except the removal of an exception in an agent's page.
///
/// While no Mac publishes its agents to this iPhone, the page shows no list and no invented data:
/// it says where the agents are, by the state of this iPhone (`AgentsReach`), with the one action
/// that helps now.
///
/// With `embedded`, the caller owns the `NavigationStack` and the long poll (`AgentsModel.watch`), as
/// Settings does. Without it, this view owns both. The Agents tab passes `showsTitle: false`: its
/// tab already names the screen. The title then stays for the back button and VoiceOver.
struct AgentsView: View {
    let model: AgentsModel?
    let questions: QuestionsModel?
    let companion: AppModel
    var embedded = false
    var close: (() -> Void)?
    var showsTitle = true
    @Environment(RootModel.self) private var root: RootModel?
    @Environment(VaultUI.self) private var ui: VaultUI?
    @Environment(\.scenePhase) private var scenePhase
    @State private var showsConnect = false
    @State private var path: [String] = []

    var body: some View {
        Group {
            if embedded {
                page
                    .navigationDestination(item: seededAgent) { id in
                        if let model { AgentDetailView(model: model, id: id) }
                    }
            } else {
                NavigationStack {
                    page.navigationDestination(item: seededAgent) { id in
                        if let model { AgentDetailView(model: model, id: id) }
                    }
                }
            }
        }
        // Here, not on the tabs: the feeds are followed only while Agents shows (contract 5.12).
        .task(id: CoverPolicy.polls(in: AppPhase(scenePhase))) {
            if !embedded, CoverPolicy.polls(in: AppPhase(scenePhase)), let model { await model.watch() }
        }
        // The same sheet as "Connect this iPhone" in Decisions.
        .sheet(
            isPresented: $showsConnect,
            onDismiss: {
                let opensRequests: Bool
                if let root {
                    opensRequests = root.connectSheetDismissed()
                } else {
                    opensRequests = questions?.attach == .attached
                    questions?.dismissAttach()
                }
                if opensRequests {
                    ui?.tab = .decisions
                    close?()
                }
            }
        ) {
            if let questions { ConnectQuestionsView(model: questions) }
        }
        #if DEBUG && targetEnvironment(simulator)
            .agentsPreviewSeed(model, path: $path)
        #endif
    }

    private var page: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
            .navigationTitle(showsTitle ? "Agent Access" : "Agents")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(removing: showsTitle ? nil : .title)
            .toolbar {
                if !embedded, let ui {
                    ToolbarItem(placement: .topBarLeading) { SettingsButton { ui.sheet = .settings } }
                }
                if let model, model.screen == .list { ReportRefreshItem(model: model) }
            }
    }

    // Simulator routes use the same Settings destination as a user tap.
    private var seededAgent: Binding<String?> {
        Binding(get: { path.first }, set: { path = $0.map { [$0] } ?? [] })
    }

    @ViewBuilder
    private var content: some View {
        switch model?.screen ?? .reach {
        case .loading:
            ProgressView()
        case .reach:
            reach
        case .failed(let message):
            ContentUnavailableView {
                Label("Apassy cannot read the agents", systemImage: "exclamationmark.triangle")
            } description: {
                Text(message)
            } actions: {
                Button("Try Again") { Task { await model?.refresh() } }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        case .list:
            if let model { MacReportList(model: model) }
        }
    }

    /// No Mac publishes its agents here: where they are, and the one action that helps now.
    private var reach: some View {
        let reach = AgentsReach(questions: questions, companion: companion)
        return ContentUnavailableView {
            Label(reach.title, systemImage: "laptopcomputer")
        } description: {
            Text(reach.message)
            // No Mac is listed: perhaps only because this iPhone could not look.
            ForEach(model?.reports.filter { $0.problem != nil } ?? []) { vault in
                Text(verbatim: "\(vault.vaultName): \(vault.problem ?? "")")
            }
        } actions: {
            switch reach.action {
            case .connect:
                Button("Connect this iPhone") {
                    if root?.isDemo == true { root?.showNotAvailableInDemo() } else { showsConnect = true }
                }
                .buttonStyle(R9PrimaryButtonStyle())
            case .openDecisions:
                Button("Open Requests") {
                    ui?.tab = .decisions
                    close?()
                }
                .buttonStyle(R9SecondaryButtonStyle())
            case nil:
                EmptyView()
            }
        }
    }
}

/// The Macs by vault, each with the time of its report. The numbers of two Macs, or of two vaults,
/// are never added: each report is of its own time.
private struct MacReportList: View {
    let model: AgentsModel

    var body: some View {
        // Each minute: "today" and the 24 hours of a report pass while the list shows.
        TimelineView(.periodic(from: .now, by: 60)) { context in
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    if let notice = model.notice { ReportBanner(text: notice) }
                    ForEach(model.reports) { vault in
                        section(vault, now: context.date)
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        Text(verbatim: AgentsText.snapshotNote)
                        Text(
                            "Agents see the names of credentials, never the values. The bouncer on each Mac decides each use."
                        )
                    }
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(R9.inset)
            }
            .refreshable { await model.refresh() }
        }
    }

    private func section(_ vault: AgentVaultReports, now: Date) -> some View {
        let current = vault.macs.contains {
            guard $0.mac.week != nil, case .current = AgentReportState($0.mac, now: now) else { return false }
            return true
        }
        return VStack(alignment: .leading, spacing: 8) {
            if let problem = vault.problem { ReportBanner(text: problem) }
            ReportSection(vault.vaultName, detail: current ? "Last 7 days" : nil) {
                ForEach(vault.macs) { section in
                    NavigationLink {
                        MacReportView(model: model, id: section.id)
                    } label: {
                        MacReportRow(section: section, now: now)
                    }
                    .buttonStyle(ReportRowButtonStyle())
                }
                if vault.macs.isEmpty {
                    Text("No report from a Mac on this iPhone")
                        .foregroundStyle(R9.mut)
                        .reportRow()
                }
            }
        }
    }
}

/// A Mac in the list: its name, when it made its report, and the counts of a current one. The counts
/// of an old report are on its page only, with their dates.
private struct MacReportRow: View {
    let section: AgentSection
    let now: Date

    var body: some View {
        let mac = section.mac
        let state = AgentReportState(mac, now: now)
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        name
                        Spacer(minLength: 0)
                        if state.isOutdated { outdated }
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        name
                        if state.isOutdated { outdated }
                    }
                }
                ReportDate(mac: mac, now: now)
                if let problem = mac.problem {
                    Label(problem, systemImage: "exclamationmark.triangle")
                        .font(.subheadline)
                        .foregroundStyle(R9.warn)
                }
                if state != .missing, !state.isOutdated { counts(mac) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            ReportChevron()
        }
        .multilineTextAlignment(.leading)
        .reportRow()
    }

    private var name: some View {
        Label(section.macLabel, systemImage: "desktopcomputer")
            .font(.body.weight(.semibold))
            .foregroundStyle(R9.fg)
    }

    private var outdated: some View {
        Label("Outdated", systemImage: "clock")
            .font(.subheadline)
            .foregroundStyle(R9.warn)
    }

    private func counts(_ mac: FeedMac) -> some View {
        var parts: [String] = []
        if let week = mac.week { parts = ["\(week.automatic) automatic", "\(week.byYou) by you"] }
        parts.append(AgentsText.agents(mac))
        return VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: parts.joined(separator: " · "))
            // Of another base than the counts above: runs only, also those that were not allowed.
            if let totals = mac.week?.runTotals {
                Text(verbatim: "\(AgentsText.runs(totals.runs)) · \(totals.asked) asked you")
                    .foregroundStyle(R9.mut)
            }
        }
        .font(.subheadline)
        .monospacedDigit()
        .foregroundStyle(R9.fg)
        .fixedSize(horizontal: false, vertical: true)
    }
}

extension AgentsReach {
    /// The state of this iPhone: the questions through the relay, and the Mac paired on Wi-Fi.
    @MainActor
    init(questions: QuestionsModel?, companion: AppModel?) {
        var wifiMac: String?
        if case .paired(let session) = companion?.phase { wifiMac = session.macName }
        self.init(questions: questions?.phase, removed: questions?.status.removed ?? false, wifiMac: wifiMac)
    }
}

/// A part of the Mac's vault that does not reach this iPhone: where it lives (`AgentsReach.note`),
/// and the one action that helps now.
struct MacPlaceRow: View {
    let note: String
    var action: AgentsReach.Action?
    var perform: (AgentsReach.Action) -> Void = { _ in }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(note, systemImage: "laptopcomputer")
                .font(.subheadline)
                .foregroundStyle(R9.mut)
            if let action {
                Button(action.title) { perform(action) }
                    .buttonStyle(R9SmallButtonStyle())
            }
        }
        .padding(.vertical, 2)
    }
}

#if DEBUG
    #Preview("No feed") {
        AgentsView(model: nil, questions: nil, companion: AppModel())
    }
#endif
