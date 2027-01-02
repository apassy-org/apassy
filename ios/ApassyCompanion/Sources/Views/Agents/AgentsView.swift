import ApassyVaultKit
import SwiftUI

/// The Agents tab, and Agent Access in Settings, on the relay feed (contract relay-feed-v1): the
/// report that each Mac publishes for each unlocked vault. The agents of each Mac come first, and its
/// numbers are one tap away (`MacReportView`). Read only, except the removal of a rule in an agent's
/// page.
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

/// The agents by vault and Mac, each Mac with the time of its report. The numbers of two Macs, or of
/// two vaults, are never added: each report is of its own time.
private struct MacReportList: View {
    let model: AgentsModel

    var body: some View {
        // Each minute: "today" and the 24 hours of a report pass while the list shows.
        TimelineView(.periodic(from: .now, by: 60)) { context in
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    if let notice = model.notice { ReportBanner(text: notice) }
                    ForEach(model.reports) { vault in
                        self.vault(vault, now: context.date)
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        Text(verbatim: AgentsText.snapshotNote)
                        Text("Agents see the names of credentials, never the values. Apassy on each Mac decides each use.")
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

    private func vault(_ vault: AgentVaultReports, now: Date) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if let problem = vault.problem { ReportBanner(text: problem) }
            R9SectionHeader(vault.vaultName)
            ForEach(vault.macs) { section in
                mac(section, now: now)
            }
            if vault.macs.isEmpty {
                ReportCard {
                    Text("No report from a Mac on this iPhone")
                        .foregroundStyle(R9.mut)
                        .reportRow()
                }
            }
        }
    }

    private func mac(_ section: AgentSection, now: Date) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            MacHeader(section: section, now: now)
            ReportCard {
                ForEach(section.agents) { entry in
                    NavigationLink {
                        AgentDetailView(model: model, id: entry.id)
                    } label: {
                        AgentRow(entry: entry, showsActivity: false)
                    }
                    .buttonStyle(ReportRowButtonStyle())
                    .accessibilityLabel(AgentsText.rowLabel(entry, now: now))
                }
                if section.agents.isEmpty, AgentReportState(section.mac, now: now) != .missing {
                    Text(verbatim: "This report lists no agents.")
                        .foregroundStyle(R9.mut)
                        .reportRow()
                }
                NavigationLink {
                    MacReportView(model: model, id: section.id)
                } label: {
                    MacReportRow(section: section, now: now)
                }
                .buttonStyle(ReportRowButtonStyle())
                .accessibilityLabel(AgentsText.reportLabel(section, now: now))
            }
        }
    }
}

/// The Mac above its agents: its name, and when it made its report.
private struct MacHeader: View {
    let section: AgentSection
    let now: Date

    var body: some View {
        let mac = section.mac
        let outdated = AgentReportState(mac, now: now).isOutdated
        VStack(alignment: .leading, spacing: 2) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    name
                    Spacer(minLength: 0)
                    if outdated { mark }
                }
                VStack(alignment: .leading, spacing: 2) {
                    name
                    if outdated { mark }
                }
            }
            ReportDate(mac: mac, now: now)
            if let problem = mac.problem {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .font(.subheadline)
                    .foregroundStyle(R9.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    private var name: some View {
        Label(section.macLabel, systemImage: "desktopcomputer")
            .font(.body.weight(.semibold))
            .foregroundStyle(R9.fg)
    }

    private var mark: some View {
        Label("Outdated", systemImage: "clock")
            .font(.subheadline)
            .foregroundStyle(R9.warn)
    }
}

/// The way to the whole report of a Mac, with the counts of a current one.
private struct MacReportRow: View {
    let section: AgentSection
    let now: Date

    var body: some View {
        let counts = AgentsText.reportCounts(section.mac, now: now)
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(counts.isEmpty ? "Mac report" : "Mac report · Last 7 days")
                    .foregroundStyle(R9.fg)
                ForEach(counts, id: \.self) { line in
                    Text(verbatim: line)
                        .font(.subheadline)
                        .monospacedDigit()
                        .foregroundStyle(R9.mut)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            ReportChevron()
        }
        .multilineTextAlignment(.leading)
        .reportRow()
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
