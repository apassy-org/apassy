import ApassyVaultKit
import SwiftUI

/// One agent as its Mac reports it: what it can use (names, never values), its rules, each with the
/// action that removes it when this iPhone can send that, its recent uses, its runs and uses in the
/// 7 days of the report, its projects, and the note of the owner (read only). A report of more than
/// 24 hours says so and takes no action.
struct AgentDetailView: View {
    let model: AgentsModel
    /// `AgentEntry.id`.
    let id: String
    /// The exception and the list as the tap saw them: the alert shows only these, and the removal
    /// is of this list (its feed `seq` and names), whatever feed lands while the alert is up.
    @State private var confirming: Confirmation?
    @Environment(\.dynamicTypeSize) private var typeSize

    struct Confirmation: Equatable {
        let exception: FeedException
        let entry: AgentEntry
    }

    var body: some View {
        screen
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
    }

    @ViewBuilder
    private var screen: some View {
        if let entry = model.entry(id) {
            TimelineView(.periodic(from: .now, by: 60)) { context in
                page(entry, now: context.date)
            }
            .navigationTitle(entry.agent.name)
            .navigationBarTitleDisplayMode(.inline)
            .alert(
                confirming.map {
                    AgentsText.confirmTitle($0.exception, agent: $0.entry.agent.name, mac: $0.entry.mac.name)
                } ?? "",
                isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
                presenting: confirming
            ) { shown in
                Button(AgentsText.action(shown.exception.kind), role: .destructive) {
                    Task { await model.remove(shown.exception, in: shown.entry) }
                }
                Button("Cancel", role: .cancel) {}
            } message: { shown in
                Text(
                    AgentsText.confirmMessage(shown.exception, agent: shown.entry.agent, mac: shown.entry.mac.name)
                )
            }
            #if DEBUG && targetEnvironment(simulator)
                .agentsConfirmSeed(entry) { confirming = Confirmation(exception: $0, entry: entry) }
                .agentsUnverifiedSettleSeed(model, entry: entry)
            #endif
        } else {
            ContentUnavailableView(
                "This agent is not listed now", systemImage: "cpu",
                description: Text("Its Mac does not report it any more. Pull to refresh the list of agents."))
        }
    }

    private func page(_ entry: AgentEntry, now: Date) -> some View {
        let agent = entry.agent
        let state = AgentReportState(entry.mac, now: now)
        return ScrollViewReader { reader in
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    header(entry, now: now)
                    if let notice = model.notice { ReportBanner(text: notice) }
                    if state.isOutdated {
                        ReportBanner(
                            title: "Report over 24 hours old", text: AgentsText.staleNote(entry.mac),
                            symbol: "clock.badge.exclamationmark")
                    }
                    sees(entry)
                    exceptions(entry)
                    if !agent.recent.isEmpty { recent(entry, now: now) }
                    runs(agent, state: state, now: now)
                    week(agent, state: state, now: now)
                    if !agent.projects.isEmpty { projects(agent) }
                    if !agent.note.isEmpty {
                        ReportSection("Your note to Apassy", footer: "Change it in Agents on \(entry.macLabel).") {
                            Text(verbatim: agent.note)
                                .foregroundStyle(R9.fg)
                                .reportRow()
                        }
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text(verbatim: AgentsText.from(entry.mac, now: now))
                        if let text = AgentsText.shortened(entry) { Text(verbatim: text) }
                    }
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                }
                .padding(R9.inset)
            }
            .refreshable { await model.refresh() }
            #if DEBUG && targetEnvironment(simulator)
                .agentsScrollSeed { reader.scrollTo($0, anchor: .top) }
            #endif
        }
    }

    // MARK: Sections

    /// Where the agent runs and when that was reported. The navigation bar has the name.
    private func header(_ entry: AgentEntry, now: Date) -> some View {
        let agent = entry.agent
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                AgentAvatar(agent: agent.name)
                    .saturation(agent.revoked ? 0 : 1)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: "On \(entry.macLabel) · \(entry.vaultName)")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(R9.fg)
                    if agent.place == "remote" {
                        Text("Connects to this Mac remotely")
                            .font(.subheadline)
                            .foregroundStyle(R9.mut)
                    }
                    ReportDate(mac: entry.mac, now: now)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            let tags = tags(entry, now: now)
            if !tags.isEmpty {
                FlowLayout {
                    ForEach(tags, id: \.label) { tag in AgentTag(label: tag.label, symbol: tag.symbol, warns: tag.warns) }
                }
            }
        }
    }

    private func tags(_ entry: AgentEntry, now: Date) -> [(label: String, symbol: String, warns: Bool)] {
        var tags: [(label: String, symbol: String, warns: Bool)] = []
        if entry.agent.revoked { tags.append(("Disconnected", "xmark.circle", false)) }
        if entry.agent.restricted { tags.append(("Only these items", "list.bullet", false)) }
        if !entry.agent.revoked, let end = entry.agent.tokenExpiresAt, end < Int64(now.timeIntervalSince1970) {
            tags.append(("Reconnect on \(entry.macLabel)", "exclamationmark.triangle", true))
        }
        return tags
    }

    /// The runs of the agent by day (`agents[].days` of a feed of v2). A report without them says so.
    @ViewBuilder
    private func runs(_ agent: FeedAgent, state: AgentReportState, now: Date) -> some View {
        let period = AgentsText.period(state, now: now)
        if let totals = agent.runTotals {
            ReportSection("Runs", detail: period, footer: AgentsText.agentRunsNote) {
                countRow("All runs", totals.runs)
                countRow("Asked you", totals.asked)
                countRow("Did not ask you", totals.runs - totals.asked)
                countRow("Not allowed", totals.notAllowed)
                if totals.runs > 0 { ReportDays(agent.days) }
            }
        } else {
            ReportSection("Runs", detail: period) {
                Text(verbatim: AgentsText.noAgentDays)
                    .foregroundStyle(R9.mut)
                    .reportRow()
            }
        }
    }

    private func countRow(_ name: String, _ count: UInt64) -> some View {
        HStack(spacing: 12) {
            Text(verbatim: name)
                .foregroundStyle(R9.fg)
            Spacer(minLength: 0)
            Text(count, format: .number)
                .monospacedDigit()
                .foregroundStyle(R9.mut)
        }
        .accessibilityElement(children: .combine)
        .reportRow()
    }

    private func week(_ agent: FeedAgent, state: AgentReportState, now: Date) -> some View {
        ReportSection("Uses", detail: AgentsText.period(state, now: now), footer: AgentsText.usesNote) {
            countRow("All uses", agent.usesThisWeek)
            ForEach(agent.actions) { use in
                actionRow(use).reportRow()
            }
        }
    }

    private func actionRow(_ use: FeedActionUse) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: use.action.label)
                .foregroundStyle(R9.fg)
            HStack(spacing: 4) {
                Text(verbatim: "\(use.allowed) allowed")
                    .foregroundStyle(R9.mut)
                if use.notAllowed > 0 {
                    Text(verbatim: "· \(use.notAllowed) not allowed")
                        .foregroundStyle(R9.bad)
                }
            }
            .font(.subheadline)
            .monospacedDigit()
            if !use.projects.isEmpty {
                Text(verbatim: use.projects.joined(separator: ", "))
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func projects(_ agent: FeedAgent) -> some View {
        ReportSection("Projects") {
            FlowLayout {
                ForEach(agent.projects, id: \.self) { project in
                    AgentTag(label: project, symbol: "folder")
                }
            }
            .reportRow()
        }
    }

    /// What the agent sees: the names of its "only these items" that the Mac lists, or every
    /// credential of the vault. Never a value. The feed holds the `only` rows only: access that
    /// the owner granted on the Mac is not in it, so the list is not the whole of it.
    private func sees(_ entry: AgentEntry) -> some View {
        let only = AgentsText.listed(entry.agent)
        let names = "The names only, never the values."
        return ReportSection(
            "Can access",
            footer: entry.agent.revoked ? nil : entry.agent.restricted ? "\(AgentsText.seesFooter(mac: entry.macLabel)) \(names)" : names
        ) {
            if entry.agent.revoked {
                Text("Nothing while it is disconnected").foregroundStyle(R9.mut).reportRow()
            } else if entry.agent.restricted {
                ForEach(only, id: \.self) { exception in
                    credentialRow(AgentsText.credential(exception)).reportRow()
                }
                if only.isEmpty {
                    Text("None listed").foregroundStyle(R9.mut).reportRow()
                }
            } else {
                Label(AgentsText.everyCredential(entry), systemImage: "key.horizontal")
                    .foregroundStyle(R9.fg)
                    .reportRow()
            }
        }
        .id("sees")
    }

    private func recent(_ entry: AgentEntry, now: Date) -> some View {
        ReportSection("Recent activity") {
            ForEach(Array(entry.agent.recent.enumerated()), id: \.offset) { _, use in
                UseRow(use: use, now: now).reportRow()
            }
        }
    }

    // MARK: Rules

    private func exceptions(_ entry: AgentEntry) -> some View {
        let shown = Set(entry.agent.exceptions.compactMap { model.removal(of: $0, in: entry) })
        let ended = model.results(of: entry).filter { !shown.contains($0.removal) }
        return ReportSection(
            "Rules",
            footer: "Rules come from your answers. Making one less strict asks for Face ID."
        ) {
            ForEach(entry.agent.exceptions, id: \.self) { exception in
                exceptionRow(exception, entry: entry).reportRow()
            }
            ForEach(ended, id: \.removal) { result in
                resultLine(result.state).reportRow()
            }
            if entry.agent.exceptions.isEmpty, ended.isEmpty {
                Text("No rules").foregroundStyle(R9.mut).reportRow()
            }
        }
        .id("exceptions")
    }

    private func exceptionRow(_ exception: FeedException, entry: AgentEntry) -> some View {
        let removal = model.removal(of: exception, in: entry)
        let state = removal.flatMap { model.removals[$0] }
        let block = model.removalBlock(of: exception, in: entry)
        let layout = tileLayout(.top)
        return layout {
            ProviderTile(style: .of(provider: nil, title: AgentsText.credential(exception), kind: .apiKey), size: 28)
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: AgentsText.exception(exception))
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                if case .working(let text) = state {
                    HStack(spacing: 8) {
                        ProgressView().accessibilityHidden(true)
                        Text(verbatim: text).font(.footnote).foregroundStyle(R9.mut)
                    }
                } else if block == nil {
                    removeButton(exception, entry: entry)
                }
                if let state {
                    if !isWorking(state) { resultLine(state) }
                } else if let block, exception.item != nil {
                    Text(verbatim: block)
                        .font(.footnote)
                        .foregroundStyle(R9.mut)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func isWorking(_ state: AgentsModel.Removal) -> Bool {
        if case .working = state { return true }
        return false
    }

    /// On a vault that is not selected, Face ID reads its keys again first. The alert then shows the
    /// list as it is after that read: its rule, names, and seq are what the removal signs.
    private func removeButton(_ exception: FeedException, entry: AgentEntry) -> some View {
        Button(AgentsText.action(exception.kind)) {
            Task {
                guard await model.removeTapped(exception, in: entry) else { return }
                let now = model.entry(id) ?? entry
                let same = now.agent.exceptions.first {
                    $0.item == exception.item && $0.kind == exception.kind && $0.createdAt == exception.createdAt
                }
                confirming = Confirmation(exception: same ?? exception, entry: now)
            }
        }
        .buttonStyle(R9SmallButtonStyle())
        .accessibilityLabel(AgentsText.actionLabel(exception))
    }

    /// The tile beside the name, or above it: the largest text needs the width for whole words.
    private func tileLayout(_ alignment: VerticalAlignment) -> AnyLayout {
        typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: alignment, spacing: 12))
    }

    @ViewBuilder
    private func resultLine(_ state: AgentsModel.Removal) -> some View {
        switch state {
        case .removed(let text):
            Label(text, systemImage: "checkmark.circle.fill")
                .font(.footnote)
                .foregroundStyle(R9.ok)
        case .failed(let text):
            Label(text, systemImage: "exclamationmark.triangle.fill")
                .font(.footnote)
                .foregroundStyle(R9.warn)
        case .working(let text):
            Label(text, systemImage: "hourglass")
                .font(.footnote)
                .foregroundStyle(R9.mut)
        }
    }

    @ViewBuilder
    private func credentialRow(_ name: String) -> some View {
        let layout = tileLayout(.center)
        layout {
            ProviderTile(style: .of(provider: nil, title: name, kind: .apiKey), size: 28)
            Text(verbatim: name).foregroundStyle(R9.fg)
        }
    }
}

/// A short state of an agent, or a project. A word and a symbol, never the color alone.
private struct AgentTag: View {
    let label: String
    let symbol: String
    var warns = false

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: symbol).accessibilityHidden(true)
            Text(verbatim: label)
        }
        .font(.footnote.weight(.medium))
        .foregroundStyle(warns ? R9.warn : R9.mut)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(warns ? R9.warningBg : R9.raised, in: .rect(cornerRadius: 7, style: .continuous))
    }
}

/// A recent use: its mark (allowed, allowed by you, denied, no answer), the credential and the
/// action, the masked command, who decided, and when.
private struct UseRow: View {
    let use: FeedUse
    let now: Date
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        // The largest text needs the width for whole words.
        let large = typeSize.isAccessibilitySize
        let layout =
            large
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(alignment: .top, spacing: 12))
        layout {
            mark
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                if !use.command.isEmpty {
                    Text(use.command)
                        .font(.footnote.monospaced())
                        .foregroundStyle(R9.mut)
                        .lineLimit(2)
                }
                Text(AgentsText.outcome(use))
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
            }
            if !large { Spacer(minLength: 8) }
            Text(AgentsText.ago(use.at, now: now))
                .font(.subheadline)
                .foregroundStyle(R9.mut)
        }
        .accessibilityElement(children: .combine)
    }

    private var title: String {
        var parts = [AgentsText.credential(use)]
        if let action = use.action { parts.append(action.label) }
        if !use.project.isEmpty { parts.append(use.project) }
        return parts.joined(separator: " · ")
    }

    private var mark: some View {
        let (symbol, ink, fill): (String, Color, Color) =
            switch AgentsText.mark(use) {
            case .allowed: ("checkmark", R9.ok, R9.successBg)
            case .allowedByYou: ("person.fill", R9.link, R9.selection)
            case .denied: ("xmark", R9.bad, R9.dangerBg)
            case .timedOut: ("clock", R9.mut, R9.raised)
            }
        return Image(systemName: symbol)
            .font(.system(size: 11, weight: .bold))
            .foregroundStyle(ink)
            .frame(width: 22, height: 22)
            .background(fill, in: .circle)
            // The line below has the outcome in words.
            .accessibilityHidden(true)
    }
}
