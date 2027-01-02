import ApassyVaultKit
import SwiftUI

/// The report of one Mac for one vault: when the Mac made it, its decisions of 7 days, and its
/// agents. A report of more than 24 hours is read only. Without a report there are no numbers.
struct MacReportView: View {
    let model: AgentsModel
    /// `AgentSection.id`.
    let id: String

    var body: some View {
        Group {
            if let section = model.section(id) {
                // Each minute: the age of the report, also past its 24 hours.
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    page(section, now: context.date)
                }
            } else {
                ContentUnavailableView(
                    "This Mac is not listed now", systemImage: "desktopcomputer",
                    description: Text("Its report is no longer available. Go back to see the other Macs."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .r9SurfaceBackground()
        .navigationTitle(model.section(id)?.macLabel ?? "Mac")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ReportRefreshItem(model: model)
        }
    }

    private func page(_ section: AgentSection, now: Date) -> some View {
        let mac = section.mac
        let state = AgentReportState(mac, now: now)
        return ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if let notice = model.notice { ReportBanner(text: notice) }
                if let problem = model.reports.first(where: { $0.id == section.vaultID })?.problem {
                    ReportBanner(text: problem)
                }
                if state == .missing {
                    missing(section)
                } else {
                    source(section, state: state, now: now)
                    decisions(mac, state: state, now: now)
                    if let week = mac.week { runs(week) }
                    agents(section, now: now)
                }
            }
            .padding(R9.inset)
        }
        .refreshable { await model.refresh() }
    }

    // MARK: The source and the date

    @ViewBuilder
    private func source(_ section: AgentSection, state: AgentReportState, now: Date) -> some View {
        let mac = section.mac
        if state.isOutdated {
            ReportBanner(
                title: "Report over 24 hours old", text: "Changes are unavailable until a new report arrives.",
                symbol: "clock.badge.exclamationmark")
        }
        if let problem = mac.problem {
            ReportBanner(title: "A newer report could not be opened", text: problem)
        }
        VStack(alignment: .leading, spacing: 4) {
            ReportDate(mac: mac, now: now)
            Text(verbatim: "\(AgentsText.from(mac, now: now)) · \(section.vaultName)")
                .font(.subheadline)
                .foregroundStyle(R9.mut)
            Text(verbatim: AgentsText.snapshotNote)
                .font(.footnote)
                .foregroundStyle(R9.mut)
                .padding(.top, 4)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func missing(_ section: AgentSection) -> some View {
        ContentUnavailableView {
            Label(section.mac.problem == nil ? "No report yet" : "Report could not be opened", systemImage: "tray")
        } description: {
            Text(
                verbatim: section.mac.problem
                    ?? "No agent data has arrived from \(section.macLabel) for \(section.vaultName).")
        } actions: {
            Button("Check Again") { Task { await model.refresh() } }
                .buttonStyle(R9SecondaryButtonStyle())
        }
    }

    // MARK: The decisions

    private func decisions(_ mac: FeedMac, state: AgentReportState, now: Date) -> some View {
        ReportSection(
            "Decisions", detail: AgentsText.period(state, now: now),
            footer: mac.week == nil ? nil : AgentsText.countsNote
        ) {
            if let week = mac.week {
                ReportCounts(week: week).reportRow()
                // A feed of v1 has no days and no median: it says nothing about the answers.
                if week.answerP50Seconds != nil || !week.days.isEmpty {
                    AnswerTimeRow(seconds: week.answerP50Seconds).reportRow()
                }
            } else {
                Text("This report has no decision counts.")
                    .foregroundStyle(R9.mut)
                    .reportRow()
            }
        }
    }

    @ViewBuilder
    private func runs(_ week: FeedWeek) -> some View {
        if let totals = week.runTotals {
            ReportSection(
                "Runs by day", detail: "\(AgentsText.runs(totals.runs)) · \(totals.asked) asked you",
                footer: AgentsText.daysNote
            ) {
                ReportDays(week.days)
            }
        } else {
            ReportSection("Runs by day") {
                Text(verbatim: AgentsText.noDays)
                    .foregroundStyle(R9.mut)
                    .reportRow()
            }
        }
    }

    // MARK: The agents

    private func agents(_ section: AgentSection, now: Date) -> some View {
        ReportSection(
            "Agents in \(section.vaultName)",
            footer: AgentsText.shortened(section.mac, label: section.macLabel)
        ) {
            ForEach(section.agents) { entry in
                NavigationLink {
                    AgentDetailView(model: model, id: entry.id)
                } label: {
                    AgentRow(entry: entry)
                }
                .buttonStyle(ReportRowButtonStyle())
                .accessibilityLabel(AgentsText.rowLabel(entry, now: now))
            }
            if section.agents.isEmpty {
                Text(verbatim: "This report lists no agents.")
                    .foregroundStyle(R9.mut)
                    .reportRow()
            }
        }
    }
}

/// The two counts of a report, side by side, or one below the other for large text.
private struct ReportCounts: View {
    let week: FeedWeek
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12))
            : AnyLayout(HStackLayout(alignment: .top, spacing: 12))
        layout {
            count(week.automatic, "Automatic")
            count(week.byYou, "By you")
        }
    }

    private func count(_ value: UInt64, _ name: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value, format: .number)
                .font(.title2.weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(R9.fg)
            Text(verbatim: name)
                .font(.subheadline)
                .foregroundStyle(R9.mut)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// The median time of the owner's answers, or a dash when the Mac counted no answer.
private struct AnswerTimeRow: View {
    let seconds: UInt64?

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                name
                Spacer(minLength: 0)
                value
            }
            VStack(alignment: .leading, spacing: 4) {
                name.fixedSize(horizontal: false, vertical: true)
                value
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Your median answer time")
        .accessibilityValue(seconds.map(AgentsText.spokenAnswerTime) ?? "No answers in this report")
    }

    private var name: some View {
        Text("Your median answer time")
            .foregroundStyle(R9.fg)
    }

    private var value: some View {
        Text(verbatim: seconds.map(AgentsText.answerTime) ?? "—")
            .monospacedDigit()
            .foregroundStyle(R9.mut)
    }
}

/// The runs of the 7 days of a report: a table with a bar in each row. All bars have one scale, the
/// day with the most runs. The numbers are in the row, so nothing depends on the bar or its color.
/// The days of one agent also have the runs that were not allowed.
struct ReportDays: View {
    private struct Day {
        let runs: UInt64
        let asked: UInt64
        /// Nil in the days of a whole Mac: the feed has no such count.
        let notAllowed: UInt64?
        let spoken: String
    }

    private let days: [Day]
    private let showsNotAllowed: Bool
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .subheadline) private var barHeight: CGFloat = 8

    init(_ days: [FeedDay]) {
        self.days = days.enumerated().map { index, day in
            Day(runs: day.runs, asked: day.asked, notAllowed: nil, spoken: AgentsText.spokenDay(day, index: index))
        }
        showsNotAllowed = false
    }

    init(_ days: [FeedAgentDay]) {
        self.days = days.enumerated().map { index, day in
            Day(
                runs: day.runs, asked: day.asked, notAllowed: day.notAllowed,
                spoken: AgentsText.spokenDay(day, index: index))
        }
        showsNotAllowed = true
    }

    /// The table of an agent has one more column, so it gives way to the list at a smaller text size.
    private var isStacked: Bool { typeSize.isAccessibilitySize || (showsNotAllowed && typeSize >= .xxLarge) }

    var body: some View {
        let most = days.map(\.runs).max() ?? 0
        Group {
            if isStacked {
                VStack(alignment: .leading, spacing: 16) {
                    ForEach(Array(days.enumerated()), id: \.offset) { index, day in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: AgentsText.reportDay(index)).foregroundStyle(R9.fg)
                            Text(verbatim: "Runs: \(day.runs)").foregroundStyle(R9.mut)
                            Text(verbatim: "Asked you: \(day.asked)").foregroundStyle(R9.mut)
                            if let notAllowed = day.notAllowed {
                                Text(verbatim: "Not allowed: \(notAllowed)").foregroundStyle(R9.mut)
                            }
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(day.spoken)
                    }
                }
            } else {
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
                    GridRow(alignment: .bottom) {
                        Text("Day")
                        Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                        Text("Runs").gridColumnAlignment(.trailing)
                        // Two lines beside a third count, so that the bar keeps its place.
                        Text(verbatim: showsNotAllowed ? "Asked\nyou" : "Asked you").gridColumnAlignment(.trailing)
                        if showsNotAllowed {
                            Text(verbatim: "Not\nallowed").gridColumnAlignment(.trailing)
                        }
                    }
                    .lineLimit(2)
                    .multilineTextAlignment(.trailing)
                    .foregroundStyle(R9.mut)
                    .accessibilityHidden(true)
                    ForEach(Array(days.enumerated()), id: \.offset) { index, day in
                        GridRow {
                            Text(verbatim: AgentsText.reportDay(index)).foregroundStyle(R9.fg)
                                // One element for each day, at its name.
                                .accessibilityLabel(day.spoken)
                            bar(day.runs, of: most)
                            Text(day.runs, format: .number)
                                .foregroundStyle(R9.fg)
                                .accessibilityHidden(true)
                            Text(day.asked, format: .number)
                                .foregroundStyle(R9.mut)
                                .accessibilityHidden(true)
                            if let notAllowed = day.notAllowed {
                                Text(notAllowed, format: .number)
                                    .foregroundStyle(notAllowed > 0 ? R9.bad : R9.mut)
                                    .accessibilityHidden(true)
                            }
                        }
                        .lineLimit(1)
                    }
                }
            }
        }
        .font(.subheadline)
        .monospacedDigit()
        .padding(.horizontal, R9.inset)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func bar(_ runs: UInt64, of most: UInt64) -> some View {
        GeometryReader { space in
            // No bar for a day without runs; at least 2 pt for a day that has one.
            if runs > 0, most > 0 {
                UnevenRoundedRectangle(bottomTrailingRadius: 4, topTrailingRadius: 4)
                    .fill(R9.blue)
                    .frame(width: max(2, space.size.width * (CGFloat(runs) / CGFloat(most))))
            }
        }
        .frame(height: barHeight)
        .accessibilityHidden(true)
    }
}

/// An agent in the report of its Mac: its name and what it can use. With `showsActivity`, also its
/// projects and its runs, or its uses when the report has no runs of each agent.
struct AgentRow: View {
    let entry: AgentEntry
    var showsActivity = true
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let agent = entry.agent
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        HStack(spacing: 12) {
            // The mark repeats the name; the largest text needs its room for whole words.
            if !typeSize.isAccessibilitySize {
                AgentAvatar(agent: agent.name)
                    .saturation(agent.revoked ? 0 : 1)
            }
            layout {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: agent.name)
                        .font(.body.weight(.medium))
                        .foregroundStyle(R9.fg)
                    Text(verbatim: AgentsText.access(agent))
                        .font(.subheadline)
                        .foregroundStyle(R9.mut)
                    if showsActivity, !detail.isEmpty {
                        Text(verbatim: detail)
                            .font(.subheadline)
                            .foregroundStyle(R9.mut)
                            .lineLimit(typeSize.isAccessibilitySize ? nil : 2)
                    }
                    if showsActivity, let totals = agent.runTotals, totals.runs > 0 {
                        Text(verbatim: AgentsText.runParts(totals))
                            .font(.subheadline)
                            .monospacedDigit()
                            .foregroundStyle(R9.mut)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if showsActivity, let count = AgentsText.rowCount(agent) {
                    Text(verbatim: count)
                        .font(.subheadline)
                        .monospacedDigit()
                        .foregroundStyle(R9.mut)
                }
            }
            ReportChevron()
        }
        .multilineTextAlignment(.leading)
        .reportRow()
    }

    private var detail: String {
        let agent = entry.agent
        if agent.revoked { return "" }
        return AgentsText.isUnused(agent) ? "Not used" : agent.projects.joined(separator: ", ")
    }
}

// MARK: - Shared parts of the report screens

/// When a Mac made its report, as seen on the list and on the page. VoiceOver reads the full date.
struct ReportDate: View {
    let mac: FeedMac
    let now: Date

    var body: some View {
        let state = AgentReportState(mac, now: now)
        Text(verbatim: AgentsText.created(mac, now: now))
            .font(.subheadline)
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityLabel(
                state.date.map { "Report created \(AgentsText.spokenDate($0))" } ?? AgentsText.created(mac, now: now))
    }
}

/// A named group of rows in one card, with lines between the rows. A row has its own margins
/// (`reportRow`), so that a link takes the full width of the card.
struct ReportSection<Content: View>: View {
    private let title: String
    private let detail: String?
    private let footer: String?
    private let content: Content

    init(_ title: String, detail: String? = nil, footer: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.detail = detail
        self.footer = footer
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                R9SectionHeader(title)
                if let detail {
                    Text(verbatim: detail)
                        .font(.subheadline)
                        .foregroundStyle(R9.mut)
                        .multilineTextAlignment(.trailing)
                }
            }
            ReportCard { content }
            if let footer {
                Text(verbatim: footer)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// Rows in one card, with lines between them.
struct ReportCard<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        R9Card {
            Group(subviews: content) { rows in
                ForEach(rows) { row in
                    if row.id != rows.first?.id {
                        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
                    }
                    row
                }
            }
        }
    }
}

/// A warning above the data that it is about.
struct ReportBanner: View {
    var title: String?
    let text: String
    var symbol = "exclamationmark.triangle"

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(R9.warn)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                if let title {
                    Text(verbatim: title)
                        .font(.subheadline.weight(.semibold))
                }
                Text(verbatim: text)
                    .font(.subheadline)
            }
            .foregroundStyle(R9.fg)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(R9.warningBg, in: .rect(cornerRadius: 12, style: .continuous))
    }
}

/// Look for new reports without the pull. A report changes only when its Mac sends another one.
struct ReportRefreshItem: ToolbarContent {
    let model: AgentsModel
    @State private var isRefreshing = false

    init(model: AgentsModel) {
        self.model = model
    }

    var body: some ToolbarContent {
        RefreshToolbarItem(isRefreshing: isRefreshing) {
            isRefreshing = true
            Task {
                await model.refresh()
                isRefreshing = false
            }
        }
    }
}

struct ReportChevron: View {
    var body: some View {
        Image(systemName: "chevron.right")
            .font(.footnote.weight(.semibold))
            .foregroundStyle(R9.mut)
            .accessibilityHidden(true)
    }
}

/// A row of a card that opens another page.
struct ReportRowButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(configuration.isPressed ? R9.raised : Color.clear)
            .contentShape(.rect)
    }
}

extension View {
    /// The margins and the least height of a row in a `ReportSection`.
    func reportRow() -> some View {
        padding(.horizontal, R9.inset)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
    }
}
