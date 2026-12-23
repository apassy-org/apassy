import ApassyMacKit
import SwiftUI
import SystemConfiguration

/// The decisions about runs on this Mac: the source, the period, the figures, and one bar for each day.
struct BouncerReportView: View {
    let model: AgentsModel

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            BouncerReportHeader(model: model)
            if let report = model.report, let period = model.reportPeriod {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: DS.s6) {
                        figures(period).frame(minWidth: 300, maxWidth: .infinity)
                        if report.days.count > 1 {
                            Rectangle().fill(R9.stroke).frame(width: 1, height: 96).accessibilityHidden(true)
                            chart(report).frame(minWidth: 330, maxWidth: .infinity)
                        }
                    }
                    figures(period)
                }
                ReportNotes(period: period, showsSources: true)
            } else {
                ReportPlaceholder(model: model)
            }
        }
    }

    private func figures(_ period: AgentReport.Period) -> some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            HStack(alignment: .center, spacing: DS.s3) {
                Text(period.withoutAsking, format: .number)
                    .font(.system(size: 40, weight: .semibold).monospacedDigit())
                    .foregroundStyle(R9.fg)
                Text("decided without\nasking you")
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
                Spacer(minLength: DS.s2)
                Text(agentShare(period.withoutAskingRate))
                    .font(.system(size: 20, weight: .medium).monospacedDigit())
                    .foregroundStyle(R9.link)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Decided without asking you")
            .accessibilityValue("\(period.withoutAsking), \(agentShare(period.withoutAskingRate, spoken: true)) of runs")
            .help("Runs that a rule, a remembered answer, or the model allowed or denied without a question to you.")

            HStack(alignment: .top, spacing: DS.s2) {
                ReportFigure(title: "Runs", value: period.runs.formatted())
                Spacer(minLength: 0)
                ReportFigure(title: "Asked you", value: period.asked.formatted())
                Spacer(minLength: 0)
                ReportFigure(
                    title: "Denied", value: period.denied.formatted(),
                    help: "Denied by you, by a rule, or because there was no answer."
                )
                Spacer(minLength: 0)
                ReportFigure(
                    title: "Median reply", value: agentReplyTime(period.medianAnswerMs),
                    spoken: period.medianAnswerMs == nil ? "No answers" : nil,
                    help: "The median time from a question to your answer."
                )
            }
        }
    }

    private func chart(_ report: AgentReport) -> some View {
        ReportChart(
            days: report.days.map { .init(since: $0.since, runs: $0.runs, asked: $0.asked, complete: $0.complete) },
            selected: model.reportDay, select: model.selectReportDay
        )
    }
}

/// The source and the period. Both apply to the figures and to the table.
struct BouncerReportHeader: View {
    let model: AgentsModel

    private static let computer = SCDynamicStoreCopyComputerName(nil, nil) as String? ?? "This Mac"

    private var source: String {
        guard let updated = model.reportUpdatedAt else { return Self.computer }
        return "\(Self.computer) · Updated \(updated.formatted(date: .omitted, time: .shortened))"
    }

    var body: some View {
        HStack(spacing: DS.s2) {
            Icon(name: "shield-check", size: DS.iconLead).foregroundStyle(R9.link)
            Text("Bouncer")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(R9.fg)
                .accessibilityAddTraits(.isHeader)
            Text(source)
                .font(.system(size: 13))
                .foregroundStyle(R9.mut)
                .lineLimit(1)
                .truncationMode(.middle)
                .help("Decisions that this Mac made for the open vault. Other Macs are not included.")
            IconButton(icon: "refresh-cw", label: "Refresh Figures") {
                Task { await model.reloadReport() }
            }
            Spacer(minLength: DS.s2)
            if let day = model.reportDay {
                Button { model.selectReportDay(nil) } label: {
                    HStack(spacing: DS.s1) {
                        Text(agentDay(day))
                        Icon(name: "x", size: 12)
                    }
                }
                .help("Show the full period")
                .accessibilityLabel("\(agentDay(day)). Show the full period")
            }
            Picker("Period", selection: Binding(
                get: { model.reportRange },
                set: { range in Task { await model.setReportRange(range) } }
            )) {
                ForEach(AgentReportRange.allCases) { Text($0.title).tag($0) }
            }
            .labelsHidden()
            .fixedSize()
            .accessibilityLabel("Period")
        }
    }
}

/// Loading and failure. Neither shows a number, because no data is not zero.
struct ReportPlaceholder: View {
    let model: AgentsModel

    var body: some View {
        HStack(spacing: DS.s2) {
            if model.reportFailed {
                Icon(name: "circle-alert").foregroundStyle(R9.warn)
                Text("Apassy cannot read the decisions of this Mac.").foregroundStyle(R9.fg)
                Button("Try Again") { Task { await model.reloadReport() } }
            } else {
                ProgressView().controlSize(.small)
                Text("Reading decisions…").foregroundStyle(R9.mut)
            }
        }
        .font(.system(size: 13))
        .frame(maxWidth: .infinity, minHeight: 64)
    }
}

struct ReportNotes: View {
    let period: AgentReport.Period
    let showsSources: Bool

    /// The table has only the agents of this Mac, so say which other runs are in the figures.
    private var sources: String? {
        let remote = period.runs(from: .remote)
        let removed = period.runs(from: .removed)
        let other = period.runs(from: .unknown)
        let parts = [(remote, "remote agents"), (removed, "removed agents"), (other, "other agents")]
            .filter { $0.0 > 0 }
            .map { "\($0.0.formatted()) from \($0.1)" }
        guard showsSources, !parts.isEmpty else { return nil }
        return "Runs include \(parts.formatted(.list(type: .and)))."
    }

    var body: some View {
        if sources != nil || !period.complete {
            VStack(alignment: .leading, spacing: DS.s1) {
                if let sources { Text(sources).foregroundStyle(R9.mut) }
                if !period.complete {
                    Label {
                        Text("Older decisions are no longer stored. These figures can be too low.")
                    } icon: {
                        Icon(name: "circle-alert", size: DS.signifier)
                    }
                    .foregroundStyle(R9.warn)
                }
            }
            .font(.system(size: 12))
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct ReportFigure: View {
    let title: String
    let value: String
    var spoken: String?
    var help = ""

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(title).font(.system(size: 12)).foregroundStyle(R9.mut)
            Text(value).font(.system(size: 18, weight: .medium).monospacedDigit()).foregroundStyle(R9.fg)
        }
        .fixedSize()
        .help(help)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(spoken ?? value)
        .accessibilityHint(help)
    }
}

/// Runs for each local day. Each bar is a button that shows the figures of its day.
struct ReportChart: View {
    struct Day: Identifiable {
        var id: UInt64 { since }
        let since: UInt64
        let runs: Int
        let asked: Int
        let complete: Bool
    }

    let days: [Day]
    let selected: UInt64?
    let select: @MainActor (UInt64?) -> Void

    private static let laneHeight: CGFloat = 56

    private var most: Int { max(1, days.map(\.runs).max() ?? 1) }
    private var showsCounts: Bool { days.count <= 7 }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            HStack(alignment: .bottom, spacing: showsCounts ? DS.s1 : 1) {
                ForEach(Array(days.enumerated()), id: \.element.id) { index, day in
                    bar(day, index: index)
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Runs for each day")
            HStack(spacing: DS.s4) {
                key("No question", color: R9.blue)
                key("Asked you", color: R9.warn)
            }
            .accessibilityHidden(true)
        }
    }

    private func bar(_ day: Day, index: Int) -> some View {
        let isSelected = selected == day.since
        let height = Self.laneHeight * CGFloat(day.runs) / CGFloat(most)
        let asked = day.runs > 0 ? height * CGFloat(day.asked) / CGFloat(day.runs) : 0
        let hasBoth = day.asked > 0 && day.asked < day.runs
        let shape = UnevenRoundedRectangle(topLeadingRadius: min(4, height / 2), topTrailingRadius: min(4, height / 2))
        let label = "\(agentDay(day.since)), \(count(day.runs)), \(day.asked.formatted()) asked you"
            + (day.complete ? "" : ", incomplete")
        return Button { select(day.since) } label: {
            VStack(spacing: DS.s1) {
                VStack(spacing: DS.s0_5) {
                    if showsCounts {
                        Text(day.runs, format: .number)
                            .font(.system(size: 11, weight: .medium).monospacedDigit())
                            .foregroundStyle(R9.fg)
                            .fixedSize()
                    }
                    VStack(spacing: hasBoth ? 1 : 0) {
                        Rectangle().fill(R9.blue)
                        if day.asked > 0 { Rectangle().fill(R9.warn).frame(height: max(2, asked)) }
                    }
                    .frame(height: day.runs > 0 ? max(3, height) : 0)
                    .frame(maxWidth: 34)
                    .clipShape(shape)
                    .padding(.horizontal, showsCounts ? DS.s2 : 1)
                }
                .frame(height: Self.laneHeight + (showsCounts ? 16 : 0), alignment: .bottom)
                Rectangle().fill(R9.stroke).frame(height: 1)
                Text(dayLabel(day, index: index))
                    .font(.system(size: 11, weight: isSelected ? .semibold : .regular))
                    .foregroundStyle(isSelected ? R9.link : R9.mut)
                    .fixedSize()
                    .frame(minWidth: 0, maxWidth: .infinity)
            }
            .background(isSelected ? R9.selection : .clear, in: RoundedRectangle(cornerRadius: DS.rMd))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(label)
        .accessibilityLabel(label)
        .accessibilityHint(isSelected ? "Shows the full period" : "Shows the figures of this day")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private func dayLabel(_ day: Day, index: Int) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(day.since))
        if showsCounts {
            return Calendar.current.isDateInToday(date) ? "Today" : date.formatted(.dateTime.weekday(.abbreviated))
        }
        // One label for each week, so the labels of a month do not overlap.
        guard (days.count - 1 - index).isMultiple(of: 7) else { return " " }
        return date.formatted(.dateTime.day().month(.abbreviated))
    }

    private func count(_ runs: Int) -> String { runs == 1 ? "1 run" : "\(runs.formatted()) runs" }

    private func key(_ title: String, color: Color) -> some View {
        HStack(spacing: DS.s1_5) {
            RoundedRectangle(cornerRadius: 2).fill(color).frame(width: 8, height: 8)
            Text(title).font(.system(size: 12)).foregroundStyle(R9.mut)
        }
    }
}

/// A share of zero runs is a dash, not 0%.
func agentShare(_ rate: Double?, spoken: Bool = false) -> String {
    rate?.formatted(.percent.precision(.fractionLength(0))) ?? (spoken ? "no share" : "—")
}

func agentReplyTime(_ milliseconds: Int?) -> String {
    guard let milliseconds else { return "—" }
    if milliseconds < 1_000 { return "<1s" }
    let seconds = (milliseconds + 500) / 1_000
    if seconds < 60 { return "\(seconds)s" }
    let minutes = seconds / 60
    return minutes < 60 ? "\(minutes)m \(seconds % 60)s" : "\(minutes / 60)h \(minutes % 60)m"
}

func agentDay(_ since: UInt64) -> String {
    Date(timeIntervalSince1970: TimeInterval(since))
        .formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated))
}
