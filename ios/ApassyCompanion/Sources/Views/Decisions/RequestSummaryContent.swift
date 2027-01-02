import SwiftUI

/// The page of a run and of an access request below the headline: who gets which key for which
/// place, the words of the agent, the command, what an approval covers, and the details.
struct RequestSummaryContent<Status: View>: View {
    let summary: RequestSummary
    /// The environment that nobody confirmed, before the answers that set it.
    var unconfirmed: String?
    /// What happened to the request, or why it cannot be answered here.
    @ViewBuilder let status: Status

    var body: some View {
        Group { status }.padding(.top, 12)
        VStack(alignment: .leading, spacing: 20) {
            if let unconfirmed {
                DecisionNotice(tone: .warning, title: "Environment not confirmed", text: unconfirmed)
            }
            if !summary.risk.isEmpty {
                DecisionNotice(tone: .warning, title: "Check before you allow", text: summary.risk)
            }
            RequestParties(summary: summary)
            if !summary.purpose.isEmpty { DecisionText(summary.purposeLabel, summary.purpose) }
            if let missing = summary.missingReason { RequestPlainText(text: missing) }
            if !summary.note.isEmpty { RequestPlainText(text: summary.note) }
            if !summary.userRequest.isEmpty { DecisionText("You asked", summary.userRequest) }
            if let command = summary.command { DecisionCommand(line: command) }
            if !summary.scope.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    R9SectionHeader(summary.scopeLabel)
                    ForEach(summary.scope, id: \.self) { line in
                        Text(verbatim: line).font(.subheadline).foregroundStyle(R9.fg)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("request.scope")
            }
        }
        .padding(.top, unconfirmed == nil && summary.risk.isEmpty ? 0 : 12)
        .decisionFacts()
        RequestDetails(details: summary.details)
    }
}

private struct RequestPlainText: View {
    let text: String

    var body: some View {
        Text(verbatim: text)
            .font(.body)
            .foregroundStyle(R9.fg)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The facts of a request on its card, from the same summary as its page. No text is cut: the
/// answers can be right below.
struct RequestCardFacts: View {
    let summary: RequestSummary

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: summary.headline).font(.title3.bold()).foregroundStyle(summary.tone.ink)
            Text(verbatim: summary.why).font(.subheadline).foregroundStyle(R9.fg)
        }
        if !summary.risk.isEmpty { RequestCardWarning(text: summary.risk) }
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(summary.credentials.enumerated()), id: \.offset) { _, credential in
                row("key", isRisk: credential.isRisk) {
                    // The title of the card names a single credential.
                    Text(
                        verbatim: summary.credentials.count > 1
                            ? "\(credential.name) · \(credential.note)" : credential.note)
                }
            }
            row("globe") {
                ForEach(Array(summary.destinations.enumerated()), id: \.offset) { _, host in
                    Text(verbatim: host).fontWeight(.semibold)
                }
                if !summary.hostNote.isEmpty { Text(verbatim: summary.hostNote).foregroundStyle(R9.mut) }
            }
        }
        .font(.subheadline)
        if !summary.purpose.isEmpty {
            Text(verbatim: "\(summary.purposeLabel): \(summary.purpose)").font(.body).foregroundStyle(R9.fg)
        }
        if let missing = summary.missingReason {
            Text(verbatim: missing).font(.subheadline).foregroundStyle(R9.mut)
        }
        if !summary.note.isEmpty { Text(verbatim: summary.note).font(.body).foregroundStyle(R9.fg) }
        if !summary.userRequest.isEmpty {
            Text(verbatim: "You asked: \(summary.userRequest)").font(.subheadline).foregroundStyle(R9.mut)
        }
        if let command = summary.command {
            Text(verbatim: command).font(.footnote.monospaced()).foregroundStyle(R9.fg)
        }
    }

    private func row<Lines: View>(
        _ symbol: String, isRisk: Bool = false, @ViewBuilder lines: () -> Lines
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol).foregroundStyle(R9.mut).frame(minWidth: 20).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) { lines() }.foregroundStyle(isRisk ? R9.warn : R9.fg)
        }
    }
}

/// A warning line on a card.
struct RequestCardWarning: View {
    let text: String

    var body: some View {
        Label {
            Text(verbatim: text).foregroundStyle(R9.fg)
        } icon: {
            Image(systemName: "exclamationmark.triangle").foregroundStyle(R9.warn).accessibilityLabel("Warning")
        }
        .font(.subheadline)
    }
}
