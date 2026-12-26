import ApassyCompanionKit
import SwiftUI

/// The newest 50 entries of the activity log of the Mac.
struct ActivityView: View {
    let session: SessionModel

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
    }

    @ViewBuilder
    private var content: some View {
        if session.showsConnectionScreen(rows: session.activity.count) {
            ConnectionUnavailableView(session: session)
        } else if session.activity.isEmpty {
            ContentUnavailableView(
                "No activity yet", systemImage: "clock",
                description: Text("Decisions of the bouncer and of you show here."))
        } else {
            RequestsList(isLazy: true) {
                ForEach(session.activity) { entry in
                    ActivityRow(entry: entry)
                    DecisionDivider()
                }
            }
            .scrollEdgeEffectStyle(.soft, for: .top)
            .refreshable { await session.refresh() }
        }
    }
}

/// One entry: the decision, the agent, what it did, why, and when.
struct ActivityRow: View {
    let entry: ActivityEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                DecisionBadge(decision: entry.decision)
                Spacer(minLength: 8)
                Text(Date(timeIntervalSince1970: TimeInterval(entry.at)), format: .relative(presentation: .named))
                    .foregroundStyle(R9.mut)
            }
            .font(.subheadline)
            Text(verbatim: AgentName.display(entry.agent))
                .font(.headline)
                .foregroundStyle(R9.fg)
            if !entry.summary.isEmpty {
                Text(verbatim: entry.summary)
                    .font(.callout.monospaced())
                    .foregroundStyle(R9.fg)
                    .lineLimit(3)
            }
            if !entry.reason.isEmpty {
                Text(verbatim: entry.reason)
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
        }
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// Allowed, denied, or an error. The word and the symbol carry the meaning, not only the color.
struct DecisionBadge: View {
    let decision: String

    var body: some View {
        Label {
            Text(title)
        } icon: {
            Image(systemName: symbol)
        }
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(tint)
    }

    private var title: String {
        switch decision {
        case "allow": "Allowed"
        case "deny": "Denied"
        case "error": "Error"
        default: decision
        }
    }

    private var symbol: String {
        switch decision {
        case "allow": "checkmark.circle"
        case "deny": "xmark.circle"
        default: "exclamationmark.triangle"
        }
    }

    private var tint: Color {
        switch decision {
        case "allow": R9.ok
        case "deny": R9.bad
        default: R9.warn
        }
    }
}

#if DEBUG
    #Preview("Activity") {
        NavigationStack { ActivityView(session: .preview()) }
    }

    #Preview("No activity") {
        NavigationStack { ActivityView(session: .preview(inbox: Inbox(runs: [], accessRequests: [], activity: []))) }
    }
#endif
