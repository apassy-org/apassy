import ApassyVaultKit
import SwiftUI

/// The scope facts of a request, in the order of the flow spec (A2, items 1 to 8). Every host and
/// the full folder wrap; nothing is truncated. Redacted in Always On.
struct RequestFactsView: View {
    let request: RelayAccessRequest

    var body: some View {
        let card = request.card
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: WatchRequestText.title(card))
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: WatchRequestText.askedOn(card))
                .font(.footnote)
                .foregroundStyle(.secondary)
            Divider()
            Text(verbatim: WatchRequestText.environment(card))
                .font(.body.weight(.semibold))
            Text(verbatim: WatchRequestText.delivery(card))
                .font(.footnote)
            FactView(name: "Action", value: card.action.map(WatchRequestText.escaped) ?? WatchRequestText.notSpecified)
            FactView(name: "Hosts") {
                if card.hosts.isEmpty {
                    Text(WatchRequestText.notSpecified)
                } else {
                    ForEach(card.hosts, id: \.self) { host in
                        Text(verbatim: WatchRequestText.escaped(host))
                            .font(.body.monospaced())
                    }
                }
            }
            FactView(name: "Project") {
                Text(verbatim: card.project.map { WatchRequestText.escaped($0.label) } ?? WatchRequestText.notSpecified)
                if !card.cwd.isEmpty {
                    Text(verbatim: WatchRequestText.escaped(card.cwd))
                        .font(.footnote.monospaced())
                }
            }
            FactView(name: "The agent says", value: WatchRequestText.escaped(card.reason))
            Text(verbatim: "Agent id \(WatchRequestText.escaped(card.agent.id))")
                .font(.footnote)
            Text(verbatim: WatchRequestText.hostProvenance(card))
                .font(.footnote)
            Text(verbatim: WatchRequestText.until(card))
                .font(.footnote)
            Text(WatchRequestText.scopeSource)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .fixedSize(horizontal: false, vertical: true)
        .privacySensitive()
    }
}

/// The top of a run (ADR 0051, "The watch card"): the agent, the asking Mac and the time left, the
/// Production badge, and one warning line for each entry of the policy, in the words of the core.
struct RunHeaderView: View {
    let run: WatchRun

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: WatchRunText.title(run))
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: WatchRunText.askedOn(run))
                .font(.footnote)
                .foregroundStyle(.secondary)
            Text(verbatim: WatchRunText.until(run))
                .font(.footnote)
            if run.production == true {
                ProductionBadge()
            }
            RunWarningsView(warnings: run.policy?.warnings ?? [])
        }
        .fixedSize(horizontal: false, vertical: true)
        .privacySensitive()
    }
}

/// "Production" as text with a symbol, never as a color alone.
struct ProductionBadge: View {
    var body: some View {
        Label(WatchRunText.production, systemImage: "exclamationmark.triangle.fill")
            .font(.footnote.weight(.semibold))
            .foregroundStyle(.orange)
    }
}

/// One line for each warning of the policy (the core gives the sentences).
struct RunWarningsView: View {
    let warnings: [String]

    var body: some View {
        ForEach(warnings.indices, id: \.self) { index in
            Label {
                Text(verbatim: WatchRequestText.escaped(warnings[index]))
            } icon: {
                Image(systemName: "exclamationmark.circle")
            }
            .font(.footnote)
        }
    }
}

/// The facts of a run, in the order of ADR 0051: the real command, one row per argument (long
/// commands expand), the folder, the project, the items with their environment, the question's
/// `why`, the run's `risk`, the owner's request with where it came from, and the agent's purpose as
/// the agent's own text. Hidden while the watch is inactive or in Always On.
struct RunFactsView: View {
    let card: QuestionCard
    /// The arguments that show before "Show the whole command".
    private static let shortCount = 6
    @State private var expanded = false

    var body: some View {
        let run = card.run
        let question = card.question
        VStack(alignment: .leading, spacing: 8) {
            FactView(name: "Command") {
                let shown = expanded ? run.command : Array(run.command.prefix(Self.shortCount))
                ForEach(shown.indices, id: \.self) { index in
                    Text(verbatim: WatchRequestText.escaped(shown[index]))
                        .font(.footnote.monospaced())
                        .lineLimit(expanded ? nil : 3)
                }
            }
            if isLong {
                Button {
                    expanded.toggle()
                } label: {
                    Text(verbatim: expanded ? "Show less" : "Show the whole command")
                }
                .font(.footnote)
            }
            FactView(name: "Folder") {
                Text(verbatim: run.cwd.isEmpty ? WatchRequestText.notSpecified : WatchRequestText.escaped(run.cwd))
                    .font(.footnote.monospaced())
            }
            FactView(
                name: "Project",
                value: question.project.map { WatchRequestText.escaped($0.label) } ?? WatchRequestText.notSpecified)
            if !question.items.isEmpty {
                FactView(name: "Credentials") {
                    ForEach(question.items) { item in
                        Text(verbatim: "\(WatchRequestText.escaped(item.name)) · \(WatchRunText.environment(item))")
                            .font(.footnote)
                    }
                }
            }
            if !run.envNames.isEmpty {
                FactView(name: "Environment variables") {
                    ForEach(run.envNames.indices, id: \.self) { index in
                        Text(verbatim: WatchRequestText.escaped(run.envNames[index]))
                            .font(.footnote.monospaced())
                    }
                }
            }
            FactView(name: "Action", value: question.action.label)
            if !question.why.isEmpty {
                FactView(name: "Why Apassy asks", value: WatchRequestText.escaped(question.why))
            }
            if !run.risk.isEmpty {
                FactView(name: "Risk", value: WatchRequestText.escaped(run.risk))
            }
            if !run.userRequest.isEmpty {
                FactView(name: requestTitle(run.requestSource), value: WatchRequestText.escaped(run.userRequest))
            }
            if !run.purpose.isEmpty {
                FactView(name: "The agent says", value: WatchRequestText.escaped(run.purpose))
            }
            if !run.agentRequest.isEmpty, run.agentRequest != run.purpose {
                FactView(name: "The agent asks", value: WatchRequestText.escaped(run.agentRequest))
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .privacySensitive()
    }

    /// Many arguments, or one that does not fit in three lines.
    private var isLong: Bool {
        card.run.command.count > Self.shortCount || card.run.command.contains { $0.count > 60 }
    }

    /// "Your request", with where the text came from.
    private func requestTitle(_ source: String) -> String {
        source.isEmpty ? "Your request" : "Your request (from \(WatchRequestText.escaped(source)))"
    }
}
