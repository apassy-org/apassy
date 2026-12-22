import ApassyCompanionKit
import SwiftUI

/// The variable names of a run as small capsules. Names only: a value never reaches the phone.
struct VariableCapsules: View {
    let names: [String]

    var body: some View {
        FlowLayout(spacing: 6) {
            ForEach(Array(names.enumerated()), id: \.offset) { _, name in
                Text(verbatim: name)
                    .font(.footnote.monospaced())
                    .foregroundStyle(R9.fg)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(R9.raised, in: .rect(cornerRadius: 6, style: .continuous))
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Variables: \(names.joined(separator: ", "))")
    }
}

/// The time that a run has left, as a bar and as text. It counts down each second; VoiceOver reads
/// the time of the end.
struct TimeLeftView: View {
    let run: PendingRun
    let timeout: Int
    let fetchedAt: Date?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            if let fetchedAt,
                let left = WaitClock.secondsLeft(
                    waitingSeconds: run.waitingSeconds, timeoutSeconds: timeout, fetchedAt: fetchedAt,
                    now: context.date)
            {
                let text = left == 0 ? "Time is up" : "\(WaitClock.text(left)) left"
                VStack(alignment: .leading, spacing: 4) {
                    ProgressView(value: Double(left), total: Double(max(timeout, 1)))
                        .tint(left <= 30 ? R9.warn : R9.blue)
                    Text(text)
                        .font(.footnote.monospacedDigit())
                        .foregroundStyle(left <= 30 ? R9.warn : R9.mut)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(left == 0 ? "Time is up" : "Expires at \(end(fetchedAt))")
            }
        }
    }

    private func end(_ fetchedAt: Date) -> String {
        fetchedAt.addingTimeInterval(TimeInterval(max(0, timeout - max(0, run.waitingSeconds ?? 0))))
            .formatted(date: .omitted, time: .shortened)
    }
}

/// A run that waits, as one card of the inbox. `InboxView` opens it.
struct RunRow: View {
    let run: PendingRun
    let timeout: Int
    let fetchedAt: Date?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                AgentAvatar(agent: AgentName.display(run.agent))
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: AgentName.display(run.agent)).font(.headline).foregroundStyle(R9.fg)
                    if let folder = CommandDisplay.folderTail(run.cwd) {
                        Text(verbatim: folder).font(.subheadline).foregroundStyle(R9.mut)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(R9.mut)
                    .accessibilityHidden(true)
            }
            Text(verbatim: CommandDisplay.line(run.command))
                .font(.callout.monospaced())
                .foregroundStyle(R9.fg)
                .lineLimit(3)
            if !run.envNames.isEmpty {
                VariableCapsules(names: run.envNames)
            }
            if !run.risk.isEmpty {
                Label {
                    Text(verbatim: run.risk).foregroundStyle(R9.fg)
                } icon: {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(R9.warn)
                        .accessibilityLabel("Warning")
                }
                .font(.subheadline)
            }
            TimeLeftView(run: run, timeout: timeout, fetchedAt: fetchedAt)
        }
        .multilineTextAlignment(.leading)
        .padding(.horizontal, R9.inset)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens the run")
    }
}

/// An agent asks for access to an item. The phone can only deny it.
struct AccessRequestRow: View {
    let request: AccessRequest
    let isDenying: Bool
    let deny: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    DecisionTileView(tile: .credential(request.itemName))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: request.itemName).font(.headline).foregroundStyle(R9.fg)
                        Text(verbatim: [AgentName.display(request.agent), CommandDisplay.folderTail(request.cwd)]
                            .compactMap { $0 }.joined(separator: " · "))
                            .font(.subheadline).foregroundStyle(R9.mut)
                    }
                }
                if !request.reason.isEmpty {
                    Text(verbatim: "The agent says: \(request.reason)")
                        .font(.body).foregroundStyle(R9.fg).lineLimit(4)
                }
                Label("Give access in Apassy on your Mac", systemImage: "desktopcomputer")
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, 16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
            RequestsCardFooter {
                Button(role: .destructive, action: deny) {
                    if isDenying { ProgressView() } else { Text("Deny") }
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .disabled(isDenying)
                .accessibilityLabel("Deny access to \(request.itemName) for \(AgentName.display(request.agent))")
            }
        }
    }
}

#if DEBUG
    #Preview("Runs") {
        RequestsList {
            R9Card { RunRow(run: PreviewData.migrateRun, timeout: 120, fetchedAt: Date()) }
            R9Card { RunRow(run: PreviewData.quotedRun, timeout: 120, fetchedAt: Date().addingTimeInterval(-95)) }
            R9Card { AccessRequestRow(request: PreviewData.accessRequest, isDenying: false) {} }
        }
    }
#endif
