import ApassyCompanionKit
import SwiftUI

/// Wi-Fi runs do not report a verified credential environment, so grants require full review.
struct RequestsRunRow: View {
    let session: SessionModel
    let run: PendingRun
    let now: Date
    /// When the Mac ends the run, or nil when it did not say.
    var deadline: Date?
    let hold: () -> Void
    let dismissReceipt: () -> Void
    @Binding var receipt: RequestsLocalReceipt
    @State private var tapGuard = AnswerGuard()

    private var agent: String { AgentName.display(run.agent) }

    var body: some View {
        R9Card {
            RequestsRowLink(route: .run(sourceID: session.requestSourceID, run: run)) {
                RequestsRowSummary(
                    tile: .symbol("terminal"),
                    title: run.envNames.isEmpty ? "Command request" : run.envNames.joined(separator: ", "),
                    requester: agent,
                    project: CommandDisplay.folderTail(run.cwd),
                    vault: nil,
                    device: session.macName,
                    deadline: receipt == .idle ? deadline : nil
                ) {
                    if !run.risk.isEmpty {
                        Label {
                            Text(verbatim: run.risk).foregroundStyle(R9.fg)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle").foregroundStyle(R9.warn)
                                .accessibilityLabel("Warning")
                        }
                        .font(.subheadline)
                    }
                    if !run.purpose.isEmpty {
                        Text(verbatim: "Purpose: \(run.purpose)")
                            .font(.body).foregroundStyle(R9.fg).lineLimit(4)
                    }
                    Text(verbatim: CommandDisplay.line(run.command))
                        .font(.footnote.monospaced()).foregroundStyle(R9.fg)
                }
            }
            RequestsCardFooter {
                RequestsDenialFooter(
                    receipt: receipt, macName: session.macName, note: "Execution: Not reported",
                    done: dismissReceipt
                ) {
                    DecisionButtonRow {
                        Button("Deny", role: .destructive, action: deny)
                            .buttonStyle(R9SecondaryButtonStyle())
                            .disabled(!session.canDenyFromList(run: run, now: now))
                            .accessibilityLabel("Deny command requested by \(agent)")
                        NavigationLink("Review", value: DecisionRoute.run(sourceID: session.requestSourceID, run: run))
                            .buttonStyle(R9SecondaryButtonStyle())
                            .accessibilityLabel("Review command requested by \(agent)")
                    }
                }
            }
        }
        .onAppear { tapGuard.arm(now: .now) }
        .onChange(of: run.digest) { _, _ in tapGuard.arm(now: .now) }
    }

    private func deny() {
        guard tapGuard.accepts(now: .now), session.canDenyFromList(run: run, now: .now), receipt != .sending
        else { return }
        hold()
        receipt = .sending
        Task {
            do {
                try await session.denyFromList(run)
                receipt = .denied
                AccessibilityNotification.Announcement("Denied. Confirmed by \(session.macName).").post()
            } catch {
                receipt = .failed(error.localizedDescription)
                AccessibilityNotification.Announcement(error.localizedDescription).post()
            }
        }
    }
}

/// The footer of a card that this iPhone can only deny over Wi-Fi: its answers, then the receipt.
struct RequestsDenialFooter<Answers: View>: View {
    let receipt: RequestsLocalReceipt
    let macName: String
    var note: String?
    let done: () -> Void
    @ViewBuilder let answers: () -> Answers

    var body: some View {
        switch receipt {
        case .sending:
            ProgressView("Sending denial…").font(.subheadline).frame(minHeight: 44)
        case .denied:
            DecisionOutcomeLabel(outcome: QuestionOutcome(text: "Denied · Confirmed by \(macName)", tone: .denied))
            if let note { Text(verbatim: note).font(.footnote).foregroundStyle(R9.mut) }
            Button("Done", action: done).buttonStyle(R9SecondaryButtonStyle())
        case .failed(let message):
            Text(verbatim: message).font(.footnote).foregroundStyle(R9.bad)
            answers()
            // The request can be gone on the Mac: without this the held card could never leave.
            Button("Close", action: done).buttonStyle(DecisionTextButtonStyle())
        case .idle:
            answers()
        }
    }
}
