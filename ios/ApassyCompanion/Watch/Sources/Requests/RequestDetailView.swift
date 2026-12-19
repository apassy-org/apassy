import ApassyVaultKit
import SwiftUI

/// A2: one access request. The facts come first, the answers after them, so the owner scrolls past
/// every scope fact (Digital Crown) before answering. The result takes the place of the buttons.
struct RequestDetailView: View {
    let model: WatchAppModel
    let id: String
    @Environment(\.watchSampleNote) private var sampleNote

    private var requests: WatchRequestsModel { model.requests }

    var body: some View {
        Group {
            if let request = requests.request(id) {
                // Redraws by itself only at the expiry and at the end of the wait for the Mac. The
                // timeline only triggers the redraw: its first date is the future expiry, so the
                // phase always uses the real time.
                TimelineView(.explicit(requests.deadlines(for: id))) { _ in
                    detail(request, phase: requests.currentPhase(for: id))
                }
            } else {
                ContentUnavailableView {
                    Label(WatchRequestText.unavailable, systemImage: "clock")
                }
            }
        }
        .navigationTitle("Request")
        // A confirmed answer from this watch, Allowed or Denied alike; none for an outcome first
        // seen in the list.
        .sensoryFeedback(.success, trigger: requests.isConfirmedHere(id)) { old, new in !old && new }
    }

    private func detail(_ request: RelayAccessRequest, phase: WatchRequestPhase) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                RequestFactsView(request: request)
                AnswerControlsView(
                    request: request, phase: phase,
                    onAnswer: { choice in requests.answer(id, choice: choice) },
                    onDone: { model.path.removeAll() })
                if let sampleNote {
                    Text(sampleNote)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                NavigationLink(value: WatchRoute.identities(id)) {
                    Text("Exact identities")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            // The margins of watchOS: the text keeps clear of the rounded edges of the screen.
            .scenePadding(.horizontal)
        }
        .defaultScrollAnchor(WatchLaunch.scrollAnchor)
    }
}

/// A run question (ADR 0051, "The watch card"): the agent, the Mac and the time when it expires, the
/// Production badge and the warnings, then the facts, then the answers. The card opens when the
/// screen appears; there is no answer before its facts. While the app is inactive or in Always On,
/// the command, the folder and the items are hidden.
struct RunDetailView: View {
    let model: WatchAppModel
    let id: String
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.isLuminanceReduced) private var isLuminanceReduced

    private var runs: WatchRunsModel { model.requests.runs }

    var body: some View {
        Group {
            if let run = runs.run(id) {
                // Redraws by itself only at the expiry and at the end of the wait for the Mac.
                TimelineView(.explicit(runs.deadlines(for: id))) { _ in
                    content(run, phase: runs.currentPhase(for: id))
                }
            } else {
                ContentUnavailableView {
                    Label(WatchRunText.unavailable, systemImage: "clock")
                }
            }
        }
        .navigationTitle("Run")
        // Opens the card, and again when the Mac changed the run (another digest).
        .task(id: runs.run(id)?.digest) { await runs.open(id) }
        .sensoryFeedback(.success, trigger: runs.isConfirmedHere(id)) { old, new in !old && new }
        // Leaving the screen ends the confirmation; nothing was signed.
        .onDisappear { runs.cancelConfirmation(id) }
    }

    /// The facts are hidden while the screen is not in front of the owner.
    private var isHidden: Bool { scenePhase != .active || isLuminanceReduced }

    @ViewBuilder
    private func content(_ run: WatchRun, phase: WatchRunPhase) -> some View {
        if phase == .confirm {
            RunConfirmView(
                run: run, hidden: isHidden,
                onConfirm: { runs.confirmAllowOnce(id) },
                onCancel: { runs.cancelConfirmation(id) })
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    RunHeaderView(run: run)
                    Divider()
                    if isHidden {
                        Text(WatchRunText.redacted)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else if let card = runs.card(for: id) {
                        RunFactsView(card: card)
                    } else if let failure = runs.openFailures[id] {
                        Text(verbatim: failure)
                            .font(.footnote)
                    }
                    RunAnswerControlsView(
                        run: run, phase: phase, handoff: runs.handoff[id], hidden: isHidden,
                        onDeny: { runs.deny(id) },
                        onAllowOnce: { runs.allowOnce(id) },
                        onOpenOnIPhone: { Task { await runs.openOnIPhone(id) } },
                        onDone: { model.path.removeAll() })
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                // The margins of watchOS: the text keeps clear of the rounded edges of the screen.
                .scenePadding(.horizontal)
            }
            .defaultScrollAnchor(WatchLaunch.scrollAnchor)
        }
    }
}

/// The second tap (ADR 0051 decision 5): Allow Once on a production run, or on a run with a
/// serious warning, shows the warnings and the Production badge again, with Confirm and Cancel.
/// Confirm starts the one check of the wrist; Cancel signs and sends nothing.
struct RunConfirmView: View {
    let run: WatchRun
    /// Inactive or Always On: the warnings are hidden, and Confirm is off.
    let hidden: Bool
    let onConfirm: () -> Void
    let onCancel: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text(WatchRunText.confirmTitle)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: "\(WatchRunText.title(run)) \(WatchRunText.onMac(run)).")
                    .font(.footnote)
                    .privacySensitive()
                if run.production == true {
                    ProductionBadge()
                }
                if hidden {
                    Text(WatchRunText.redacted)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    RunWarningsView(warnings: run.policy?.warnings ?? [])
                        .privacySensitive()
                }
                Text(WatchRunText.allowFootnote)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button(action: onConfirm) {
                    Text(WatchRunText.confirm)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(hidden)
                Button(action: onCancel) {
                    Text(WatchRunText.cancel)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .scenePadding(.horizontal)
        }
        .navigationTitle("Confirm")
    }
}

#Preview("Request") {
    WatchRootView(model: WatchPreview.model(.detail))
}

#Preview("Deny only") {
    WatchRootView(model: WatchPreview.model(.denyonly))
}

#Preview("Allowed") {
    WatchRootView(model: WatchPreview.model(.allowed))
}

#Preview("Run") {
    WatchRootView(model: WatchPreview.model(.run))
}

#Preview("Run, second tap") {
    WatchRootView(model: WatchPreview.model(.runconfirm))
}
