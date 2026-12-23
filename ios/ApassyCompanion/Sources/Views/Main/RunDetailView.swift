import ApassyCompanionKit
import SwiftUI

/// A run of the Mac on this Wi-Fi as a decision: the same page as a question through the relay
/// (`DecisionPage`), with the answers that the companion has: Allow once, Allow and remember (when
/// the Mac offers it), Deny.
///
/// The view keeps the run as the owner opened it and sends that run's digest. When the inbox
/// later shows another digest for the same run, the view shows the new run and Allow stays off
/// until the owner confirms that they read it (`RunSnapshot`), so the owner never approves
/// something that the screen did not show. The confirmation is in the notice above the run, not in
/// the bar: a second tap on it must never land on an approval.
struct RunDetailView: View {
    /// A sheet of the companion's Inbox, or a screen pushed in Decisions.
    enum Presentation {
        case sheet
        case pushed
    }

    let session: SessionModel
    let presentation: Presentation
    @State private var snapshot: RunSnapshot
    @State private var phase = Phase.idle
    @State private var approvals = 0
    @State private var denials = 0
    @State private var failures = 0
    @State private var tapGuard = AnswerGuard()
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(session: SessionModel, run: PendingRun, presentation: Presentation = .sheet) {
        self.session = session
        self.presentation = presentation
        _snapshot = State(initialValue: RunSnapshot(run))
    }

    private static let topID = "top"
    private static let changedText =
        "The Mac changed this run. The new version is shown. Read it again before you allow it."

    enum Action: Equatable {
        case deny
        case approve
        case approveAndRemember
    }

    enum Phase: Equatable {
        case idle
        case working(Action)
        case done(String, approved: Bool)
        case failed(String)

        var isWorking: Bool {
            if case .working = self { return true }
            return false
        }

        var isDone: Bool {
            if case .done = self { return true }
            return false
        }
    }

    /// The run on the screen.
    private var shown: PendingRun { snapshot.run }

    /// The run that the Mac has now for this ID, or nil.
    private var live: PendingRun? { session.run(id: snapshot.run.id) }

    private var availability: RunSnapshot.Availability { snapshot.availability(live: live) }

    /// The run still waits, and this iPhone did not answer it.
    private var canAnswer: Bool { availability != .gone && !phase.isDone }

    private var isBusy: Bool { phase.isWorking || phase.isDone }

    private var canApprove: Bool { snapshot.canApprove(live: live) && !isBusy }

    private var canDeny: Bool { snapshot.canDeny(live: live) && !isBusy }

    /// The owner has not read the version on the screen yet.
    private var showsReviewNotice: Bool {
        snapshot.needsReview || availability == .changed
    }

    /// When the Mac ends the run, from the run on the Mac now: the snapshot's own seconds are from
    /// when it was taken, while `fetchedAt` moves with each poll.
    private var deadline: Date? {
        let run = live ?? shown
        guard availability != .gone, !phase.isDone, let fetchedAt = session.fetchedAt,
            let waited = run.waitingSeconds
        else { return nil }
        return fetchedAt.addingTimeInterval(TimeInterval(max(0, session.approvalTimeout - max(0, waited))))
    }

    var body: some View {
        switch presentation {
        case .sheet:
            NavigationStack {
                content
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button(role: .close) { dismiss() }
                                .disabled(phase.isWorking)
                        }
                    }
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
            .interactiveDismissDisabled(phase.isWorking)
        case .pushed:
            content
                .navigationBarBackButtonHidden(phase.isWorking)
                // The answers take the place of the tab bar.
                .toolbar(.hidden, for: .tabBar)
        }
    }

    private var content: some View {
        let agent = AgentName.display(shown.agent)
        return ScrollViewReader { proxy in
            DecisionPage(title: "Command request", device: session.macName, deadline: deadline) {
                DecisionHeader(
                    agent: agent, tile: .symbol("terminal"),
                    sentence: canAnswer ? "Allow \(agent) to run a command?" : "\(agent) asked to run a command",
                    detail: CommandDisplay.folderTail(shown.cwd))
                    .id(Self.topID)
                changedNotice
                fields
            } actions: {
                answers
            }
            // A tap meant for the list must not answer this run.
            .onAppear { tapGuard.arm(now: Date()) }
            // The digest of the run on the Mac decides. The time left changes each poll and is
            // not part of it. `initial: true` also checks the first appearance: a poll can land
            // between the last inbox render (the run that the row passed in) and the view's
            // first body, and then the digest never changes again while the view is open, so
            // a plain `onChange` would leave the old run on the screen with no way to confirm.
            // `observe` returns true only when the digest differs, so the scroll and the
            // announcement run for a real change and not for an unchanged first appearance.
            .onChange(of: live?.digest, initial: true) {
                if snapshot.observe(live) {
                    tapGuard.arm(now: Date())
                    withAnimation(reduceMotion ? nil : .snappy) { proxy.scrollTo(Self.topID, anchor: .top) }
                    AccessibilityNotification.Announcement(Self.changedText).post()
                }
            }
        }
        .sensoryFeedback(.success, trigger: approvals)
        .sensoryFeedback(.impact(flexibility: .soft), trigger: denials)
        .sensoryFeedback(.error, trigger: failures)
    }

    // MARK: Fields

    @ViewBuilder
    private var changedNotice: some View {
        if availability != .gone, showsReviewNotice {
            VStack(spacing: 8) {
                DecisionNotice(
                    tone: .warning, title: "The Mac changed this run",
                    text: "The new version is shown below. Read it again, then confirm, before you allow it.")
                if snapshot.needsReview && availability == .current && !isBusy {
                    Button {
                        withAnimation(reduceMotion ? nil : .snappy) { snapshot.confirmReading() }
                        tapGuard.arm(now: Date())
                    } label: {
                        Label("I have read the new version", systemImage: "checkmark")
                    }
                    .buttonStyle(R9SecondaryButtonStyle())
                }
            }
        }
    }

    @ViewBuilder
    private var fields: some View {
        if !shown.risk.isEmpty {
            DecisionNotice(tone: .warning, title: "Check before you allow", text: shown.risk)
        }
        if !shown.purpose.isEmpty { DecisionText("Purpose", shown.purpose) }
        VStack(alignment: .leading, spacing: 4) {
            DecisionText(
                "You asked",
                shown.userRequest.isEmpty ? "The Mac has no request text for this run." : shown.userRequest)
            if !shown.userRequest.isEmpty, !shown.requestSource.isEmpty {
                DecisionNote(text: "Source: \(shown.requestSource)")
            }
        }
        if !shown.agentRequest.isEmpty && shown.agentRequest != shown.userRequest {
            DecisionText("The agent says", shown.agentRequest)
        }
        DecisionCommand(line: CommandDisplay.line(shown.command), folder: shown.cwd)
        if !shown.envNames.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                R9SectionHeader("Variables")
                VariableCapsules(names: shown.envNames)
                DecisionNote(text: "Names only. Apassy never sends a value to this iPhone.")
            }
        }
        VStack(spacing: 0) {
            DecisionDivider()
            DecisionFact("Agent", shown.agent)
            DecisionFact("Asked on", session.macName)
        }
    }

    // MARK: Answers

    @ViewBuilder
    private var answers: some View {
        if case .done(let text, let approved) = phase {
            DecisionOutcomeBar(outcome: QuestionOutcome(text: text, tone: approved ? .allowed : .denied))
        } else if availability == .gone {
            DecisionOutcomeBar(
                outcome: QuestionOutcome(text: "Decided on your Mac, or the time ran out", tone: .neutral))
        } else {
            if case .failed(let message) = phase {
                DecisionNotice(
                    tone: .failure, title: "Answer not confirmed",
                    text: "\(message)\nYou can also answer on \(session.macName).")
            }
            // The answer with the least authority is the main one. The approval key asks for the
            // owner check at every approval.
            Button { perform(.approve) } label: {
                label(
                    "Allow once with \(OwnerCheckName.current.name)", symbol: OwnerCheckName.current.symbol,
                    action: .approve)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(!canApprove)
            if let offer = shown.remember {
                Button { perform(.approveAndRemember) } label: {
                    label("Allow and remember", symbol: OwnerCheckName.current.symbol, action: .approveAndRemember)
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .disabled(!canApprove)
                DecisionNote(
                    text: "Allow and remember teaches \(offer.pattern) (\(offer.approvals) of \(offer.needed)).")
            }
            Button(role: .destructive) { perform(.deny) } label: { label("Deny", action: .deny) }
                .buttonStyle(DecisionTextButtonStyle())
                .disabled(!canDeny)
        }
    }

    @ViewBuilder
    private func label(_ title: String, symbol: String? = nil, action: Action) -> some View {
        if phase == .working(action) {
            ProgressView().accessibilityLabel(title)
        } else if let symbol {
            Label(title, systemImage: symbol)
        } else {
            Text(title)
        }
    }

    private func perform(_ action: Action) {
        guard action == .deny ? canDeny : canApprove, tapGuard.accepts(now: Date()) else { return }
        let run = shown
        phase = .working(action)
        Task {
            do {
                switch action {
                case .deny:
                    try await session.deny(run)
                    finish("Denied", approved: false)
                case .approve:
                    _ = try await session.approve(run, remember: false)
                    finish("Allowed", approved: true)
                case .approveAndRemember:
                    let outcome = try await session.approve(run, remember: true)
                    finish(outcome == .approvedAndRemembered ? "Allowed and remembered" : "Allowed", approved: true)
                }
            } catch is CancellationError {
                phase = .idle
            } catch {
                phase = .failed(error.localizedDescription)
                failures += 1
            }
        }
    }

    /// Show the result in the bar, give the haptic, and close the view a moment later.
    private func finish(_ text: String, approved: Bool) {
        withAnimation(reduceMotion ? nil : .bouncy) {
            phase = .done(text, approved: approved)
        }
        if approved { approvals += 1 } else { denials += 1 }
        Task {
            try? await Task.sleep(for: .seconds(1.2))
            dismiss()
        }
    }
}

#if DEBUG
    #Preview("Run") {
        RunDetailView(session: .preview(), run: PreviewData.migrateRun)
    }

    #Preview("Run with a long command") {
        RunDetailView(session: .preview(), run: PreviewData.quotedRun)
    }

    #Preview("Run in Decisions") {
        NavigationStack {
            RunDetailView(session: .preview(), run: PreviewData.migrateRun, presentation: .pushed)
        }
    }
#endif
