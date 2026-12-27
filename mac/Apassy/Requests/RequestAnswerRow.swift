import ApassyMacKit
import SwiftUI

/// The answers of a request in their fixed places: Allow, or the Touch ID that allows, then how
/// long the answer counts, then Deny. Deny does not move when a check starts or ends, so a click
/// meant for it never lands on another answer.
struct RequestAnswerRow<Allow: View>: View {
    let model: QuestionsModel
    let question: Question
    /// Nil when the only answer is for one time.
    let durations: RequestDurations?
    /// What a touch gives while the automatic check waits.
    let automaticTitle: String
    /// The title of a check that the owner started with Allow.
    let checkTitle: String
    let simulatedTouchID: Bool
    /// The longer answer that the owner chose, while its check runs. The parent keeps it, because
    /// this row goes away while Apassy waits for the core.
    @Binding var chosen: RequestDurations.Entry?
    @ViewBuilder let allow: Allow

    var body: some View {
        // The glyph stays first in this stack for every state: a new Touch ID view would end the
        // check that waits.
        HStack(spacing: DS.s3) {
            if let check = model.tray.check, check.method == .touchID {
                TouchIDGlyph(
                    check: check, model: model,
                    label: model.tray.state == .answers ? automaticTitle : touchTitle, simulated: simulatedTouchID
                )
            }
            if case .touch(let check) = model.tray.state {
                OwnerCheckStrip(check: check, model: model, title: touchTitle)
            } else {
                if let touch = model.tray.automaticTouch {
                    TouchToAllow(check: touch, model: model, title: automaticTitle)
                } else {
                    allow
                }
                Spacer(minLength: DS.s2)
                HStack(spacing: DS.s2) {
                    if let durations {
                        PullDown(
                            durations: durations,
                            // A longer answer waits for the same targets as Allow.
                            isEnabled: model.tray.state == .answers && question.answers.once && !model.isSending
                                && !model.unseenTargets.contains(question.id),
                            open: { model.durationMenuDidOpen(for: question) },
                            dismiss: { Task { await model.durationMenuDidClose(for: question) } },
                            select: select
                        )
                        .fixedSize()
                    }
                    Button("Deny") { Task { await model.answer(.deny, for: question) } }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .fixedSize()
                        .help("Deny (⌘⌫)")
                        .disabled(model.isSending)
                }
            }
        }
        .onChange(of: model.tray.state == .answers, initial: true) { _, isWaiting in
            if isWaiting { chosen = nil }
        }
    }

    private var touchTitle: String {
        guard let chosen else { return checkTitle }
        return RequestDurations.touchTitle(chosen, project: question.project?.label)
    }

    private func select(_ entry: RequestDurations.Entry) {
        chosen = entry
        Task {
            switch entry.choice {
            case .once: await model.answer(.once, for: question)
            case .project(let scope): await model.answer(.inProject, scope: scope, for: question)
            case .card(let index): await model.answer(.once, choice: index, for: question)
            }
        }
    }
}
