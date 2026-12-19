import ApassyVaultKit
import SwiftUI

/// The answers of a request and their state (A2 items 9 and 10, A3, A4). Allow once and Deny span
/// the width, have the same height, and are apart; only Allow once is prominent, and neither is
/// selected when the screen opens. Deny never needs a check of the wrist.
struct AnswerControlsView: View {
    let request: RelayAccessRequest
    let phase: WatchRequestPhase
    let onAnswer: (AccessChoice) -> Void
    let onDone: () -> Void
    /// Wrist down (Always On): the buttons look unavailable.
    @Environment(\.isLuminanceReduced) private var isLuminanceReduced

    var body: some View {
        let card = request.card
        let offersAllow = WatchRequestRules.offersAllowOnce(card)
        VStack(alignment: .leading, spacing: 10) {
            switch phase {
            case .decide(let allowOnce, let notes):
                ForEach(notes.indices, id: \.self) { index in
                    Text(verbatim: notes[index])
                        .font(.footnote)
                        .privacySensitive()
                }
                buttons(allowOnce: allowOnce, enabled: !isLuminanceReduced)
                if allowOnce { footnote }
            case .checkingWrist:
                Label(WatchRequestText.checkingWrist, systemImage: "applewatch")
                    .font(.footnote)
                buttons(allowOnce: true, enabled: false)
                footnote
            case .sending:
                HStack(spacing: 6) {
                    ProgressView()
                        .frame(width: 20, height: 20)
                    Text(WatchRequestText.sending)
                }
            case .sent:
                Text(verbatim: WatchRequestText.sent(card))
                    .privacySensitive()
                buttons(allowOnce: offersAllow, enabled: false)
            case .notConfirmed:
                Text(verbatim: WatchRequestText.notConfirmed(card))
                    .privacySensitive()
                buttons(allowOnce: offersAllow, enabled: false)
            case .ended:
                Text(verbatim: WatchRequestText.ended(card))
                    .privacySensitive()
            case .expired:
                Text(WatchRequestText.expired)
                buttons(allowOnce: offersAllow, enabled: false)
            case .result(let result):
                AnswerResultView(result: result, mac: WatchRequestText.mac(card), onDone: onDone)
            case .unavailable:
                Text(WatchRequestText.unavailable)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func buttons(allowOnce: Bool, enabled: Bool) -> some View {
        VStack(spacing: 10) {
            if allowOnce {
                Button {
                    onAnswer(.allow_once)
                } label: {
                    Text("Allow once")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
            Button(role: .destructive) {
                onAnswer(.deny)
            } label: {
                Text("Deny")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
        }
        .disabled(!enabled)
    }

    private var footnote: some View {
        Text(WatchRequestText.allowFootnote)
            .font(.footnote)
            .foregroundStyle(.secondary)
    }
}

/// The answers of a run and their state (ADR 0051, "The watch card"), after its facts. Deny first,
/// then Allow Once when the signed policy allows it, then Open on iPhone. Deny never needs a check
/// of the wrist; neither answer is selected when the screen opens. A run that is not open has no
/// answer.
struct RunAnswerControlsView: View {
    let run: WatchRun
    let phase: WatchRunPhase
    let handoff: WatchRunHandoffState?
    /// The facts are hidden (the scene is not active, or Always On): the buttons are off too, with
    /// the one condition of `RunDetailView`, so nothing is answered without its facts.
    let hidden: Bool
    let onDeny: () -> Void
    let onAllowOnce: () -> Void
    let onOpenOnIPhone: () -> Void
    let onDone: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            switch phase {
            case .loading:
                ProgressView()
            case .problem(let message):
                Text(verbatim: message)
                    .font(.footnote)
            case .openOnIPhoneOnly(let notes):
                notesView(notes)
                openOnIPhoneButton(enabled: !hidden)
            case .decide(let allowOnce, let notes):
                notesView(notes)
                buttons(allowOnce: allowOnce, enabled: !hidden)
                if allowOnce { footnote }
            case .confirm:
                // The confirmation screen takes the place of the card (`RunDetailView`).
                EmptyView()
            case .checkingWrist:
                Label(WatchRequestText.checkingWrist, systemImage: "applewatch")
                    .font(.footnote)
                buttons(allowOnce: true, enabled: false)
            case .sending:
                HStack(spacing: 6) {
                    ProgressView()
                        .frame(width: 20, height: 20)
                    Text(WatchRequestText.sending)
                }
            case .sent:
                Text(WatchRunText.sent)
            case .notConfirmed:
                Text(verbatim: WatchRunText.notConfirmed(run))
                    .privacySensitive()
            case .answerElsewhere(let message):
                Text(verbatim: message)
                    .font(.footnote)
                openOnIPhoneButton(enabled: !hidden)
            case .ended:
                Text(verbatim: WatchRunText.ended(run))
                    .privacySensitive()
            case .expired:
                Text(WatchRunText.expired)
            case .result(let result):
                RunResultView(result: result, mac: WatchRunText.mac(run), onDone: onDone)
            case .unavailable:
                Text(WatchRunText.unavailable)
            }
            handoffLine
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func notesView(_ notes: [String]) -> some View {
        ForEach(notes.indices, id: \.self) { index in
            Text(verbatim: notes[index])
                .font(.footnote)
                .privacySensitive()
        }
    }

    private func buttons(allowOnce: Bool, enabled: Bool) -> some View {
        VStack(spacing: 10) {
            Button(role: .destructive, action: onDeny) {
                Text(WatchRunText.deny)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            if allowOnce {
                Button(action: onAllowOnce) {
                    Text(WatchRunText.allowOnce)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
            openOnIPhoneButton(enabled: enabled)
        }
        .disabled(!enabled)
    }

    private func openOnIPhoneButton(enabled: Bool) -> some View {
        Button(action: onOpenOnIPhone) {
            Label(WatchRunText.openOnIPhone, systemImage: "iphone")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .disabled(!enabled || handoff == .sending)
    }

    @ViewBuilder
    private var handoffLine: some View {
        switch handoff {
        case .sending?:
            Text(WatchRequestText.sending)
                .font(.footnote)
        case .sent?:
            Text(WatchRunText.handoffSent)
                .font(.footnote)
        case .failed(let message)?:
            Text(verbatim: message)
                .font(.footnote)
                .privacySensitive()
        case nil:
            EmptyView()
        }
    }

    private var footnote: some View {
        Text(WatchRunText.allowFootnote)
            .font(.footnote)
            .foregroundStyle(.secondary)
    }
}
