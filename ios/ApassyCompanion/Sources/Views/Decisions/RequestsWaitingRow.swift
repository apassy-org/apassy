import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI

/// Navigation and answers are sibling controls; tapping one never activates another.
struct RequestsWaitingRow: View {
    let model: QuestionsModel
    let question: RemoteQuestion
    let now: Date
    /// How it ended, when the history has no row for it; nil while it waits.
    var ended: QuestionOutcome?
    @State private var tapGuard = AnswerGuard()
    @State private var commentQuestion: RemoteQuestion?

    private var actions: RequestListActions { model.listActions(for: question, now: now) }
    private var delivery: QuestionsModel.Delivery? { model.delivery(for: question) }
    private var isSending: Bool { delivery == .sending }
    private var hasReceipt: Bool {
        if isSending { return true }
        if case .sent = delivery { return true }
        return model.receiptQuestions.contains { $0.requestIdentity == question.requestIdentity }
            && model.outcome(for: question) != nil
    }
    private var status: String? {
        if isSending { return "Sending answer…" }
        return model.outcome(for: question)?.text ?? model.deliveryText(for: question)
    }

    var body: some View {
        R9Card {
            RequestsRowLink(route: .question(question.requestIdentity)) {
                RequestsRowSummary(
                    tile: .credential(title),
                    title: title,
                    requester: question.card.map { AgentName.display($0.run.agent) },
                    project: question.card?.question.project?.label,
                    vault: question.vaultName,
                    device: question.askerName,
                    deadline: hasReceipt || ended != nil ? nil : Date(timeIntervalSince1970: TimeInterval(question.expiresAt))
                ) {
                    if let card = question.card {
                        RequestCardFacts(summary: RequestSummary(card, vault: question.vaultName))
                        if let text = DecisionWords.unconfirmedNotice(card) { RequestCardWarning(text: text) }
                    } else {
                        Label("This question could not be read", systemImage: "lock.trianglebadge.exclamationmark")
                            .font(.subheadline).foregroundStyle(R9.mut)
                    }
                }
            }
            RequestsCardFooter {
                if hasReceipt {
                    receipt
                } else if let ended {
                    DecisionOutcomeLabel(outcome: ended)
                } else {
                    answers
                }
            }
        }
        .onAppear { tapGuard.arm(now: .now) }
        .onChange(of: question.card) { _, _ in tapGuard.arm(now: .now) }
        .onChange(of: status) { _, value in announce(value) }
        .sheet(item: $commentQuestion) { snapshot in
            DismissCommentSheet { answer in
                Task { await model.send(.init(answer: answer, label: "Dismiss with comment", destructive: true), for: snapshot) }
            }
        }
    }

    /// A capture uses no credential, so its card names the new value.
    private var title: String {
        guard let card = question.card, card.question.items.isEmpty else { return question.credentialTitle }
        return RequestSummary(card, vault: question.vaultName).credentials.first?.name ?? question.credentialTitle
    }

    // MARK: Answers

    @ViewBuilder
    private var answers: some View {
        if case .failed(let message) = delivery {
            Text(verbatim: message).font(.footnote).foregroundStyle(R9.bad)
        }
        if let card = question.card {
            let bar = AnswerBar.make(for: card)
            let approvals = [bar.primary, bar.secondaryApproval].compactMap { $0 }
            if let note = bar.labelNote { DecisionNote(text: note) }
            if approvals.count > 1 {
                // "Allow as dev" and "Allow as prod" are two different statements, so neither is
                // the main one, and the denials get a row of their own.
                DecisionButtonRow {
                    ForEach(approvals) { choice in approveButton(choice, card).buttonStyle(R9SecondaryButtonStyle()) }
                }
                DecisionButtonRow {
                    denyButton(bar.deny, card).buttonStyle(DecisionTextButtonStyle())
                    denyWithComment.buttonStyle(DecisionTextButtonStyle())
                }
            } else {
                DecisionButtonRow {
                    denyButton(bar.deny, card).buttonStyle(R9SecondaryButtonStyle())
                    ForEach(approvals) { choice in approveButton(choice, card).buttonStyle(R9PrimaryButtonStyle()) }
                }
                denyWithComment.buttonStyle(DecisionTextButtonStyle())
            }
        } else {
            DecisionNote(text: "Answer it on \(question.askerName).")
        }
    }

    // The identifiers are the names that the UI tests look for; VoiceOver reads the labels.
    private func approveButton(_ choice: AnswerBar.Choice, _ card: QuestionCard) -> some View {
        let label = DecisionWords.label(choice, card: card, short: true)
        return Button { send(choice) } label: {
            Label(label, systemImage: OwnerCheckName.current.symbol)
        }
        .disabled(!actions.canDeny)
        .accessibilityLabel("\(label), \(question.credentialTitle)")
        .accessibilityHint(
            QuestionsModel.asksEveryTime(card) ? "Asks for \(OwnerCheckName.current.name)" : "")
        .accessibilityIdentifier("\(choice.label) \(question.credentialTitle)")
    }

    private func denyButton(_ choice: AnswerBar.Choice, _ card: QuestionCard) -> some View {
        Button(role: .destructive, action: deny) { Text(DecisionWords.label(choice, card: card)) }
            .disabled(!actions.canDeny)
            .accessibilityLabel("Deny, \(question.credentialTitle)")
            .accessibilityIdentifier("\(choice.label) \(question.credentialTitle)")
    }

    private var denyWithComment: some View {
        Button {
            guard tapGuard.accepts(now: .now), actions.canDeny else { return }
            commentQuestion = question
        } label: {
            Text("Deny with comment")
        }
        .disabled(!actions.canDeny)
        .accessibilityLabel("Deny with comment, \(question.credentialTitle)")
    }

    // MARK: Receipt

    @ViewBuilder
    private var receipt: some View {
        if isSending {
            ProgressView("Sending answer…").font(.subheadline).frame(minHeight: 44)
        } else if let status {
            DecisionOutcomeLabel(
                outcome: model.outcome(for: question) ?? QuestionOutcome(text: status, tone: .neutral))
        }
        if question.settle != nil {
            Text("Execution: Not reported").font(.footnote).foregroundStyle(R9.mut)
        }
        DecisionButtonRow {
            if model.needsConfirmation(for: question) { CheckAgainButton(model: model) }
            Button("Done") { model.dismissReceipt(for: question) }
                .buttonStyle(R9SecondaryButtonStyle())
                .disabled(isSending)
        }
    }

    private func deny() {
        guard tapGuard.accepts(now: .now), actions.canDeny, let card = question.card else { return }
        Task { await model.send(AnswerBar.make(for: card).deny, for: question) }
    }

    private func send(_ choice: AnswerBar.Choice) {
        guard tapGuard.accepts(now: .now), actions.canDeny else { return }
        Task { await model.send(choice, for: question) }
    }

    private func announce(_ value: String?) {
        if let value { AccessibilityNotification.Announcement(value).post() }
    }
}

/// A connect request in the queue (card v2 `kind = connect`): "<name> wants to connect", the Mac,
/// the code, the time left, and Deny / Allow. Allow asks for Face ID, as "Allow once" of a run.
struct ConnectRequestRow: View {
    let model: QuestionsModel
    let question: RemoteQuestion
    let connect: ConnectRequestCard
    let now: Date
    /// How it ended; the history has no connect requests. Nil while it waits.
    var ended: QuestionOutcome?
    @State private var tapGuard = AnswerGuard()

    private var delivery: QuestionsModel.Delivery? { model.delivery(for: question) }
    private var isSending: Bool { delivery == .sending }
    private var status: String? {
        if isSending { return "Sending answer…" }
        return model.outcome(for: question)?.text ?? model.deliveryText(for: question)
    }
    private var hasReceipt: Bool {
        if isSending { return true }
        if case .sent = delivery { return true }
        return model.receiptQuestions.contains { $0.requestIdentity == question.requestIdentity }
            && model.outcome(for: question) != nil
    }

    var body: some View {
        R9Card {
            RequestsRowLink(route: .question(question.requestIdentity)) {
                RequestsRowSummary(
                    tile: .symbol("link"),
                    title: question.credentialTitle, requester: nil, project: nil,
                    vault: question.vaultName, device: connect.macName,
                    deadline: hasReceipt || ended != nil ? nil : Date(timeIntervalSince1970: TimeInterval(question.expiresAt))
                ) {
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Text("Code").font(.subheadline).foregroundStyle(R9.mut)
                        Text(verbatim: connect.code).font(.body.monospaced()).tracking(2).foregroundStyle(R9.fg)
                    }
                    Label {
                        Text(verbatim: QuestionsModel.connectCodeWarning(code: connect.code)).foregroundStyle(R9.fg)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle").foregroundStyle(R9.warn)
                            .accessibilityLabel("Warning")
                    }
                    .font(.subheadline)
                    // A program on a computer gets the code: that is a warning.
                    Text(verbatim: connect.returnsTo ?? "Destination unknown")
                        .font(.subheadline)
                        .foregroundStyle(connect.localRedirect || connect.returnsTo == nil ? R9.warn : R9.fg)
                }
            }
            RequestsCardFooter {
                if hasReceipt {
                    if isSending {
                        ProgressView("Sending answer…").font(.subheadline).frame(minHeight: 44)
                    } else if let status {
                        DecisionOutcomeLabel(
                            outcome: model.outcome(for: question) ?? QuestionOutcome(text: status, tone: .neutral))
                    }
                    DecisionButtonRow {
                        if model.needsConfirmation(for: question) { CheckAgainButton(model: model) }
                        Button("Done") { model.dismissReceipt(for: question) }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .disabled(isSending)
                    }
                } else if let ended {
                    DecisionOutcomeLabel(outcome: ended)
                } else {
                    if case .failed(let message) = delivery {
                        Text(verbatim: message).font(.footnote).foregroundStyle(R9.bad)
                    }
                    DecisionButtonRow {
                        Button("Deny", role: .destructive) { answer(allow: false) }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .accessibilityLabel("Deny \(connect.clientName)")
                        Button { answer(allow: true) } label: {
                            Label("Allow", systemImage: OwnerCheckName.current.symbol)
                        }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .accessibilityLabel("Allow \(connect.clientName) with \(OwnerCheckName.current.name)")
                    }
                    .disabled(!model.canAnswerConnect(question, now: now))
                }
            }
        }
        .onAppear { tapGuard.arm(now: .now) }
        .onChange(of: question.connect) { _, _ in tapGuard.arm(now: .now) }
        .onChange(of: status) { _, value in
            if let value { AccessibilityNotification.Announcement(value).post() }
        }
        .accessibilityIdentifier("connect.request.\(connect.id)")
    }

    private func answer(allow: Bool) {
        guard tapGuard.accepts(now: .now), model.canAnswerConnect(question, now: .now) else { return }
        Task { await model.answerConnect(allow: allow, for: question) }
    }
}
