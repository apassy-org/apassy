import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI

/// Navigation and answers are sibling controls; tapping one never activates another.
struct RequestsWaitingRow: View {
    let model: QuestionsModel
    let question: RemoteQuestion
    let now: Date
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
        VStack(alignment: .leading, spacing: 12) {
            RequestsRowLink(route: .question(question.requestIdentity)) {
                RequestsRowSummary(
                    title: question.credentialTitle,
                    requester: question.card.map { AgentName.display($0.run.agent) },
                    project: question.card?.question.project?.label,
                    vault: question.vaultName ?? "Not reported",
                    device: question.askerName
                ) {
                    if let card = question.card {
                        Text("\(card.question.action.label) · \(Decisions.environment(card.question.items))")
                            .font(.subheadline.weight(.medium))
                        if card.question.items.contains(where: { $0.production && !$0.unconfirmed }) {
                            DecisionTag(text: "Production", tint: .red)
                        }
                        if card.question.items.count > 1 {
                            Text(card.question.items.map(\.name).joined(separator: ", "))
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                        // The agent's reason and the owner's own words come before the command, so
                        // the owner can tell what the request is for without reading shell code.
                        // The full command stays on the row: the reason is the agent's claim, the
                        // command is what runs.
                        if !card.run.purpose.isEmpty {
                            Text(verbatim: "Purpose: \(card.run.purpose)")
                                .font(.body).lineLimit(4)
                        }
                        if !card.run.userRequest.isEmpty {
                            Text(verbatim: "You asked: \(card.run.userRequest)")
                                .font(.subheadline).foregroundStyle(.secondary).lineLimit(3)
                        }
                        if actions.canAllowOnce { Text("Access: This request only").font(.subheadline) }
                        Text(CommandDisplay.line(card.run.command))
                            .font(.footnote.monospaced()).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Label("This question could not be read", systemImage: "lock.trianglebadge.exclamationmark")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    if !hasReceipt {
                        Text("\(Decisions.clock(question.secondsLeft(now: now))) left")
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                            .accessibilityLabel("Expires at \(Date(timeIntervalSince1970: TimeInterval(question.expiresAt)).formatted(date: .omitted, time: .shortened))")
                    }
                }
            }
            if hasReceipt {
                VStack(alignment: .leading, spacing: 6) {
                    if isSending {
                        ProgressView("Sending answer…")
                    } else if let status {
                        Label(status, systemImage: receiptSymbol).font(.subheadline.weight(.medium))
                    }
                    if question.settle != nil {
                        Text("Execution: Not reported").font(.footnote).foregroundStyle(.secondary)
                    }
                }
                RequestsCardButtons {
                    if model.needsConfirmation(for: question) {
                        Button(action: refresh) { Text("Check Again") }
                            .decisionButton(.secondary)
                    }
                    Button(action: dismissReceipt) { Text("Done") }
                        .decisionButton(.secondary)
                        .disabled(isSending)
                }
            } else {
                if case .failed(let message) = delivery {
                    Text(message).font(.footnote).foregroundStyle(.secondary)
                }
                // Each button has a style of its own: in a list row, a button with the automatic
                // style takes the tap of the whole row, so a tap meant to open the page answered.
                RequestsCardButtons {
                    Button(role: .destructive, action: deny) { Text("Dismiss") }
                        .decisionButton(.deny)
                        .disabled(!actions.canDeny)
                        .accessibilityLabel("Dismiss \(question.credentialTitle)")
                    if let card = question.card {
                        let bar = AnswerBar.make(for: card)
                        ForEach([bar.primary, bar.secondaryApproval].compactMap { $0 }) { choice in
                            Button { send(choice) } label: { Text(choice.label) }
                                .decisionButton(.primary)
                                .disabled(!actions.canDeny)
                                .accessibilityLabel("\(choice.label) \(question.credentialTitle)")
                        }
                    }
                }
                if let card = question.card, let note = AnswerBar.make(for: card).labelNote {
                    Text(note).font(.footnote).foregroundStyle(.secondary)
                }
                Button(role: .destructive) {
                    guard tapGuard.accepts(now: .now), actions.canDeny else { return }
                    commentQuestion = question
                } label: {
                    Text("Dismiss with comment")
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.borderless)
                .disabled(!actions.canDeny)
                .accessibilityLabel("Dismiss \(question.credentialTitle) with comment")
            }
        }
        .padding(.vertical, 4)
        .onAppear { tapGuard.arm(now: .now) }
        .onChange(of: question.card) { _, _ in tapGuard.arm(now: .now) }
        .onChange(of: status) { _, value in announce(value) }
        .sheet(item: $commentQuestion) { snapshot in
            DismissCommentSheet { answer in
                Task { await model.send(.init(answer: answer, label: "Dismiss with comment", destructive: true), for: snapshot) }
            }
        }
    }

    private var receiptSymbol: String {
        switch model.outcome(for: question)?.tone {
        case .allowed: "checkmark.circle"
        case .denied: "xmark.circle"
        default: "clock"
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

    private func refresh() { Task { await model.refresh() } }
    private func dismissReceipt() { model.dismissReceipt(for: question) }
    private func announce(_ value: String?) {
        if let value { AccessibilityNotification.Announcement(value).post() }
    }
}

/// A connect request in Waiting (card v2 `kind = connect`): "<name> wants to connect", the Mac,
/// the code, the time left, and Deny / Allow. Allow asks for Face ID, as "Allow once" of a run.
struct ConnectRequestRow: View {
    let model: QuestionsModel
    let question: RemoteQuestion
    let connect: ConnectRequestCard
    let now: Date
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
        VStack(alignment: .leading, spacing: 12) {
            RequestsRowLink(route: .question(question.requestIdentity)) {
                RequestsRowSummary(
                    title: question.credentialTitle, requester: nil, project: nil,
                    vault: question.vaultName ?? "Not reported", device: connect.macName
                ) {
                    LabeledContent("Code") {
                        Text(connect.code).font(.body.monospaced()).tracking(2)
                    }
                    .font(.subheadline)
                    if !hasReceipt {
                        Text("\(Decisions.clock(question.secondsLeft(now: now))) left")
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
            }
            if hasReceipt {
                if isSending {
                    ProgressView("Sending answer…")
                } else if let status {
                    Label(status, systemImage: "clock").font(.subheadline.weight(.medium))
                }
                Button { model.dismissReceipt(for: question) } label: { Text("Done") }
                    .decisionButton(.secondary).disabled(isSending)
            } else {
                if case .failed(let message) = delivery {
                    Text(message).font(.footnote).foregroundStyle(.secondary)
                }
                let enabled = model.canAnswerConnect(question, now: now)
                RequestsCardButtons {
                    Button(role: .destructive) { answer(allow: false) } label: { Text("Deny") }
                        .decisionButton(.deny)
                        .accessibilityLabel("Deny \(connect.clientName)")
                    Button { answer(allow: true) } label: { Label("Allow", systemImage: "faceid") }
                        .decisionButton(.primary)
                        .accessibilityLabel("Allow \(connect.clientName) with Face ID")
                }
                .disabled(!enabled)
            }
        }
        .padding(.vertical, 4)
        .onAppear { tapGuard.arm(now: .now) }
        .onChange(of: question.connect) { _, _ in tapGuard.arm(now: .now) }
        .accessibilityIdentifier("connect.request.\(connect.id)")
    }

    private func answer(allow: Bool) {
        guard tapGuard.accepts(now: .now), model.canAnswerConnect(question, now: .now) else { return }
        Task { await model.answerConnect(allow: allow, for: question) }
    }
}

/// The answer buttons of a request card: side by side over the width of the card, 50 points high
/// as on the question page (`decisionButton`), and one under the other at the accessibility sizes.
struct RequestsCardButtons<Content: View>: View {
    @ViewBuilder let content: Content
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout =
            typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
        layout { content }
            .buttonBorderShape(.capsule)
    }
}
