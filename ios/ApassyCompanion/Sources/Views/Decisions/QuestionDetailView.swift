import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI

/// A v1 relay question with the same owner choices as the Mac, or a connect request (card v2).
struct QuestionDetailView: View {
    let model: QuestionsModel
    let requestIdentity: String
    @State private var tapGuard = AnswerGuard()
    @State private var commentQuestion: RemoteQuestion?
    @State private var showsDetails = false

    private var question: RemoteQuestion? { model.questions.first { $0.requestIdentity == requestIdentity }
        ?? model.receiptQuestions.first { $0.requestIdentity == requestIdentity } }

    var body: some View {
        Group {
            if let question, let connect = question.connect {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    ConnectRequestDetail(model: model, question: question, connect: connect, now: context.date)
                }
            } else if let question, let card = question.card {
                // Each second: the bar that gives way to "Expired".
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    content(question, card, outcome: model.outcome(for: question))
                }
            } else if let question {
                ContentUnavailableView(
                    "This question could not be read", systemImage: "lock.trianglebadge.exclamationmark",
                    description: Text(question.problem ?? "Expired."))
            } else {
                ContentUnavailableView(
                    "Request unavailable", systemImage: "questionmark.circle",
                    description: Text("Refresh Requests to check its current state. It may have ended or its vault may be locked."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .r9SurfaceBackground()
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $commentQuestion) { snapshot in
            DismissCommentSheet { answer in
                Task { await model.send(.init(answer: answer, label: "Dismiss with comment", destructive: true), for: snapshot) }
            }
        }
        // The answers take the place of the tab bar.
        .toolbarVisibility(.hidden, for: .tabBar)
    }

    private func content(_ question: RemoteQuestion, _ card: QuestionCard, outcome: QuestionOutcome?) -> some View {
        let agent = AgentName.display(card.run.agent)
        let name = DecisionName(question.credentialTitle)
        return DecisionPage(
            title: "Request", device: question.askerName,
            deadline: outcome == nil ? Date(timeIntervalSince1970: TimeInterval(question.expiresAt)) : nil
        ) {
            DecisionHeader(
                agent: agent, tile: .credential(card.question.items.first?.name ?? ""),
                sentence: outcome == nil
                    ? "Allow \(agent) to use \(name.short)?" : "\(agent) asked to use \(name.short)",
                detail: name.rest ?? card.question.action.label, environment: Decisions.environment(card.question.items))
            if card.run.risk.isEmpty { DecisionDivider() }
            warnings(card)
            // What the request is for comes before the command (owner, 2026-11-07: a raw
            // command alone does not say whether to allow it).
            if !card.run.purpose.isEmpty {
                DecisionPurpose(text: card.run.purpose, project: card.question.project?.label)
            }
            if !card.run.userRequest.isEmpty { DecisionText("You asked", card.run.userRequest) }
            if showsAgentRequest(card) { DecisionText("The agent says", card.run.agentRequest) }
            DecisionCommand(line: CommandDisplay.line(card.run.command), folder: card.run.cwd)
            if !card.question.why.isEmpty { DecisionText("Why you are asked", card.question.why) }
            facts(question, card, showsAction: name.rest != nil)
        } actions: {
            if let outcome {
                DecisionOutcomeBar(outcome: outcome)
                if model.needsConfirmation(for: question) { CheckAgainButton(model: model) }
            } else {
                actions(question, card, AnswerBar.make(for: card))
            }
        }
        // A tap meant for the list or a notification must not answer this question.
        .onAppear { tapGuard.arm(now: Date()) }
        .onChange(of: question.card) { _, _ in tapGuard.arm(now: Date()) }
    }

    /// The risk that the Mac reported, and an environment that nobody confirmed. Without a
    /// report there is no claim that the request is safe.
    @ViewBuilder
    private func warnings(_ card: QuestionCard) -> some View {
        if !card.run.risk.isEmpty {
            DecisionNotice(tone: .warning, title: "Check before you allow", text: card.run.risk)
        }
        if let text = DecisionWords.unconfirmedNotice(card) {
            DecisionNotice(tone: .warning, title: "Environment not confirmed", text: text)
        }
    }

    /// Several credentials are always on the screen; the rest is behind "Details".
    private func facts(_ question: RemoteQuestion, _ card: QuestionCard, showsAction: Bool) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            if card.question.items.count > 1 {
                DecisionDivider()
                ForEach(card.question.items) { item in
                    DecisionFact(item.name, Decisions.environment([item]))
                }
            }
            DisclosureGroup(isExpanded: $showsDetails) {
                VStack(spacing: 0) {
                    DecisionDivider()
                    if showsAction { DecisionFact("Action", card.question.action.label) }
                    if card.question.items.count == 1, let item = card.question.items.first {
                        DecisionFact(item.name, Decisions.environment([item]))
                    }
                    if let project = card.question.project { DecisionFact("Project", project.label) }
                    if !card.run.envNames.isEmpty {
                        DecisionFact("Variables", card.run.envNames.joined(separator: ", "), monospaced: true)
                    }
                    if let vault = question.vaultName, !vault.isEmpty { DecisionFact("Vault", vault) }
                }
            } label: {
                Text("Details").font(.subheadline).foregroundStyle(R9.mut).frame(minHeight: 44)
            }
            .disclosureGroupStyle(R9DisclosureStyle())
        }
    }

    /// Some Macs copy the purpose into the agent request; the same text is shown once.
    private func showsAgentRequest(_ card: QuestionCard) -> Bool {
        !card.run.agentRequest.isEmpty && card.run.agentRequest != card.run.purpose
    }

    /// The answers of `AnswerBar`: the approvals, then the denials.
    @ViewBuilder
    private func actions(_ question: RemoteQuestion, _ card: QuestionCard, _ bar: AnswerBar) -> some View {
        let busy = model.delivery(for: question) == .sending
        Group {
            DeliveryFailure(delivery: model.delivery(for: question), device: question.askerName)
            if let note = bar.labelNote { DecisionNote(text: note) }
            if let primary = bar.primary {
                Button { answer(primary, question) } label: {
                    Label(DecisionWords.label(primary, card: card), systemImage: OwnerCheckName.current.symbol)
                }
                .buttonStyle(R9PrimaryButtonStyle())
            }
            if let secondary = bar.secondaryApproval {
                Button { answer(secondary, question) } label: {
                    Label(DecisionWords.label(secondary, card: card), systemImage: OwnerCheckName.current.symbol)
                }
                .buttonStyle(R9SecondaryButtonStyle())
            }
            ForEach(bar.menu.filter { !$0.destructive }) { choice in
                Button { answer(choice, question) } label: {
                    Label(DecisionWords.label(choice, card: card), systemImage: OwnerCheckName.current.symbol)
                }
                .buttonStyle(R9SecondaryButtonStyle())
            }
            DecisionButtonRow {
                Button(role: .destructive) { answer(bar.deny, question) } label: {
                    Text(DecisionWords.label(bar.deny, card: card))
                }
                // Without the role: red marks the plain denial only, as in the design.
                ForEach(bar.menu.filter(\.destructive)) { choice in
                    Button { answer(choice, question) } label: { Text(DecisionWords.label(choice, card: card)) }
                }
            }
            .buttonStyle(DecisionTextButtonStyle())
            if busy { ProgressView("Sending answer…").font(.footnote) }
        }
        .disabled(busy)
    }

    private func answer(_ choice: AnswerBar.Choice, _ question: RemoteQuestion) {
        guard tapGuard.accepts(now: Date()) else { return }
        if choice.answer.kind == .denyWithComment {
            commentQuestion = question
            return
        }
        Task { await model.send(choice, for: question) }
    }
}

/// Why an answer did not go through. The answers stay on the page: the owner can try again, deny,
/// or answer on the Mac. There is no other check on this iPhone in place of the biometric one.
struct DeliveryFailure: View {
    let delivery: QuestionsModel.Delivery?
    let device: String

    var body: some View {
        if case .failed(let message) = delivery {
            DecisionNotice(
                tone: .failure, title: "Answer not confirmed",
                text: "\(message)\nYou can also answer on \(device).")
        }
    }
}

/// A quiet line next to the answers.
struct DecisionNote: View {
    let text: String

    var body: some View {
        Text(verbatim: text)
            .font(.footnote)
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Asks for the result of an answer that the Mac did not confirm yet.
struct CheckAgainButton: View {
    let model: QuestionsModel

    var body: some View {
        Button("Check Again") { Task { await model.refresh() } }
            .buttonStyle(R9SecondaryButtonStyle())
    }
}

#if DEBUG
    #Preview {
        let service = PreviewVaultService()
        let model = QuestionsModel(
            service: service, signers: TeamAnswerSigners(), push: nil, deviceName: "Test iPhone")
        NavigationStack {
            QuestionDetailView(model: model, requestIdentity: PreviewVaultService.sampleQuestion().requestIdentity)
        }
        .task {
            await service.setQuestions(enabled: true, questions: [PreviewVaultService.sampleQuestion()])
            await model.refresh()
        }
    }
#endif

/// A connect request (card v2 `kind = connect`): "Allow <name> to connect?", the Mac and the time
/// left, the code with its warning, where the code goes back, and Deny / Allow (Face ID).
struct ConnectRequestDetail: View {
    let model: QuestionsModel
    let question: RemoteQuestion
    let connect: ConnectRequestCard
    let now: Date
    @State private var tapGuard = AnswerGuard()

    var body: some View {
        let outcome = model.outcome(for: question)
        DecisionPage(
            title: "Connect request", device: connect.macName,
            deadline: outcome == nil ? Date(timeIntervalSince1970: TimeInterval(question.expiresAt)) : nil
        ) {
            DecisionHeader(
                agent: connect.clientName, tile: .symbol("desktopcomputer"),
                sentence: outcome == nil
                    ? "Allow \(connect.clientName) to connect?" : "\(connect.clientName) asked to connect",
                detail: connect.macName)
            VStack(alignment: .leading, spacing: 4) {
                R9SectionHeader("Code")
                Text(verbatim: connect.code)
                    .font(.title2.monospaced())
                    .tracking(3)
                    .foregroundStyle(R9.fg)
                    .textSelection(.enabled)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("connect.code")
            DecisionNotice(
                tone: .warning, title: "Compare the code",
                text: QuestionsModel.connectCodeWarning(code: connect.code))
            // Where the code goes back (review 0.5.16); a program on a computer is a warning.
            if let returnsTo = connect.returnsTo {
                DecisionNotice(tone: connect.localRedirect ? .warning : .plain, title: returnsTo)
                    .accessibilityIdentifier("connect.returnsTo")
            }
            VStack(spacing: 0) {
                DecisionDivider()
                DecisionFact("Asked on", question.askerName)
                if let vault = question.vaultName, !vault.isEmpty { DecisionFact("Vault", vault) }
            }
        } actions: {
            if let outcome {
                DecisionOutcomeBar(outcome: outcome)
                if model.needsConfirmation(for: question) { CheckAgainButton(model: model) }
            } else {
                actions
            }
        }
        .onAppear { tapGuard.arm(now: Date()) }
        .onChange(of: question.connect) { _, _ in tapGuard.arm(now: Date()) }
    }

    @ViewBuilder
    private var actions: some View {
        let busy = model.delivery(for: question) == .sending
        let enabled = model.canAnswerConnect(question, now: now)
        DeliveryFailure(delivery: model.delivery(for: question), device: connect.macName)
        Group {
            Button { answer(allow: true) } label: {
                Label("Allow", systemImage: OwnerCheckName.current.symbol)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            Button("Deny", role: .destructive) { answer(allow: false) }
                .buttonStyle(DecisionTextButtonStyle())
        }
        .disabled(!enabled || busy)
        if busy { ProgressView("Sending answer…").font(.footnote) }
    }

    private func answer(allow: Bool) {
        guard tapGuard.accepts(now: Date()), model.canAnswerConnect(question, now: Date()) else { return }
        Task { await model.answerConnect(allow: allow, for: question) }
    }
}
