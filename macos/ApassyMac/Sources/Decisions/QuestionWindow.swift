import AppKit
import SwiftUI

extension View {
    /// Opens the floating question window while the backend says that a question should
    /// float (`state.areas.decisions.question`, `ui::decisions::window_head`), and closes
    /// it when none waits.
    func decisionsQuestionWindow() -> some View {
        modifier(QuestionWindowPresenter())
    }
}

private struct QuestionWindowPresenter: ViewModifier {
    @Environment(DecisionsModel.self) private var decisions
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    @State private var shown = false

    func body(content: Content) -> some View {
        content.onChange(of: decisions.windowQuestion?.id, initial: true) { _, id in
            if id != nil {
                openWindow(id: QuestionWindow.id)
            } else if shown {
                dismissWindow(id: QuestionWindow.id)
            }
            shown = id != nil
        }
    }
}

/// The floating question window (ADR 0030): the first question that waits, above the
/// windows of every app and on every Space, with the same answers as Decisions and the
/// owner check of its answer inline. Closing it ends a check that runs for it, as Cancel.
struct QuestionWindow: View {
    static let id = "question"

    @Environment(AppModel.self) private var app
    @Environment(DecisionsModel.self) private var model

    var body: some View {
        Group {
            if let decision = model.windowQuestion, let question = decision.question {
                QuestionWindowContent(decision: decision, question: question,
                                      count: model.summary?.question?.count ?? 1,
                                      checkAction: model.summary?.question?.check,
                                      check: model.windowCheck)
                    .id(decision.id)
            } else {
                ContentUnavailableView("Nothing Waits", systemImage: "checkmark.shield")
                    .frame(width: 480, height: 200)
            }
        }
        .background(AllSpaces())
        .onDisappear {
            if model.windowCheck != nil {
                Task { await app.runState("owner_check_cancel") }
            }
        }
    }
}

private struct QuestionWindowContent: View {
    @Environment(AppModel.self) private var app
    @Environment(DecisionsModel.self) private var model
    let decision: Decision
    let question: DecisionQuestion
    let count: Int
    let checkAction: String?
    let check: OwnerCheckState?

    @State private var comment = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                AgentMark(name: decision.agent, remote: decision.isRemoteAgent, size: 22)
                Text(decision.subtitle)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 6)
                if count > 1 {
                    Text("1 of \(count)").font(.callout).foregroundStyle(.secondary)
                }
                if let deadline = model.deadline(of: decision) {
                    DecisionCountdown(deadline: deadline, suffix: " left")
                }
            }
            Text(question.headline)
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    if let why = question.why { Text(why).foregroundStyle(.secondary) }
                    if let every = question.everyTime { Text(every).foregroundStyle(.secondary) }
                    ForEach(question.items, id: \.self) { item in
                        HStack(spacing: 6) {
                            Text(item.name)
                            if item.production { ProductionLabel() }
                            else if item.unconfirmed { TagLabel(text: "Environment Unknown") }
                        }
                    }
                    if let request = question.userRequest {
                        Text("“\(request)” (\(question.requestSource))")
                    }
                    if let other = question.agentRequest {
                        DecisionNote(text: "The agent sent a different request: “\(other)”", tone: "warning")
                    }
                    if !question.purpose.isEmpty {
                        Text(question.purpose).foregroundStyle(.secondary)
                    }
                    Text(question.command)
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(4)
                        .help(question.command)
                }
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 160)
            Divider()
            if let check {
                WindowCheck(decision: decision, check: check, action: checkAction ?? check.action, comment: $comment)
            } else {
                if !question.cloud {
                    TextField("Comment for the agent", text: $comment, prompt: Text("Comment, sent with Deny"))
                        .textFieldStyle(.roundedBorder)
                }
                HStack(spacing: 8) {
                    QuestionAnswers(decision: decision, question: question, comment: comment, window: true)
                }
                .controlSize(.regular)
            }
        }
        .padding(16)
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// The owner check of the answer, inline: Touch ID with a spinner, or the passphrase;
/// Cancel ends the check and answers nothing; Deny answers at once.
private struct WindowCheck: View {
    @Environment(AppModel.self) private var app
    @Environment(DecisionsModel.self) private var model
    let decision: Decision
    let check: OwnerCheckState
    let action: String
    @Binding var comment: String

    @State private var passphrase = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(action, systemImage: "lock.shield.fill")
                .font(.body.weight(.medium))
                .lineLimit(1)
            if let running = check.running, running != "passphrase" {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(running == "touch_id" ? "Touch ID" : "Checking…").foregroundStyle(.secondary)
                }
            } else {
                HStack(spacing: 8) {
                    SecureField("Passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .focused($focused)
                        .disabled(check.running != nil || !check.ready)
                        .onSubmit(confirm)
                    Button("Allow", action: confirm)
                        .keyboardShortcut(.defaultAction)
                        .disabled(passphrase.isEmpty || check.running != nil)
                }
                if let message = check.message {
                    Text(message).font(.callout).foregroundStyle(.red)
                }
                if let note = check.touchIdNote, !check.touchId {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 8) {
                if check.touchId, check.running == nil {
                    Button {
                        Task { await app.runState("owner_check_touch_id") }
                    } label: {
                        Label("Use Touch ID", systemImage: "touchid")
                    }
                }
                Button("Cancel") { Task { await app.runState("owner_check_cancel") } }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Deny", role: .destructive) {
                    Task { await model.answer(decision, "deny", comment: comment, window: true) }
                }
            }
        }
        .onAppear { focused = check.running == nil }
        // Off while the backend checks: the field takes the focus back for the next try.
        .onChange(of: check.running != nil || !check.ready) { _, busy in
            if !busy { focused = true }
        }
    }

    private func confirm() {
        guard !passphrase.isEmpty, check.running == nil else { return }
        let typed = passphrase
        passphrase = ""
        Task { await app.runState("owner_check_passphrase", ["passphrase": .string(typed)]) }
    }
}

/// On every Space and beside a full-screen app, out of the ⌘` cycle, as
/// `question_window::lift` did: a question must never open where the owner cannot see it.
private struct AllSpaces: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Probe() }
    func updateNSView(_ nsView: NSView, context: Context) {}

    private final class Probe: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            window?.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        }
    }
}
