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
    @State private var commenting = false
    @FocusState private var commentFocused: Bool

    /// Laid out as a macOS alert: the agent's icon beside a bold title and its reason, the
    /// facts in one box, the answers in one row. No field takes the focus at first: Escape
    /// is Deny, and a comment opens with Add Comment.
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 14) {
                AgentMark(name: decision.agent, remote: decision.isRemoteAgent, size: 48)
                VStack(alignment: .leading, spacing: 4) {
                    Text(question.headline)
                        .font(.headline)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(question.why ?? question.wants)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 4) {
                        Text(decision.subtitle).lineLimit(1).truncationMode(.middle)
                        if let deadline = model.deadline(of: decision) {
                            Text("·")
                            DecisionCountdown(deadline: deadline, suffix: " left")
                        }
                        if count > 1 { Text("· 1 of \(count)") }
                    }
                    .font(.callout)
                    .foregroundStyle(.secondary)
                }
            }
            GroupBox {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 7) {
                    GridRow {
                        fact("Credential")
                        HStack(spacing: 6) {
                            ForEach(question.items, id: \.self) { item in
                                Text(item.name)
                                if item.production { ProductionLabel() }
                                else if item.unconfirmed { TagLabel(text: "Environment Unknown") }
                            }
                        }
                    }
                    if !question.action.isEmpty {
                        GridRow { fact("Action"); Text(question.action) }
                    }
                    if !question.sendsTo.isEmpty {
                        GridRow { fact("Sends to"); Text(question.sendsTo.joined(separator: ", ")) }
                    }
                    if let request = question.userRequest {
                        GridRow {
                            fact("You asked")
                            Text("“\(request)” (\(question.requestSource))")
                        }
                    }
                    if !question.purpose.isEmpty {
                        GridRow { fact("Purpose"); Text(question.purpose) }
                    }
                    GridRow {
                        fact("Command")
                        Text(question.command)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .lineLimit(4)
                            .help(question.command)
                    }
                }
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(4)
            }
            if let other = question.agentRequest {
                DecisionNote(text: "The agent sent a different request: “\(other)”", tone: "warning")
            }
            if let every = question.everyTime {
                Text(every).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let check {
                WindowCheck(decision: decision, check: check, action: checkAction ?? check.action, comment: $comment)
            } else {
                if !question.cloud {
                    if commenting {
                        TextField("Comment", text: $comment, prompt: Text("Sent to the agent with Deny"))
                            .textFieldStyle(.roundedBorder)
                            .focused($commentFocused)
                    } else {
                        Button("Add Comment…") {
                            commenting = true
                            commentFocused = true
                        }
                        .buttonStyle(.link)
                        .font(.callout)
                    }
                }
                QuestionAnswers(decision: decision, question: question, comment: comment, window: true)
                    .controlSize(.regular)
            }
        }
        .padding(20)
        .frame(width: 500)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func fact(_ label: String) -> some View {
        Text(label).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
    }
}

/// The owner check of the answer, inline: Touch ID with a spinner, or the passphrase.
/// Deny (leading) answers at once; Cancel (Escape) ends the check and answers nothing;
/// Allow (Return) checks the passphrase.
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
                SecureField("Passphrase", text: $passphrase)
                    .textFieldStyle(.roundedBorder)
                    .focused($focused)
                    .disabled(check.running != nil || !check.ready)
                    .onSubmit(confirm)
                if let message = check.message {
                    Text(message).font(.callout).foregroundStyle(.red)
                }
                if let note = check.touchIdNote, !check.touchId {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 8) {
                Button("Deny") {
                    Task { await model.answer(decision, "deny", comment: comment, window: true) }
                }
                Spacer()
                if check.touchId, check.running == nil {
                    Button {
                        Task { await app.runState("owner_check_touch_id") }
                    } label: {
                        Label("Use Touch ID", systemImage: "touchid")
                    }
                }
                Button("Cancel") { Task { await app.runState("owner_check_cancel") } }
                    .keyboardShortcut(.cancelAction)
                Button("Allow", action: confirm)
                    .keyboardShortcut(.defaultAction)
                    .disabled(passphrase.isEmpty || check.running != nil)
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
