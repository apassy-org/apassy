import ApassyMacKit
import SwiftUI

struct RequestPanelView: View {
    let model: QuestionsModel
    let vaultName: () -> String
    let simulatedTouchID: Bool
    var resize: ((CGSize) -> Void)?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var displayedID: UInt64?

    var body: some View {
        ZStack(alignment: .top) {
            if let question = model.question {
                RequestCard(model: model, question: question, vault: vaultName(), simulatedTouchID: simulatedTouchID)
                    .id(question.id)
                    .transition(nextTransition)
            }
        }
        .frame(width: DS.panel)
        .fixedSize(horizontal: true, vertical: true)
        .onGeometryChange(for: CGSize.self) { $0.size } action: { resize?($0) }
        .animation(displayedID == nil ? nil : .easeOut(duration: 0.15), value: model.question?.id)
        .onChange(of: model.question?.id, initial: true) { _, id in displayedID = id }
        .background(.background)
        .clipShape(RoundedRectangle(cornerRadius: DS.rWindow))
    }

    private var nextTransition: AnyTransition {
        if displayedID == nil { return .identity }
        return reduceMotion ? .opacity : .offset(y: -12).combined(with: .opacity)
    }
}

private struct RequestCard: View {
    let model: QuestionsModel
    let question: Question
    let vault: String
    let simulatedTouchID: Bool
    @State private var commandOpen = false

    private var showsLater: Bool { model.tray.state == .answers }

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: DS.s3) {
                Tile(icon: "terminal", size: DS.lead)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(question.panelTitle)
                        .font(.system(size: 15, weight: .semibold))
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: DS.s1_5) { metadata.fixedSize(); productionTag }
                        VStack(alignment: .leading, spacing: DS.s1) {
                            metadata.fixedSize(horizontal: false, vertical: true)
                            productionTag
                        }
                    }
                    if let deadline = model.deadline(for: question.id), !isFinal {
                        RequestCountdown(deadline: deadline, showsDot: true)
                    }
                }
                .padding(.top, 1)
                Spacer(minLength: DS.s2)
                if showsLater {
                    IconButton(icon: "x", label: "Later (Esc)") { Task { await model.later(for: question) } }
                        .padding(.top, -2)
                }
            }
            .padding(.top, DS.s4)
            .padding(.leading, DS.s4)
            .padding(.trailing, showsLater ? DS.s2 : DS.s4)

            reasonBody
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, DS.text)
                .padding(.trailing, DS.s4)
                .padding(.top, DS.s2)
                .padding(.bottom, DS.s4)

            tray
                .padding(.horizontal, DS.s4)
                .frame(maxWidth: .infinity)
                .frame(height: DS.tray)
                .background(.quaternary.opacity(0.6))
        }

    }

    private var isFinal: Bool {
        switch model.tray.state {
        case .success, .closed: true
        default: false
        }
    }

    private var metadata: some View {
        Text(([question.projectText, question.action] + Array(question.hosts.prefix(2)))
            .filter { !$0.isEmpty }.joined(separator: " · "))
            .font(.callout).foregroundStyle(.secondary)
    }

    @ViewBuilder private var productionTag: some View {
        if question.production { Tag(text: "Production", tone: .production) }
    }

    private var productionEffect: String {
        if question.isDelete { return "This command deletes live data." }
        if question.action.caseInsensitiveCompare("read") == .orderedSame {
            return "This command reads live data."
        }
        return "This command changes live data."
    }

    private var reasonBody: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            if !question.title.isEmpty, question.title != question.panelTitle {
                Text(question.title).fixedSize(horizontal: false, vertical: true)
            }
            if !question.why.isEmpty, question.why != question.title {
                Text(question.why).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if question.production {
                HStack(alignment: .top, spacing: DS.s2) {
                    Icon(name: "circle-alert").foregroundStyle(Color.productionText)
                    Text(productionEffect).font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.horizontal, DS.s3)
                .padding(.vertical, DS.s2)
                .background(Color.productionSurface, in: RoundedRectangle(cornerRadius: DS.rLg))
            }
            if let command = question.command, !command.isEmpty {
                DisclosureGroup("Command", isExpanded: $commandOpen) {
                    ScrollView {
                        Text(command)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(DS.s2)
                    }
                    .defaultScrollAnchor(.top)
                    .frame(maxHeight: 132)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: DS.rLg))
                    .padding(.top, DS.s1_5)
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var tray: some View {
        switch model.tray.state {
        case .answers, .touch:
            answerTray
        case .locked:
            locked
        case .unlockPassphrase:
            passphrase(action: "Unlock", error: model.message, checkID: nil)
        case .passphrase(let check):
            passphrase(
                action: model.tray.answer == .inProject ? "Allow in Project" : "Allow Once",
                error: check.error == .touchIDFailed ? "Touch ID failed. Enter the passphrase." : check.error?.message,
                checkID: check.checkID
            )
            .id(check.checkID)
        case .waitingCore:
            HStack(spacing: DS.s3) {
                ProgressView().controlSize(.small).frame(width: DS.lead)
                Text(model.message ?? "Apassy checks the answer.").font(.callout)
                Spacer()
            }
        case .success(let answer):
            result(
                icon: answer == .deny ? "x" : "check",
                title: answer == .deny ? "Denied" : (answer == .once ? "Allowed once" : "Allowed in project"),
                subtitle: answer == .deny ? "The command will not run." : "The command can run now.",
                tint: answer == .deny ? nil : .successText
            )
        case .closed(let closed):
            closedStrip(closed)
        }
    }

    private var answerTray: some View {
        let touchTitle = model.tray.answer == .inProject
            ? "Touch ID to allow in \(question.project?.label ?? "Project")"
            : "Touch ID to allow once"
        return HStack(spacing: DS.s2) {
            if let check = model.tray.check, check.method == .touchID {
                TouchIDGlyph(
                    check: check, model: model,
                    label: model.tray.state == .answers ? "Touch ID allows once" : touchTitle,
                    simulated: simulatedTouchID
                )
            }
            if case .touch(let check) = model.tray.state {
                OwnerCheckStrip(check: check, model: model, title: touchTitle)
                    .padding(.leading, DS.s1)
            } else {
                VStack(alignment: .trailing, spacing: 0) {
                    if let message = model.message {
                        Text(message).font(.system(size: 11)).foregroundStyle(Color.warningText)
                            .lineLimit(1)
                    }
                    answers
                }
            }
        }
    }

    private var answers: some View {
        HStack(spacing: DS.s2) {
            if let queue = question.queueLabel {
                Text(queue).font(.callout).monospacedDigit().foregroundStyle(.secondary).fixedSize()
            }
            Spacer(minLength: 0)
            Button("Deny") { submitAnswer(.deny) }
                .fixedSize()
                .help("Deny (⌘⌫)")
                .disabled(model.isSending)
            if !model.scopes.isEmpty {
                PullDown(
                    project: question.project?.label ?? "Project",
                    scopes: model.scopes,
                    production: question.answers.inProject?.production == true,
                    isEnabled: !model.isSending,
                    open: { model.projectMenuDidOpen(for: question) },
                    dismiss: { Task { await model.projectMenuDidClose(for: question) } },
                    select: { scope in Task { await model.answer(.inProject, scope: scope, for: question) } }
                )
                .fixedSize()
            }
            Button("Allow Once") { submitAnswer(.once) }
                .buttonStyle(.borderedProminent)
                .fixedSize()
                .help(allowOnceHint)
                .disabled(!question.answers.once || model.isSending)
        }
    }

    private var allowOnceHint: String {
        let action = question.allowsReturn ? "Allow Once (↩)" : "Allow Once"
        return question.fresh ? "\(action) · Apassy can ask for Touch ID." : action
    }

    private func submitAnswer(_ answer: QuestionAnswer) {
        Task { await model.answer(answer, for: question) }
    }

    private var locked: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "lock", size: DS.lead)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                if model.hasInlineTouchIDUnlock {
                    Button("Touch ID to unlock \(vault)") { Task { await model.unlockTouchID() } }
                        .buttonStyle(.link)
                        .disabled(model.isSending)
                } else {
                    Text("Unlock \(vault)").font(.system(size: 13, weight: .semibold))
                }
                HStack(spacing: DS.s1) {
                    Text(model.message ?? "The request waits.").foregroundStyle(.secondary)
                    Button("Use Passphrase") { Task { await model.usePassphrase() } }
                        .buttonStyle(.link)
                        .disabled(model.isSending)
                }
                .font(.callout)
            }
            Spacer(minLength: DS.s2)
            Button("Later") { Task { await model.later(for: question) } }.fixedSize()
        }
    }

    private func passphrase(action: String, error: String?, checkID: String?) -> some View {
        PassphraseRow(
            action: action, error: error, isWorking: model.isSending,
            submit: { passphrase in
                Task { await model.submit(passphrase: passphrase, questionID: question.id, checkID: checkID) }
            },
            cancel: { Task { await model.cancel(checkID: checkID) } }
        )
    }

    private func result(icon: String, title: String, subtitle: String, tint: Color? = nil) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: icon, size: DS.lead, tint: tint)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(title).font(.system(size: 13, weight: .semibold))
                Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }

    private func closedStrip(_ closed: ClosedQuestion) -> some View {
        switch closed.kind {
        case .answeredElsewhere:
            let title = closed.device.map { "Answered on \($0)" } ?? "Answered on another device"
            let message = closed.outcome == "denied" ? "The command will not run." : "The command can run now."
            return result(icon: "check", title: title, subtitle: message)
        case .expired:
            return result(icon: "circle-alert", title: "Expired", subtitle: "\(closed.agent) can ask again.")
        case .vaultLocked:
            return result(icon: "lock", title: "Vault locked", subtitle: "\(closed.agent) can ask again.")
        case .withdrawn:
            return result(icon: "x", title: "Request ended", subtitle: "\(closed.agent) stopped waiting.")
        case .answeredHere:
            return result(icon: "check", title: "Answered", subtitle: "Apassy sent the answer.")
        }
    }
}

struct RequestCountdown: View {
    let deadline: Date
    var showsDot = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let seconds = Int(ceil(deadline.timeIntervalSince(context.date)))
            if (1...60).contains(seconds) {
                HStack(spacing: DS.s1_5) {
                    if showsDot { Circle().fill(.orange).frame(width: 6, height: 6) }
                    Text("Expires in \(seconds / 60):\(String(format: "%02d", seconds % 60))")
                        .font(.callout.weight(.medium))
                        .monospacedDigit()
                        .foregroundStyle(Color.warningText)
                }
            }
        }
    }
}
