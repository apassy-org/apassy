import AppKit
import ApassyMacKit
import SwiftUI

struct RequestPanelView: View {
    let model: QuestionsModel
    let vaultName: () -> String
    let simulatedTouchID: Bool
    var resize: ((CGSize) -> Void)?
    var credentialPickerInitiallyOpen = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast
    @State private var displayedID: UInt64?

    var body: some View {
        ZStack(alignment: .top) {
            if let question = model.question {
                Group {
                    if let card = question.card {
                        ApprovalCardView(model: model, question: question, card: card, simulatedTouchID: simulatedTouchID)
                    } else {
                        RequestCard(
                            model: model, question: question, vault: vaultName(),
                            simulatedTouchID: simulatedTouchID, credentialPickerInitiallyOpen: credentialPickerInitiallyOpen
                        )
                    }
                }
                .id(question.id)
                .transition(nextTransition)
            }
        }
        .frame(width: DS.panel)
        .fixedSize(horizontal: true, vertical: true)
        .onGeometryChange(for: CGSize.self) { $0.size } action: { resize?($0) }
        .animation(displayedID == nil ? nil : .easeOut(duration: 0.15), value: model.question?.id)
        .onChange(of: model.question?.id, initial: true) { _, id in displayedID = id }
        .background(R9.panel)
        .clipShape(RoundedRectangle(cornerRadius: R9.radius, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: R9.radius, style: .continuous)
                .strokeBorder(contrast == .increased ? R9.mut : R9.edge)
                .allowsHitTesting(false)
        }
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
    let credentialPickerInitiallyOpen: Bool
    @State private var values: [Int: String] = [:]
    @State private var pickingCredential = false
    @State private var selectedCredential: QuestionItem?

    private var showsLater: Bool { model.tray.state == .answers && question.kind != .unknown }

    var body: some View {
        VStack(spacing: 0) {
            R9RequestPanelHeader(
                device: nil, queue: isFinal ? nil : question.queueLabel,
                deadline: isFinal ? nil : model.deadline(for: question.id),
                later: showsLater ? { Task { await model.later(for: question) } } : nil
            )
            VStack(alignment: .leading, spacing: DS.s4) {
                R9RequestSubject(
                    icon: "bot", target: question.kind == .unknown ? nil : "key-round", title: title,
                    facts: facts, production: question.production,
                    help: question.hosts.joined(separator: "\n")
                )
                questionBody
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s4)
            if showsProjectAccess { projectAccess }
            R9RequestActionBar { tray }
        }
        .onAppear {
            pickingCredential = credentialPickerInitiallyOpen && question.kind == .credential
        }
        .onChange(of: question.view) { _, _ in
            values.removeAll()
            pickingCredential = false
            selectedCredential = nil
        }
        .onChange(of: isFinal) { _, final in
            if final { values.removeAll() }
        }
        .onDisappear { values.removeAll() }
    }

    private var isFinal: Bool {
        switch model.tray.state {
        case .success, .closed: true
        default: false
        }
    }

    private var title: String {
        switch question.kind {
        case .unknown: "Update Apassy"
        case .run where !question.waitingForUnlock && !question.credentials.isEmpty:
            "Allow \(question.agent) to use \(question.credentials.joined(separator: ", "))?"
        default: question.panelTitle
        }
    }

    private var facts: [String] {
        var facts = [question.projectText, question.action.capitalized]
        facts.append(contentsOf: question.hosts.prefix(2))
        let hidden = question.hosts.count - 2
        if hidden > 0 { facts.append(hidden == 1 ? "1 more host" : "\(hidden) more hosts") }
        return facts
    }

    private var productionEffect: String {
        if question.isDelete { return "This command deletes live data." }
        if question.action.caseInsensitiveCompare("read") == .orderedSame {
            return "This command reads live data."
        }
        return "This command changes live data."
    }

    @ViewBuilder private var questionBody: some View {
        switch question.kind {
        case .run:
            reasonBody
        case .credential:
            if !isFinal {
                if pickingCredential {
                    UseExistingBody(model: model, question: question, selected: $selectedCredential)
                        .disabled(model.tray.state != .answers || model.isSending)
                } else {
                    CredentialRequestBody(question: question, values: $values)
                        .disabled(model.tray.state != .answers || model.isSending)
                }
            }
        case .unknown, .card:
            Text("Update Apassy to answer this request.").font(.system(size: 14)).foregroundStyle(R9.fg)
        }
    }

    @ViewBuilder private var reasonBody: some View {
        let foreign = question.isForeignProject
        if foreign {
            R9RequestAlarm(
                title: "Project mismatch",
                text: question.title.isEmpty ? "This credential belongs to another project." : question.title
            )
        }
        if question.production {
            R9RequestAlarm(title: "Production", text: productionEffect, isDanger: question.isDelete)
        }
        let showsTitle = !foreign && !question.title.isEmpty && question.title != question.panelTitle
        let showsWhy = !question.why.isEmpty && question.why != question.title
        let command = question.command.flatMap { $0.isEmpty ? nil : $0 }
        if showsTitle || showsWhy || command != nil {
            if !foreign, !question.production { R9RequestDivider() }
            VStack(alignment: .leading, spacing: DS.s2) {
                if showsTitle {
                    Text(verbatim: question.title)
                        .lineLimit(4).foregroundStyle(R9.fg).fixedSize(horizontal: false, vertical: true)
                        .help(question.title)
                }
                if showsWhy {
                    Text(verbatim: question.why)
                        .lineLimit(5).foregroundStyle(showsTitle ? R9.mut : R9.fg)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(question.why)
                }
                if let command { R9RequestCommand(command: command) }
            }
            .font(.system(size: 14))
        }
    }

    /// The row stays while an answer is checked, so the panel keeps its height.
    private var showsProjectAccess: Bool {
        guard question.kind == .run, question.isDelete || !model.scopes.isEmpty else { return false }
        return switch model.tray.state {
        case .answers, .waitingCore, .touch, .passphrase: true
        case .locked, .unlockPassphrase, .success, .closed: false
        }
    }

    /// The menu has its own row. Opening it ends the automatic check and changes the action bar, and
    /// the control must not move or go away while its menu is open.
    private var projectAccess: some View {
        HStack(spacing: DS.s3) {
            Text("Project access").font(.system(size: 14)).foregroundStyle(R9.mut)
            Spacer(minLength: DS.s2)
            PullDown(
                project: question.project?.label ?? "Project",
                scopes: model.scopes,
                production: question.answers.inProject?.production == true,
                isEnabled: model.tray.state == .answers && !question.isDelete
                    && !model.scopes.isEmpty && !model.isSending,
                open: { model.projectMenuDidOpen(for: question) },
                dismiss: { Task { await model.projectMenuDidClose(for: question) } },
                select: { scope in Task { await model.answer(.inProject, scope: scope, for: question) } }
            )
            .fixedSize()
        }
        .padding(.horizontal, R9.inset)
        .frame(minHeight: R9.rowHeight)
        .overlay(alignment: .top) { R9RequestDivider(inset: R9.inset) }
    }

    @ViewBuilder private var tray: some View {
        switch model.tray.state {
        case .answers, .touch:
            switch question.kind {
            case .run: answerTray
            case .credential: credentialTray
            case .unknown, .card:
                HStack {
                    Spacer()
                    Button("Later") { Task { await model.later(for: question) } }
                        .buttonStyle(R9SecondaryButtonStyle())
                }
            }
        case .locked:
            locked
        case .unlockPassphrase:
            passphrase(action: "Unlock", error: model.message, checkID: nil)
        case .passphrase(let check):
            passphrase(
                action: passphraseAction,
                error: check.error == .touchIDFailed ? "Touch ID failed. Enter the passphrase." : check.error?.message,
                checkID: check.checkID
            )
            .id(check.checkID)
        case .waitingCore:
            HStack(spacing: DS.s3) {
                ProgressView().controlSize(.small).frame(width: DS.lead)
                Text(model.message ?? (model.tray.answer == .save ? "Apassy saves the credential." : "Apassy checks the answer."))
                    .font(.system(size: 14))
                    .foregroundStyle(R9.fg)
                Spacer()
            }
        case .success(let answer):
            if question.kind == .credential {
                credentialResult(answer)
            } else {
                result(
                    icon: answer == .deny ? "x" : "check",
                    title: answer == .deny ? "Denied" : (answer == .once ? "Allowed once" : "Allowed in project"),
                    subtitle: answer == .deny ? "The command will not run." : "The command can run now.",
                    tint: answer == .deny ? nil : R9.ok
                )
            }
        case .closed(let closed):
            closedStrip(closed)
        }
    }

    private var passphraseAction: String {
        switch model.tray.answer {
        case .inProject: "Allow in Project"
        case .useExisting: "Use This Credential"
        default: "Allow Once"
        }
    }

    @ViewBuilder private var credentialTray: some View {
        if case .touch(let check) = model.tray.state {
            HStack(spacing: DS.s3) {
                TouchIDGlyph(
                    check: check, model: model,
                    label: "Touch ID to use this credential", simulated: simulatedTouchID
                )
                OwnerCheckStrip(check: check, model: model, title: "Touch ID to use this credential")
            }
        } else {
            VStack(alignment: .leading, spacing: DS.s2) {
                if let message = model.message { trayMessage(message) }
                HStack(spacing: DS.s2) {
                    if pickingCredential {
                        Button("Back") {
                            pickingCredential = false
                            selectedCredential = nil
                        }
                        .buttonStyle(R9SecondaryButtonStyle())
                        Spacer(minLength: 0)
                        Button("Use This Credential") {
                            guard let item = selectedCredential else { return }
                            Task { await model.useExisting(question, item: item.id) }
                        }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .disabled(selectedCredential == nil || model.isSending)
                    } else {
                        denyButton
                        Spacer(minLength: 0)
                        Button("Use Existing…") { pickingCredential = true }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .fixedSize()
                            .disabled(question.answers.useExisting != true || model.isSending)
                        Button("Save to \(question.saveTo ?? vault)") { saveCredential() }
                            .buttonStyle(R9PrimaryButtonStyle())
                            .keyboardShortcut(.return, modifiers: .command)
                            .help("Save to \(question.saveTo ?? vault) (⌘↩)")
                            .lineLimit(1)
                            .disabled(!canSave)
                    }
                }
            }
        }
    }

    private var canSave: Bool {
        guard question.answers.save == true, !model.isSending,
              let fields = question.fields, !fields.isEmpty else { return false }
        return fields.indices.allSatisfy {
            !values[$0, default: ""].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private func saveCredential() {
        guard canSave, let fields = question.fields else { return }
        let inputs = fields.indices.map { SecretInput(values[$0, default: ""]) }
        Task { await model.answerCredential(question, values: inputs) }
    }

    private func credentialResult(_ answer: QuestionAnswer) -> some View {
        let project = question.project.map { " in \($0.label)" } ?? ""
        switch answer {
        case .save:
            return announcedResult(
                icon: "circle-check", title: "Saved to \(question.saveTo ?? vault) · Apassy decides each use.",
                tint: R9.ok
            )
        case .useExisting:
            let name = selectedCredential?.name ?? "this credential"
            return announcedResult(
                icon: "circle-check", title: "Credential chosen",
                subtitle: "\(question.agent) can use \(name)\(project). Apassy decides each use.", tint: R9.ok
            )
        default:
            return announcedResult(icon: "x", title: "Denied", subtitle: "\(question.agent) was told you declined.")
        }
    }

    private func announcedResult(icon: String, title: String, subtitle: String? = nil, tint: Color? = nil) -> some View {
        R9RequestResult(icon: icon, title: title, subtitle: subtitle, tint: tint)
            .onAppear {
                guard let panel = NSApp.windows.first(where: { $0.identifier == RequestPanelController.windowID })
                else { return }
                NSAccessibility.post(element: panel, notification: .announcementRequested, userInfo: [
                    .announcement: subtitle.map { "\(title). \($0)" } ?? title,
                    .priority: NSAccessibilityPriorityLevel.high.rawValue
                ])
            }
    }

    private var answerTray: some View {
        let touchTitle = model.tray.answer == .inProject
            ? "Touch ID to allow in \(question.project?.label ?? "Project")"
            : "Touch ID to allow once"
        // The glyph keeps its place in this stack for every state: a new Touch ID view would end the
        // check that waits.
        return VStack(alignment: .leading, spacing: DS.s2) {
            if model.tray.state == .answers, let message = model.message { trayMessage(message) }
            HStack(spacing: DS.s3) {
                if let check = model.tray.check, check.method == .touchID {
                    TouchIDGlyph(
                        check: check, model: model,
                        label: model.tray.state == .answers ? "Touch ID allows once" : touchTitle,
                        simulated: simulatedTouchID
                    )
                }
                if case .touch(let check) = model.tray.state {
                    OwnerCheckStrip(check: check, model: model, title: touchTitle)
                } else if let touch = model.tray.automaticTouch {
                    // While the automatic Touch ID waits, a touch allows once.
                    TouchToAllow(check: touch, model: model, title: "Touch ID to allow once")
                    Spacer(minLength: DS.s2)
                    denyButton
                } else {
                    denyButton
                    Spacer(minLength: DS.s2)
                    allowButton
                }
            }
        }
    }

    private func trayMessage(_ message: String) -> some View {
        Text(message)
            .font(.system(size: 13))
            .foregroundStyle(R9.warn)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var denyButton: some View {
        Button("Deny") { submitAnswer(.deny) }
            .buttonStyle(R9SecondaryButtonStyle())
            .fixedSize()
            .help("Deny (⌘⌫)")
            .disabled(model.isSending)
    }

    private var allowButton: some View {
        Button { submitAnswer(.once) } label: {
            HStack(spacing: DS.s1_5) {
                if question.fresh { Image(systemName: "touchid").accessibilityHidden(true) }
                Text("Allow Once")
            }
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .fixedSize()
        .help(allowOnceHint)
        .disabled(!question.answers.once || model.isSending)
        .modifier(R9RequestAllowGuard())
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
                        .foregroundStyle(R9.link)
                        .disabled(model.isSending)
                } else {
                    Text("Unlock \(vault)").font(.system(size: 14, weight: .semibold)).foregroundStyle(R9.fg)
                }
                HStack(spacing: DS.s1) {
                    Text(model.message ?? "The request waits.").foregroundStyle(R9.mut)
                    Button("Use Passphrase") { Task { await model.usePassphrase() } }
                        .buttonStyle(.link)
                        .foregroundStyle(R9.link)
                        .disabled(model.isSending)
                }
                .font(.system(size: 13))
            }
            Spacer(minLength: DS.s2)
            Button("Later") { Task { await model.later(for: question) } }
                .buttonStyle(R9SecondaryButtonStyle())
                .fixedSize()
        }
    }

    private func passphrase(action: String, error: String?, checkID: String?) -> some View {
        PassphraseRow(
            action: action, error: error, isWorking: model.isSending,
            submit: { passphrase in
                Task { await model.submit(passphrase: passphrase, questionID: question.id, checkID: checkID) }
            },
            cancel: { Task { await model.cancel(checkID: checkID) } },
            firstInput: { if let checkID { model.engagePassphrase(checkID: checkID) } },
            stacked: true
        )
        .id(checkID)
    }

    private func result(icon: String, title: String, subtitle: String?, tint: Color? = nil) -> some View {
        R9RequestResult(icon: icon, title: title, subtitle: subtitle, tint: tint)
    }

    private func closedStrip(_ closed: ClosedQuestion) -> some View {
        switch closed.kind {
        case .answeredElsewhere:
            let title = closed.device.map { "Answered on \($0)" } ?? "Answered on another device"
            let message = closed.questionKind == .credential
                ? "The credential was saved. Apassy decides each use."
                : (closed.outcome == "denied" ? "The command will not run." : "The command can run now.")
            return result(icon: "check", title: title, subtitle: message)
        case .expired:
            return result(icon: "circle-alert", title: "Expired", subtitle: "\(closed.agent) can ask again.")
        case .vaultLocked:
            return result(icon: "lock", title: "Vault locked", subtitle: "\(closed.agent) can ask again.")
        case .withdrawn:
            let message = closed.questionKind == .credential ? nil : "\(closed.agent) stopped waiting."
            return result(icon: "x", title: "Request ended", subtitle: message)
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
