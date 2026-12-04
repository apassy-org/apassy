import SwiftUI

// MARK: - A question

/// A question that waits: its facts, its command, why the owner is asked, and the
/// answers. An answer that gives authority passes the owner check in the backend; a
/// stricter one (the "More Answers" menu) needs none.
struct QuestionDetail: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision

    @State private var comment = ""
    @State private var disconnecting = false

    var body: some View {
        if let question = decision.question {
            Form {
                Section {
                    QuestionFacts(decision: decision, question: question)
                } header: {
                    PageHeader(title: question.headline) {
                        AgentMark(name: decision.agent, remote: decision.isRemoteAgent, size: 52)
                    } line: {
                        Text("\(question.project) · ")
                        if let deadline = model.deadline(of: decision) {
                            DecisionCountdown(deadline: deadline, suffix: " left to answer")
                        }
                    }
                }
                QuestionSections(question: question)
                if !question.cloud {
                    Section {
                        TextField("Comment for the agent", text: $comment, prompt: Text("Optional, sent with Deny"))
                    } footer: {
                        Text("The process can read these secrets. An allow needs the owner check now. A notification is not an approval.")
                    }
                }
            }
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    QuestionAnswers(decision: decision, question: question, comment: comment, window: false)
                }
            }
            .toolbar {
                if question.answers.hasStricter {
                    ToolbarItem(placement: .primaryAction) {
                        Menu {
                            if question.answers.never {
                                Button("Never for \(decision.agent)") { send("never") }
                            }
                            if question.answers.alwaysAsk {
                                Button("Always Ask for \(decision.agent)") { send("always_ask") }
                            }
                            if question.answers.disconnect {
                                Divider()
                                Button("Disconnect \(decision.agent)…", role: .destructive) { disconnecting = true }
                            }
                        } label: {
                            Label("More Answers", systemImage: "ellipsis.circle")
                        }
                        .help("Stricter answers for this agent")
                    }
                }
            }
            .confirmationDialog("Disconnect “\(decision.agent)”?", isPresented: $disconnecting) {
                Button("Disconnect", role: .destructive) { send("disconnect") }
            } message: {
                Text("Apassy denies this question, and the token of the agent stops working at once. You can connect it again later in Agents.")
            }
        }
    }

    private func send(_ answer: String) {
        Task { await model.answer(decision, answer) }
    }
}

/// The rows of a question: the credentials, the action, the project, and where it sends.
private struct QuestionFacts: View {
    let decision: Decision
    let question: DecisionQuestion

    var body: some View {
        Text(question.wants).foregroundStyle(.secondary)
        ForEach(question.notes, id: \.self) { note in
            DecisionNote(text: note.text, tone: note.tone)
        }
        ForEach(question.items, id: \.self) { item in
            LabeledContent("Credential") {
                HStack(spacing: 6) {
                    Text(item.name).textSelection(.enabled)
                    if item.production { ProductionLabel() }
                    else if item.unconfirmed { TagLabel(text: "Environment Unknown") }
                    if item.alwaysAsk { TagLabel(text: "Always Ask") }
                }
            }
        }
        if !question.variables.isEmpty {
            LabeledContent("Variables") {
                Text(question.variables.joined(separator: ", ")).font(.body.monospaced()).textSelection(.enabled)
            }
        }
        if question.cloud {
            LabeledContent("Agent") {
                HStack(spacing: 6) {
                    Text(decision.agent)
                    TagLabel(text: "Remote")
                }
            }
        }
        LabeledContent("Action", value: question.action)
        LabeledContent("Project", value: question.project)
        if !question.sendsTo.isEmpty {
            LabeledContent("Sends to") {
                Text(question.sendsTo.joined(separator: ", ")).textSelection(.enabled)
            }
        }
    }
}

/// The request lines, the command, and why the owner is asked.
private struct QuestionSections: View {
    let question: DecisionQuestion

    var body: some View {
        if let request = question.userRequest {
            Section(question.cloud ? "Request" : "What the Agent Says You Asked") {
                HStack {
                    Text("“\(request)” (\(question.requestSource))").textSelection(.enabled)
                    if question.cloud {
                        Spacer()
                        TagLabel(text: "Not Verified")
                    }
                }
                if let other = question.agentRequest {
                    DecisionNote(text: "The agent sent a different request: “\(other)”", tone: "warning")
                }
            }
        }
        Section("Command") {
            Text(question.command)
                .font(.body.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        if question.why != nil || question.everyTime != nil {
            Section("Why You Are Asked") {
                if let why = question.why { Text(why) }
                if let every = question.everyTime { Text(every).foregroundStyle(.secondary) }
            }
        }
    }
}

/// The answers of a question: Deny on the left, then Allow Once and the answer that the
/// question offers to remember. Return is Allow Once only for a question without
/// production; a production allow always needs a click.
struct QuestionAnswers: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision
    let question: DecisionQuestion
    let comment: String
    let window: Bool

    var body: some View {
        // A narrow window puts the main answer on a row of its own: its label (the scope
        // it remembers) must never be cut.
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) {
                leading
                Spacer(minLength: 8)
                others
                prominent
            }
            VStack(alignment: .trailing, spacing: 8) {
                HStack(spacing: 8) {
                    leading
                    Spacer(minLength: 8)
                    others
                }
                prominent
            }
        }
    }

    @ViewBuilder private var leading: some View {
        Button("Deny", role: .destructive) { send("deny") }
            .help(comment.isEmpty ? "Deny this run" : "Deny this run and send the comment")
        if let classify = question.answers.classify, !window, let note = classify.note {
            Text(note).font(.caption).foregroundStyle(.secondary).lineLimit(2)
        }
    }

    /// The answers beside the main one.
    @ViewBuilder private var others: some View {
        let answers = question.answers
        if let classify = answers.classify {
            if classify.others > 0 { Button("Allow Once") { send("once") } }
            Button("Allow as Prod") { send("mark_production") }
                .help("Label \(classify.name) as production and allow this run")
        } else if answers.program {
            Button("Allow Once") { send("once") }
        } else {
            allowOnce
        }
    }

    /// The main answer, prominent.
    @ViewBuilder private var prominent: some View {
        let answers = question.answers
        if let classify = answers.classify {
            Button("Allow as Dev") { send("development") }
                .buttonStyle(.borderedProminent)
                .help("Label \(classify.name) as development and allow this run")
        } else if answers.program {
            Button("Allow This Program") { send("program") }
                .buttonStyle(.borderedProminent)
        } else if let primary = answers.primary {
            Button(primary.label) { send(primary.answer) }
                .buttonStyle(.borderedProminent)
                .tint(primary.production ? .red : nil)
                .lineLimit(1)
        }
    }

    @ViewBuilder private var allowOnce: some View {
        let safe = !decision.isProduction && answersHaveNoProduction
        if safe {
            Button("Allow Once") { send("once") }.keyboardShortcut(.defaultAction)
        } else {
            Button("Allow Once") { send("once") }
        }
    }

    private var answersHaveNoProduction: Bool {
        !(question.answers.primary?.production ?? false) && !question.items.contains { $0.production }
    }

    private func send(_ answer: String) {
        Task { await model.answer(decision, answer, comment: answer == "deny" ? comment : "", window: window) }
    }
}

/// A note with its tone: an accent note, a warning, a good result, or plain text.
struct DecisionNote: View {
    let text: String
    let tone: String

    var body: some View {
        switch tone {
        case "warning":
            Label(text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        case "good":
            Label(text, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case "accent":
            Label(text, systemImage: "iphone.and.arrow.forward").foregroundStyle(.tint)
        default:
            Text(text).foregroundStyle(.secondary)
        }
    }
}

// MARK: - A connect request

struct ConnectDetail: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision

    var body: some View {
        if let connect = decision.connect {
            Form {
                Section {
                    LabeledContent("Code") {
                        Text(connect.code).font(.body.monospaced()).textSelection(.enabled)
                    }
                    if connect.local {
                        DecisionNote(text: "\(connect.returnsTo). \(connect.warning)", tone: "warning")
                    } else {
                        Text(connect.returnsTo).foregroundStyle(.secondary)
                    }
                    DecisionNote(text: "Deny unless you just added Apassy to \(decision.agent).", tone: "warning")
                } header: {
                    PageHeader(title: decision.title) {
                        AgentMark(name: decision.agent, remote: true, size: 52)
                    } line: {
                        Text("\(connect.mac) · ")
                        if let deadline = model.deadline(of: decision) {
                            DecisionCountdown(deadline: deadline, suffix: " left")
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    Button("Deny", role: .destructive) { Task { await model.connect(decision, allow: false) } }
                    Spacer()
                    Button("Allow…") { Task { await model.connect(decision, allow: true) } }
                        .buttonStyle(.borderedProminent)
                        .help("Connect \(decision.agent) to this Mac after the owner check")
                }
            }
        }
    }
}

// MARK: - An access request

struct AccessDetail: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision

    var body: some View {
        if let access = decision.access {
            Form {
                Section {
                    ForEach(access.notes, id: \.self) { DecisionNote(text: $0, tone: "warning") }
                    Text(access.line).foregroundStyle(.secondary)
                } header: {
                    PageHeader(title: access.headline) {
                        AgentMark(name: decision.agent, remote: false, size: 52)
                    } line: {
                        if let deadline = model.deadline(of: decision) {
                            DecisionCountdown(deadline: deadline, suffix: " left")
                        }
                    }
                }
                Section("Verified Fields and Requested Scope") {
                    DecisionFactRows(facts: access.facts)
                }
                Section("The Agent Says") {
                    Text(access.reason).textSelection(.enabled)
                }
                Section {
                    if let review = access.localReview { Text(review) }
                    if let receipt = access.receipt { Text(receipt).font(.headline) }
                } footer: {
                    Text("Allows one scoped use attempt. The bouncer still checks the command and may ask you. One attempt can make multiple network calls. No durable grant, remembered answer, production allowance, or evaluation permission is saved.")
                }
            }
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    Button("Deny", role: .destructive) { send("deny") }.disabled(!access.live)
                    Spacer()
                    Button("Grant Access on This Mac…") { send("grant") }.disabled(!access.live)
                    Button("Allow Once") { send("allow_once") }
                        .buttonStyle(.borderedProminent)
                        .disabled(!access.allowOnce)
                }
            }
        }
    }

    private func send(_ answer: String) {
        Task { await model.access(decision, answer) }
    }
}

struct LegacyDetail: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision

    var body: some View {
        if let legacy = decision.legacy {
            Form {
                Section {
                    Text(legacy.created).foregroundStyle(.secondary)
                    Text("This old note has no complete scope. It cannot allow access from an iPhone.")
                } header: {
                    PageHeader(title: legacy.headline) {
                        AgentMark(name: decision.agent, remote: false, size: 52)
                    } line: {
                        Text("Legacy access note")
                    }
                }
                Section("The Agent Says") {
                    Text(legacy.reason).textSelection(.enabled)
                }
            }
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    Spacer()
                    Button("Send a New Deny-Only Card to iPhone") { Task { await model.dispatchLegacy(decision) } }
                }
            }
        }
    }
}

// MARK: - A credential request (ADR 0025 §6, ADR 0049)

/// A credential request: what the agent asks for, where the owner gets it (the domain as
/// plain text: Apassy opens no link that an agent wrote), the folder, and the value.
/// The typed value lives only in this view until Save or Not Now; the backend erases its
/// copy after the answer.
struct RequestDetail: View {
    @Environment(DecisionsModel.self) private var model
    @Environment(VaultModel.self) private var vault
    let decision: Decision

    @State private var paste = ""
    @State private var values: [String] = []
    @State private var folder: String?
    @State private var detected: DetectedCredential?

    var body: some View {
        if let request = decision.request {
            Form {
                Section {
                    LabeledContent("For") { Text(request.purpose).textSelection(.enabled) }
                    GetItAtRows(whereToGet: request.whereToGet, domains: request.domains)
                    if !request.remote {
                        Picker("Saves to", selection: $folder) {
                            Text("Top Level").tag(String?.none)
                            ForEach(folderChoices, id: \.id) { choice in
                                Text(choice.path).tag(String?.some(choice.id))
                            }
                        }
                    }
                } header: {
                    PageHeader(title: request.headline) {
                        AgentMark(name: decision.agent, remote: false, size: 52)
                    } line: {
                        Text(request.asker.map { "\(request.project) · from \($0)" } ?? request.project)
                        if let deadline = model.deadline(of: decision) {
                            Text(" · ")
                            DecisionCountdown(deadline: deadline, suffix: " left")
                        }
                    }
                }
                if let fields = request.fields {
                    Section("Fields") {
                        ForEach(Array(fields.enumerated()), id: \.offset) { index, field in
                            FieldInput(field: field, value: binding(index, count: fields.count))
                        }
                    }
                    .disabled(request.sent)
                } else {
                    Section {
                        SecureField("Key", text: $paste, prompt: Text("Paste the key"))
                            .font(.body.monospaced())
                        if let detected, !paste.isEmpty { DetectedRow(detected: detected, name: decision.title) }
                    }
                }
                Section {
                    Text("\(decision.agent) never sees a secret value. The bouncer decides each use.")
                        .foregroundStyle(.secondary)
                    if let note = request.note { Text(note).foregroundStyle(.secondary) }
                }
            }
            .formStyle(.grouped)
            .onAppear { folder = request.folder }
            .task(id: paste) {
                guard request.fields == nil, !paste.isEmpty else {
                    detected = nil
                    return
                }
                try? await Task.sleep(for: .milliseconds(250))
                guard !Task.isCancelled else { return }
                detected = await model.detect(paste)
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    if request.remote {
                        Text("Save needs the owner check on this Mac.").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Not Now") { answer(save: false) }
                        .disabled(request.sent)
                    Button("Save") { answer(save: true) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!ready(request))
                        .help(ready(request) ? "Save adds a new credential. Apassy shows no value." : "Paste the key to save it.")
                }
            }
        }
    }

    private struct FolderChoice: Hashable {
        var id: String
        var path: String
    }

    private var folderChoices: [FolderChoice] {
        func walk(_ nodes: [FolderNode]) -> [FolderChoice] {
            nodes.flatMap { [FolderChoice(id: $0.id, path: vault.path(of: $0.id))] + walk($0.children ?? []) }
        }
        return walk(vault.folderTree)
    }

    private func binding(_ index: Int, count: Int) -> Binding<String> {
        Binding(
            get: { index < values.count ? values[index] : "" },
            set: { value in
                if values.count != count { values = Array(repeating: "", count: count) }
                values[index] = value
            }
        )
    }

    private func ready(_ request: DecisionRequest) -> Bool {
        if request.sent { return false }
        if let fields = request.fields {
            return values.count == fields.count && values.allSatisfy { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        }
        return detected?.count == 1
    }

    private func answer(save: Bool) {
        let (typed, typedValues, chosen) = (paste, values, folder)
        paste = ""
        values = values.map { _ in "" }
        detected = nil
        Task { await model.answerRequest(decision, save: save, paste: typed, values: typedValues, folder: chosen) }
    }
}

/// One named field of a request: masked for a secret, with the variable that runs get.
private struct FieldInput: View {
    let field: DecisionRequest.Field
    @Binding var value: String

    var body: some View {
        Group {
            if field.secret {
                SecureField(text: $value, prompt: Text("Paste")) { label }
            } else {
                TextField(text: $value, prompt: Text("Type or paste")) { label }
            }
        }
        .font(.body.monospaced())
    }

    @ViewBuilder private var label: some View {
        Text(field.name).font(.body)
        if let env = field.envName { Text(env).font(.caption.monospaced()) }
    }
}

/// What Apassy found in the paste, as New Credential shows it.
private struct DetectedRow: View {
    let detected: DetectedCredential
    let name: String

    var body: some View {
        switch detected.count {
        case 0:
            DecisionNote(text: "Apassy found no credential in the text. Paste the secret, a KEY=value line, or a URL with a password.", tone: "warning")
        case 1:
            HStack(spacing: 10) {
                ProviderTile(name: name, service: detected.provider ?? "", kind: "api_key", size: 28)
                VStack(alignment: .leading, spacing: 1) {
                    Text(name).font(.body.weight(.medium))
                    Text(detected.line ?? "").font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                Spacer()
                if detected.production == true { ProductionLabel() } else { TagLabel(text: "Development") }
            }
        default:
            DecisionNote(text: "The text has \(detected.count) credentials. Paste one for this request.", tone: "warning")
        }
    }
}

/// "Get it at": the domain in bold, the agent's text under it. Never a link.
private struct GetItAtRows: View {
    let whereToGet: String
    let domains: [String]

    var body: some View {
        LabeledContent("Get it at") {
            if domains.isEmpty {
                Text(whereToGet.isEmpty ? "The agent did not say" : "No domain in the text").foregroundStyle(.secondary)
            } else {
                Text(domains.joined(separator: ", ")).fontWeight(.semibold).textSelection(.enabled)
            }
        }
        if !whereToGet.isEmpty, domains.first != whereToGet {
            Text(whereToGet).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
        }
        if !domains.isEmpty {
            Text("Apassy opens no link. Check the domain before you sign in.")
                .font(.callout)
                .foregroundStyle(.tertiary)
        }
    }
}

// MARK: - A suggestion (ADR 0025 §5)

struct SuggestionDetail: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision

    var body: some View {
        if let suggestion = decision.suggestion {
            Form {
                Section {
                    DecisionFactRows(facts: suggestion.facts)
                } header: {
                    PageHeader(title: suggestion.headline) {
                        ProviderTile(name: decision.title, service: "", kind: suggestion.itemKind, size: 52)
                    } line: {
                        Text("Apassy noticed this from how agents use it.")
                    }
                } footer: {
                    Text(suggestion.note)
                }
            }
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    Button("Ignore") { send("ignore") }
                    if let caption = caption(suggestion) {
                        Text(caption).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    }
                    Spacer()
                    ForEach(Array(suggestion.choices.enumerated().reversed()), id: \.offset) { index, choice in
                        if index == 0 {
                            Button(choice.label) { send(choice.answer) }.buttonStyle(.borderedProminent)
                        } else {
                            Button(choice.label) { send(choice.answer) }
                        }
                    }
                }
            }
        }
    }

    /// "Development needs the owner check."
    private func caption(_ suggestion: DecisionSuggestion) -> String? {
        var checked = suggestion.choices.filter(\.needsCheck).map(\.label)
        if suggestion.ignoreNeedsCheck { checked.append("Ignore") }
        switch checked.count {
        case 0: return nil
        case 1: return "\(checked[0]) needs the owner check."
        default: return "\(checked[0]) and \(checked[1]) need the owner check."
        }
    }

    private func send(_ answer: String) {
        Task { await model.suggestion(decision, answer) }
    }
}

// MARK: - A mail task

/// A short-lived SMTP task: every byte that affects sending shows, as text.
struct MailTaskDetail: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision

    var body: some View {
        if let mail = decision.mail {
            Form {
                Section {
                    Text("Review a task locally before the bouncer can decide its sends. A task never approves a send by itself.")
                        .foregroundStyle(.secondary)
                } header: {
                    PageHeader(title: decision.title) {
                        AgentMark(name: decision.agent, remote: false, size: 52)
                    } line: {
                        Text("\(decision.subtitle) · ")
                        if let deadline = model.deadline(of: decision) {
                            DecisionCountdown(deadline: deadline, suffix: " left")
                        }
                    }
                }
                Section("Exact Task Details") {
                    ForEach(mail.details, id: \.self) { fact in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(fact.label).font(.callout).foregroundStyle(.secondary)
                            Text(fact.value).font(.body.monospaced()).textSelection(.enabled)
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                DecisionActionBar {
                    if mail.pending {
                        Button("Deny Task", role: .destructive) { send("deny") }
                        Spacer()
                        Button("Let Bouncer Decide for This Task") { send("review") }
                            .buttonStyle(.borderedProminent)
                    } else {
                        Spacer()
                        Button("Revoke Task Now", role: .destructive) { send("revoke") }
                    }
                }
            }
        }
    }

    private func send(_ answer: String) {
        Task { await model.mailTask(decision, answer) }
    }
}

// MARK: - A past decision (ADR 0046)

struct PastDetail: View {
    @Environment(DecisionsModel.self) private var model
    @Environment(\.openSettings) private var openSettings
    let past: PastDecision

    @State private var details = false

    var body: some View {
        Form {
            Section {
                if let reason = past.past?.reason {
                    Text(reason).help(past.past?.note ?? "")
                } else {
                    DecisionFactRows(facts: past.facts)
                }
            } header: {
                PageHeader(title: past.title) {
                    AgentMark(name: past.agent, remote: past.remoteAgent, size: 52)
                } line: {
                    Text(past.line)
                }
            }
            if let next = past.past?.next, !next.isEmpty {
                Section("Next Time") {
                    ForEach(Array(next.enumerated()), id: \.offset) { row, line in
                        HStack {
                            Text(line.text).help(line.detail ?? "")
                            Spacer()
                            ForEach(Array(line.buttons.enumerated()), id: \.offset) { button, item in
                                Button(item.label) {
                                    Task { await model.pastAct(row: row, button: button) { openSettings() } }
                                }
                                .accessibilityLabel(item.spoken)
                            }
                        }
                    }
                }
            }
            if !past.command.isEmpty, past.past == nil {
                Section(past.request ? "Request" : "Command") {
                    Text(past.command).font(past.request ? .body : .body.monospaced()).textSelection(.enabled)
                }
            }
            if let detail = past.past {
                Section {
                    DisclosureGroup("Details", isExpanded: $details) {
                        DecisionFactRows(facts: past.facts)
                        DecisionFactRows(facts: detail.details)
                        if !detail.command.isEmpty {
                            LabeledContent("Command") {
                                Text(detail.command).font(.body.monospaced()).textSelection(.enabled)
                            }
                        }
                    }
                }
            }
            if let note = past.feedNote {
                Section { Text(note).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }
}

/// Label and value rows; an empty label is a note.
struct DecisionFactRows: View {
    let facts: [DecisionFact]

    var body: some View {
        ForEach(facts, id: \.self) { fact in
            if fact.label.isEmpty {
                Text(fact.value)
            } else {
                LabeledContent(fact.label) {
                    Text(fact.value).textSelection(.enabled)
                }
            }
        }
    }
}
