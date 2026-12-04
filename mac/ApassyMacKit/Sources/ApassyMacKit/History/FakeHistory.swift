import Foundation
import Synchronization

extension FakeTransport {
    static var historyHandlers: [String: Handler] {
        let state = Mutex(HistoryFixture.initial())
        return [
            "history": { fake, data in
                guard fake.session.state == .unlocked else { return try historyLocked(fake) }
                let request = try JSONDecoder().decode(HistoryRequest.self, from: data)
                guard (1...10).contains(request.pages) else {
                    return try fake.failure("invalid_input", "Use 1 to 10 pages.")
                }
                return try fake.success(state.withLock { $0.snapshot(request) })
            },
            "history_entry": { fake, data in
                guard fake.session.state == .unlocked else { return try historyLocked(fake) }
                let request = try JSONDecoder().decode(HistoryEntryRequest.self, from: data)
                guard let detail = state.withLock({ $0.details[request.id] }) else {
                    return try fake.failure("not_found", "The decision is gone.")
                }
                return try fake.success(detail)
            },
            "history_act": { fake, data in
                guard fake.session.state == .unlocked else { return try historyLocked(fake) }
                let request = try JSONDecoder().decode(HistoryActRequest.self, from: data)
                let result = state.withLock { $0.act(request) }
                switch result {
                case .success(.done(let message)):
                    fake.emit(topics: ["history"])
                    return try fake.success(HistoryActResult(state: .done, message: message, attempt: nil))
                case .success(.checking(let check)):
                    fake.registerOwnerCheckFinish(subject: "history") { fake, data in
                        let reply = try JSONDecoder().decode(CoreRequest.self, from: data)
                        let unlocked = fake.session.state == .unlocked
                        let completion = state.withLock { $0.finish(reply, unlocked: unlocked) }
                        switch completion {
                        case .success(let check):
                            if let check { fake.emitOwnerCheck(.check(check)) }
                            fake.emit(topics: ["history"])
                            return try fake.success(EmptyResult())
                        case .failure(let error):
                            return try fake.failure(error.rawValue, error.message)
                        }
                    }
                    fake.emitOwnerCheck(.check(check))
                    fake.emit(topics: ["history"])
                    return try fake.success(HistoryActResult(state: .checking, message: nil, attempt: check.attempt))
                case .failure(let error):
                    return try fake.failure(error.rawValue, error.message)
                }
            },
        ]
    }

    private static func historyLocked(_ fake: isolated FakeTransport) throws -> String {
        if fake.session.state == .noVault { return try fake.failure("no_vault", "No vault is open.") }
        return try fake.failure("locked", "Unlock the vault first.")
    }
}

private struct HistoryFixture {
    enum Failure: String, Error {
        case notFound = "not_found"
        case changed
        case notOffered = "not_offered"
        case busy

        var message: String {
            switch self {
            case .notFound: "The decision is gone."
            case .changed: "The decision changed. Read the current decision."
            case .notOffered: "This action is not available for the decision."
            case .busy: "An owner check is active."
            }
        }
    }

    enum Action {
        case done(String)
        case checking(OwnerCheck)
    }

    let entries: [HistoryEntry]
    var details: [UInt64: PastDetail]
    var change: UInt64 = 0
    var attempt: HistoryAttempt?
    var check: OwnerCheck?

    func snapshot(_ request: HistoryRequest) -> HistorySnapshot {
        let stamp = String(format: "%016llx", change)
        if request.stamp == stamp {
            return HistorySnapshot(stamp: stamp, unchanged: true, entries: nil, agents: nil, more: nil, noneYet: nil, attempt: attempt)
        }
        let visible = entries.filter { entry in
            let agentID: UInt64 = entry.agent == "Codex" ? 1 : 2
            guard request.agentID == nil || request.agentID == agentID,
                  request.agent == nil || request.agent == entry.agent else { return false }
            switch request.filter {
            case .all: return true
            case .askedYou: return [.allowedByYou, .allowedOn, .deniedByYou, .deniedOn, .noAnswer, .timedOut, .invalidated].contains(entry.outcome)
            case .automatic: return [.allowedByBouncer, .deniedByBouncer].contains(entry.outcome)
            case .denied: return [.deniedByYou, .deniedOn, .deniedByBouncer, .denied, .tokenExpired].contains(entry.outcome)
            }
        }
        let agents = Set(entries.compactMap(\.agent)).sorted()
        return HistorySnapshot(stamp: stamp, unchanged: false, entries: visible, agents: agents, more: false, noneYet: false, attempt: attempt)
    }

    mutating func act(_ request: HistoryActRequest) -> Result<Action, Failure> {
        guard check == nil else { return .failure(.busy) }
        guard let detail = details[request.id] else { return .failure(.notFound) }
        guard detail.view == request.view else { return .failure(.changed) }
        guard let picked = detail.next.flatMap(\.buttons).first(where: { $0.id == request.button }),
              picked.target == nil else { return .failure(.notOffered) }
        if picked.loosens {
            change += 1
            let check = Self.prompt(attempt: change, method: .touchID)
            self.check = check
            attempt = HistoryAttempt(
                id: change, decision: request.id, button: request.button, state: .checking, message: nil
            )
            return .success(.checking(check))
        }
        let next = detail.next.filter { row in
            if [.alwaysAsk, .never].contains(request.button) {
                return !row.buttons.contains { $0.id == .alwaysAsk || $0.id == .never || $0.loosens }
            }
            return !row.buttons.contains { $0.id == request.button }
        }
        change += 1
        details[request.id] = PastDetail(
            id: detail.id, view: String(format: "%064llx", change), facts: detail.facts,
            reason: detail.reason, note: detail.note, command: detail.command, details: detail.details, next: next
        )
        let item = detail.facts.credentials.first ?? "the credential"
        let agent = detail.facts.agent
        let message = switch request.button {
        case .forget: "Forgotten. Matching runs ask you again."
        case .never: "\(agent) never gets \(item)."
        case .alwaysAsk: "Each use of \(item) by \(agent) now asks you."
        default: "The rule is removed."
        }
        return .success(.done(message))
    }

    mutating func finish(_ reply: CoreRequest, unlocked: Bool) -> Result<OwnerCheck?, Failure> {
        guard let check, check.checkID == reply.checkID, let attempt else { return .failure(.notFound) }
        let fallback: [OwnerCheckOutcome] = [.usePassphrase, .unavailable, .notEnrolled, .lockedOut]
        if unlocked, let outcome = reply.outcome, fallback.contains(outcome) {
            let next = Self.prompt(attempt: attempt.id, method: .passphrase)
            self.check = next
            return .success(next)
        }
        if unlocked, reply.outcome == .passphrase, reply.passphrase != FakeTransport.fixturePassphrase {
            let next = Self.prompt(attempt: attempt.id, method: .passphrase, error: .wrongPassphrase)
            self.check = next
            return .success(next)
        }
        self.check = nil
        let passed = unlocked && (reply.outcome == .passed || reply.outcome == .passphrase)
        let message = passed
            ? "Saved. Safety rules can still ask."
            : (unlocked ? "The owner check was cancelled." : "The vault is locked.")
        change += 1
        self.attempt = HistoryAttempt(
            id: attempt.id, decision: attempt.decision, button: attempt.button,
            state: passed ? .success : .failed, message: message
        )
        if passed, let detail = details[attempt.decision] {
            var next = detail.next.filter { row in !row.buttons.contains { $0.id == attempt.button } }
            if attempt.button == .allow {
                next.insert(Self.row("Rule: Allow read in apassy",
                    Self.button(.removeAnswer, "Remove", "Remove the rule: Allow read in apassy")), at: 0)
            }
            details[attempt.decision] = PastDetail(
                id: detail.id, view: String(format: "%064llx", change), facts: detail.facts,
                reason: detail.reason, note: detail.note, command: detail.command, details: detail.details, next: next
            )
        }
        return .success(nil)
    }

    private static func prompt(attempt: UInt64, method: OwnerCheck.Method, error: OwnerCheck.Failure? = nil) -> OwnerCheck {
        OwnerCheck(
            checkID: UUID().uuidString, attempt: attempt, question: nil, method: method, title: "Confirm the rule change",
            reason: "Confirm the rule change.", fresh: true, allowPassphrase: method == .touchID, error: error,
            subject: "history"
        )
    }

    static func initial() -> Self {
        let now = Date().timeIntervalSince1970
        let examples: [(UInt64, String, String, HistoryOutcome, String, [NextRow])] = [
            (812, "Codex", "Resend", .allowedByYou, "First time in this project.", [
                row("Allow read in apassy without asking", detail: "For every agent, with Resend. Safety rules still ask.",
                    button(.allow, "Allow…", "Allow read in apassy without asking", loosens: true)),
                standing("Codex", "Resend"),
            ]),
            (811, "Claude Code", "Stripe test", .allowedByBouncer, "The command matches a remembered pattern.", [
                row("Remembered command", button(.forget, "Forget", "Forget the remembered command")),
                standing("Claude Code", "Stripe test"),
            ]),
            (810, "Codex", "Stripe live", .deniedByYou, "You denied this request.", [
                row("Never for Codex.", button(.openCredential, "Open Credential", "Open Stripe live", item: 12)),
            ]),
            (809, "Codex", "Resend", .allowedByYou, "Codex always asks for this credential.", [
                row("Always asks for Codex", button(.removeException, "Remove…", "Remove Always ask for Codex", loosens: true)),
            ]),
            (808, "Codex", "Resend", .allowedByYou, "Always ask me is on.", [
                row("Always ask me", button(.turnOff, "Turn Off…", "Turn off Always ask me", loosens: true)),
                standing("Codex", "Resend"),
            ]),
            (807, "Codex", "Stripe live", .allowedByYou, "This credential is for production.", [
                row("This production credential asks every time.",
                    button(.openCredential, "Open Credential", "Open Stripe live", item: 12)),
            ]),
            (806, "Codex", "Resend", .allowedByYou, "First time in this project.", [
                row("This run used 2 credentials. Change their rules in each credential."),
            ]),
            (805, "Codex", "Resend", .allowedByBouncer, "A remembered answer allowed this use.", [
                row("Rule: Allow read in apassy", button(.removeAnswer, "Remove", "Remove the rule: Allow read in apassy")),
                standing("Codex", "Resend"),
            ]),
        ]
        let entries = examples.enumerated().map { index, example in
            let (id, agent, item, outcome, reason, _) = example
            return HistoryEntry(
                key: "d:\(id)", source: .decision, id: id, at: now - Double(index * 180),
                kind: .run, agent: agent, remoteAgent: false, credential: item,
                production: item == "Stripe live", project: "apassy", outcome: outcome, device: nil,
                reason: reason, text: nil, detail: true
            )
        }
        let details = Dictionary(uniqueKeysWithValues: zip(entries, examples).map { entry, example in
            let (id, agent, item, outcome, reason, next) = example
            let facts = PastDetail.Facts(
                agent: agent, credentials: id == 806 ? [item, "Sentry"] : [item], project: "apassy",
                action: "read", hosts: ["api.resend.com"], at: entry.at, outcome: outcome, device: nil
            )
            return (id, PastDetail(
                id: id, view: String(format: "%064llx", id), facts: facts, reason: reason, note: "",
                command: "npm run send-test-mail", details: [.init(label: "Asked you", value: "Yes")], next: next
            ))
        })
        let access = HistoryEntry(
            key: "r:7", source: .accessRequest, id: 7, at: now - 30_000, kind: .request,
            agent: "Codex", remoteAgent: false, credential: "Resend", production: false, project: "apassy",
            outcome: .deniedByYou, device: nil, reason: "", text: "Request for credential access", detail: false
        )
        return Self(entries: entries + [access], details: details)
    }

    private static func row(_ text: String, detail: String? = nil, _ buttons: NextButton...) -> NextRow {
        NextRow(text: text, detail: detail, buttons: buttons)
    }

    private static func button(
        _ id: NextButton.ID, _ label: String, _ spoken: String, loosens: Bool = false, item: UInt64? = nil
    ) -> NextButton {
        NextButton(
            id: id, label: label, spoken: spoken, role: id == .never ? .destructive : .bordered,
            loosens: loosens, target: item.map { .init(item: $0, settings: nil) }
        )
    }

    private static func standing(_ agent: String, _ item: String) -> NextRow {
        row("Next uses by \(agent)",
            button(.alwaysAsk, "Always Ask", "Always ask \(agent) for \(item)"),
            button(.never, "Never", "Never give \(item) to \(agent)"))
    }
}
