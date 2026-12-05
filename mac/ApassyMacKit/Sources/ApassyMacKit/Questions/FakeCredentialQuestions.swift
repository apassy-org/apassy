import Foundation
import Synchronization

public extension FakeTransport {
    /// Install a synthetic credential question in a preview or test transport.
    func installCredentialQuestions() {
        let desk = FakeCredentialDesk()
        for op in ["questions", "question_items", "question_answer", "question_later"] {
            register(op: op) { fake, data in
                try desk.respond(fake, op: op, data: data)
            }
        }
        registerOwnerCheckFinish(subject: "credential") { fake, data in
            try desk.finish(fake, data: data)
        }
    }
}

private final class FakeCredentialDesk: Sendable {
    private struct Store: Sendable {
        var question: Question? = FakeCredentialDesk.question
        var check: OwnerCheck?
        var attempt: QuestionAttempt?
        var closed: ClosedQuestion?
        var nextAttempt: UInt64 = 0
    }

    private let store = Mutex(Store())

    private static let question = Question(
        id: 4_503_599_627_370_497, view: String(repeating: "e", count: 64),
        position: 1, count: 1, agent: "Claude Code", credentials: [],
        title: "Claude Code asks for a Google OAuth client",
        project: .init(label: "apassy"), projectText: "apassy", action: "", hosts: [],
        reason: "", why: "", command: nil, production: false, cloud: false, flags: [],
        answers: .init(once: false, inProject: nil, save: true, useExisting: true),
        defaultOnce: false, fresh: true, secondsLeft: 216, waitingForUnlock: false,
        kind: .credential, name: "Google OAuth client", purpose: "For the sign-in test.",
        whereToGet: "console.cloud.google.com/apis/credentials", whereDomain: "google.com", saveTo: "Personal",
        fields: [
            .init(label: "Client ID", envName: "GOOGLE_CLIENT_ID", secret: false, kind: "text"),
            .init(label: "Client secret", envName: "GOOGLE_CLIENT_SECRET", secret: true, kind: "secret"),
        ]
    )

    private static let items: [QuestionItem] = [
        .init(id: 12, name: "Google OAuth (staging)", subtitle: "Login · 2 fields",
              envNames: ["GOOGLE_STAGE_ID", "GOOGLE_STAGE_SECRET"]),
        .init(id: 25, name: "Google OAuth (test)", subtitle: "Login · 2 fields",
              envNames: ["GOOGLE_TEST_ID", "GOOGLE_TEST_SECRET"]),
    ]

    func respond(_ fake: isolated FakeTransport, op: String, data: Data) throws -> String {
        if op == "questions" {
            return try store.withLock { state in
                if fake.session.state != .unlocked {
                    if let id = state.check?.checkID { fake.emitOwnerCheck(.cancel(id)) }
                    state.question = nil
                    state.check = nil
                    state.attempt = nil
                    state.closed = nil
                }
                return try fake.success(QuestionSnapshot(
                    broker: true, vault: fake.session.state,
                    questions: state.question.map { [$0] } ?? [],
                    closed: state.closed.map { [$0] } ?? [], attempt: state.attempt
                ))
            }
        }

        if op == "question_later" {
            store.withLock { state in
                if let check = state.check {
                    fake.emitOwnerCheck(.cancel(check.checkID))
                    state.check = nil
                    state.attempt = nil
                    fake.emit(topics: ["questions"])
                }
            }
            return try fake.success(EmptyResult())
        }

        // Decode metadata only. The fake never reads or keeps the input values.
        let request = try JSONDecoder().decode(CredentialQuestionRequest.self, from: data)
        guard fake.session.state == .unlocked else { return try fake.failure("locked", "Unlock the vault.") }

        return try store.withLock { state in
            guard let question = state.question, question.id == request.id else {
                return try fake.failure("not_waiting", "The request ended.")
            }
            guard question.view == request.view else {
                return try fake.failure("changed", "The request changed.")
            }
            if op == "question_items" {
                let query = request.query?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                return try fake.success(QuestionItemsReply(items: Self.items.filter {
                    query.isEmpty || $0.name.localizedCaseInsensitiveContains(query)
                }))
            }
            guard request.auto != true, let answer = request.answer else {
                return try fake.failure("not_offered", "This answer is unavailable.")
            }
            guard state.check == nil else { return try fake.failure("busy", "An owner check is active.") }
            switch answer {
            case .deny:
                Self.close(.deny, question: question, state: &state)
                fake.emit(topics: ["questions"])
                return try fake.success(QuestionAnswerReply(state: .done, outcome: "denied"))
            case .save:
                state.nextAttempt += 1
                Self.close(.save, question: question, state: &state)
                state.attempt = QuestionAttempt(
                    id: state.nextAttempt, question: question.id, answer: .save, state: .success, message: nil
                )
            case .useExisting:
                guard let item = request.item, Self.items.contains(where: { $0.id == item }) else {
                    return try fake.failure("not_offered", "This credential is unavailable.")
                }
                state.nextAttempt += 1
                let check = Self.check(attempt: state.nextAttempt, question: question.id, item: item, method: .touchID)
                state.check = check
                state.attempt = QuestionAttempt(
                    id: state.nextAttempt, question: question.id, answer: .useExisting, state: .checking, message: nil
                )
                fake.emitOwnerCheck(.check(check))
            case .once, .inProject:
                return try fake.failure("not_offered", "This answer is unavailable.")
            }
            fake.emit(topics: ["questions"])
            return try fake.success(QuestionAnswerReply(state: .checking, attempt: state.nextAttempt))
        }
    }

    func finish(_ fake: isolated FakeTransport, data: Data) throws -> String {
        struct Reply: Decodable {
            let checkID: String
            let outcome: OwnerCheckOutcome
            enum CodingKeys: String, CodingKey { case checkID = "check_id", outcome }
        }
        let reply = try JSONDecoder().decode(Reply.self, from: data)
        return try store.withLock { state in
            guard let check = state.check, let question = state.question, check.checkID == reply.checkID else {
                return try fake.failure("not_found", "The owner check ended.")
            }
            state.check = nil
            let passed = (check.method == .touchID && reply.outcome == .passed)
                || (check.method == .passphrase && reply.outcome == .passphrase)
            if let item = check.item, check.method == .touchID,
               [.usePassphrase, .unavailable, .notEnrolled, .lockedOut].contains(reply.outcome) {
                let next = Self.check(attempt: check.attempt, question: question.id, item: item, method: .passphrase)
                state.check = next
                fake.emitOwnerCheck(.check(next))
            } else {
                if passed { Self.close(.useExisting, question: question, state: &state) }
                state.attempt = QuestionAttempt(
                    id: check.attempt, question: question.id, answer: .useExisting,
                    state: passed ? .success : .failed, message: passed ? nil : "The owner check ended."
                )
            }
            fake.emit(topics: ["questions"])
            return try fake.success(EmptyResult())
        }
    }

    private static func check(attempt: UInt64, question: UInt64, item: UInt64, method: OwnerCheck.Method) -> OwnerCheck {
        OwnerCheck(
            checkID: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            attempt: attempt, question: question, method: method, title: "Use a credential",
            reason: "let this agent use an existing credential", fresh: true, allowPassphrase: method == .touchID,
            error: nil, subject: "credential", item: item
        )
    }

    private static func close(_ answer: QuestionAnswer, question: Question, state: inout Store) {
        let outcome = answer == .save ? "saved" : (answer == .useExisting ? "linked" : "denied")
        state.question = nil
        state.closed = ClosedQuestion(
            id: question.id, agent: question.agent, kind: .answeredHere, outcome: outcome,
            at: Date().timeIntervalSince1970, questionKind: .credential
        )
    }
}
