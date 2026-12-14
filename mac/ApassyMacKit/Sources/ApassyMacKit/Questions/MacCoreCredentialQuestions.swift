import Foundation

struct CredentialQuestionRequest: Codable, Sendable {
    let op: String
    let id: UInt64
    let view: String
    var answer: QuestionAnswer?
    var item: UInt64?
    var query: String?
    var auto: Bool?
}

struct CredentialQuestionInputError: Error {
    let message: String
}

extension MacCore {
    func credentialItems(for question: Question, query: String) async throws -> [QuestionItem] {
        let reply: QuestionItemsReply = try await send(CredentialQuestionRequest(
            op: "question_items", id: question.id, view: question.view, query: query
        ))
        return reply.items
    }

    func linkCredential(for question: Question, item: UInt64) async throws -> QuestionAnswerReply {
        try await send(CredentialQuestionRequest(
            op: "question_answer", id: question.id, view: question.view, answer: .useExisting, item: item
        ))
    }

    func saveCredential(for question: Question, values: [SecretInput]) async throws -> QuestionAnswerReply {
        let metadata = try JSONEncoder().encode(CredentialQuestionRequest(
            op: "question_answer", id: question.id, view: question.view, answer: .save
        ))
        return try await sendCredentialValues(metadata: metadata, values: values)
    }

    func saveRemoteCredential(for question: Question, values: [SecretInput]) async throws -> QuestionAnswerReply {
        let metadata = try JSONEncoder().encode(CardOperation(op: "card_answer", id: question.id, answer: "allow"))
        return try await sendCredentialValues(metadata: metadata, values: values)
    }

    private func sendCredentialValues(metadata: Data, values: [SecretInput]) async throws -> QuestionAnswerReply {
        let key = #","values":["#.utf8
        var bytes = [UInt8]()
        // Reserve before writing values so the array does not move un-erased bytes.
        bytes.reserveCapacity(metadata.count + key.count + values.reduce(0) { $0 + 2 * $1.count + 3 } + 3)
        bytes.append(contentsOf: metadata.dropLast())
        bytes.append(contentsOf: key)
        do {
            for (index, input) in values.enumerated() {
                if index > 0 { bytes.append(44) }
                bytes.append(34)
                try input.appendHex(to: &bytes)
                bytes.append(34)
            }
            bytes.append(contentsOf: [93, 125, 0])
        } catch {
            eraseItemBytes(&bytes)
            throw error
        }
        let reply = try await call(raw: CoreRequestBytes(bytes))
        let envelope = try JSONDecoder().decode(CoreEnvelope<QuestionAnswerReply>.self, from: Data(reply.utf8))
        if envelope.ok, let result = envelope.result { return result }
        if let error = envelope.error {
            if error.code == "invalid_input" { throw CredentialQuestionInputError(message: error.message) }
            throw error.error
        }
        throw CoreError.internal("Incomplete credential response.")
    }
}
