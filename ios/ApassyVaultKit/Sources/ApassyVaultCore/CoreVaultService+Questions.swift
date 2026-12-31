#if !os(watchOS)
import ApassyVaultKit
import Foundation

// Questions through the relay over the core (contract ios-core-v1 section 5.10). The core refuses
// these calls in the AutoFill extension.
extension CoreVaultService {
    public func accessRequestsHistory() async throws -> AccessRequestsSnapshot { try await call("access_requests_history") }
    public func accessRequestsList() async throws -> AccessRequestsSnapshot { try await call("access_requests_list") }
    public func accessRequestPrepare(_ request: RelayAccessRequest, choice: AccessChoice) async throws -> PreparedAccessAnswer {
        try await call("access_request_prepare", ["vault_id":request.vault_id,"team_id":request.card.team_id,"qid":request.card.qid,"digest":request.digest,"kind":choice.rawValue])
    }
    public func accessRequestAnswer(_ request: RelayAccessRequest, choice: AccessChoice, prepared: PreparedAccessAnswer, signature: Data?) async throws -> SentAccessAnswer {
        var input:[String:Any] = ["vault_id":request.vault_id,"team_id":request.card.team_id,"qid":request.card.qid,"digest":request.digest,"kind":choice.rawValue,"time":prepared.time]
        if let signature { input["signature"] = Base64URL.encode(signature) }
        return try await call("access_request_answer", input)
    }
    public func accessRequestCancelPrepared() async { try? await call("access_request_cancel_prepared") }
    // ADR 0049 credential requests: the core keeps the values of a prepared answer in erasing
    // buffers; the request JSON here is a Swift string and cannot be wiped.
    public func credentialRequestsList() async throws -> CredentialRequestsSnapshot { try await call("credential_requests_list") }
    public func credentialRequestPrepare(_ request: RelayCredentialRequest, choice: CredentialChoice, values: [CredentialValue]) async throws -> CredentialPrepared {
        try await call("credential_request_prepare", [
            "vault_id": request.vault_id, "team_id": request.card.team_id, "qid": request.card.qid, "digest": request.digest, "kind": choice.rawValue,
            "values": values.map { ["name": $0.name, "value": $0.value] },
        ])
    }
    public func credentialRequestAnswer(_ request: RelayCredentialRequest, choice: CredentialChoice, prepared: CredentialPrepared, signature: Data?) async throws -> SentCredentialAnswer {
        var input: [String: Any] = ["vault_id": request.vault_id, "team_id": request.card.team_id, "qid": request.card.qid, "digest": request.digest, "kind": choice.rawValue, "time": prepared.time]
        if let signature { input["signature"] = Base64URL.encode(signature) }
        return try await call("credential_request_answer", input)
    }
    public func credentialRequestCancelPrepared() async { try? await call("credential_request_cancel_prepared") }
    // ADR 0053 declaration requests.
    public func declarationRequestsList() async throws -> DeclarationRequestsSnapshot { try await call("declaration_requests_list") }
    public func declarationRequestPrepare(_ request: RelayDeclarationRequest, choice: DeclarationChoice) async throws -> DeclarationPrepared {
        try await call("declaration_request_prepare", ["vault_id": request.vault_id, "team_id": request.card.team_id, "qid": request.card.qid, "digest": request.digest, "kind": choice.rawValue])
    }
    public func declarationRequestAnswer(_ request: RelayDeclarationRequest, choice: DeclarationChoice, prepared: DeclarationPrepared, signature: Data?) async throws {
        var input: [String: Any] = ["vault_id": request.vault_id, "team_id": request.card.team_id, "qid": request.card.qid, "digest": request.digest, "kind": choice.rawValue, "time": prepared.time]
        if let signature { input["signature"] = Base64URL.encode(signature) }
        try await call("declaration_request_answer", input)
    }
    public func declarationRequestCancelPrepared() async { try? await call("declaration_request_cancel_prepared") }
    public func requestHistory() async throws -> RequestHistorySnapshot {
        try await call("request_history")
    }

    public func clearRequestHistory(vaultID: String) async throws {
        try await call("clear_request_history", ["vault_id": vaultID])
    }

    /// The questions of every vault that the core keeps (`vaults`), or of the selected vault with
    /// an older core.
    public func questionsList() async throws -> QuestionsList { try await call("questions_list") }

    private struct Unlocked: Decodable, Sendable {
        var vaultID: String
        var status: QuestionsStatus

        enum CodingKeys: String, CodingKey {
            case status
            case vaultID = "vault_id"
        }
    }

    public func questionsUnlock(vaultID: String, passphrase: String) async throws -> QuestionsStatus {
        try await call("questions_unlock", ["vault_id": vaultID, "passphrase": passphrase], as: Unlocked.self).status
    }

    private struct Waited: Decodable, Sendable { var changed: Bool }

    public func questionsWait(timeout: Int) async throws -> Bool {
        try await call("questions_wait", ["timeout": timeout], as: Waited.self).changed
    }

    public func questionOpen(qid: String) async throws -> RemoteQuestion {
        try await call("question_open", ["qid": qid])
    }

    public func questionAnswerString(qid: String, answer: RemoteAnswer) async throws -> PreparedAnswer {
        try await questionAnswerString(qid: qid, answer: answer, vaultID: nil)
    }

    public func questionAnswerString(qid: String, answer: RemoteAnswer, vaultID: String?) async throws
        -> PreparedAnswer
    {
        try await questionAnswerString(qid: qid, answer: answer, vaultID: vaultID, teamID: nil)
    }

    public func questionAnswerString(qid: String, answer: RemoteAnswer, vaultID: String?, teamID: String?) async throws
        -> PreparedAnswer
    {
        var params = answer.parameters
        params["qid"] = qid
        if let vaultID { params["vault_id"] = vaultID }
        if let teamID { params["team_id"] = teamID }
        return try await call("question_answer_string", params)
    }

    public func questionAnswer(qid: String, answer: RemoteAnswer, time: Int64, signature: Data?) async throws
        -> SentAnswer
    {
        try await questionAnswer(qid: qid, answer: answer, time: time, signature: signature, vaultID: nil)
    }

    public func questionAnswer(
        qid: String, answer: RemoteAnswer, time: Int64, signature: Data?, vaultID: String?
    ) async throws -> SentAnswer {
        try await questionAnswer(
            qid: qid, answer: answer, time: time, signature: signature, vaultID: vaultID, teamID: nil)
    }

    public func questionAnswer(
        qid: String, answer: RemoteAnswer, time: Int64, signature: Data?, vaultID: String?, teamID: String?
    ) async throws -> SentAnswer {
        var params = answer.parameters
        params["qid"] = qid
        params["time"] = time
        if let signature { params["signature"] = Base64URL.encode(signature) }
        if let vaultID { params["vault_id"] = vaultID }
        if let teamID { params["team_id"] = teamID }
        return try await call("question_answer", params)
    }

    public func answerKeyRegister(publicKey: Data) async throws -> AnswerKeyRegistration {
        try await call("answer_key_register", ["public_key": Base64URL.encode(publicKey)])
    }

    public func pushTokenSet(token: Data, environment: PushEnvironment) async throws {
        let hex = token.map { String(format: "%02x", $0) }.joined()
        try await call("push_token_set", ["token": hex, "environment": environment.rawValue])
    }

    public func pushTokenClear() async throws -> PushCleared { try await call("push_token_clear") }

    public func pushSummaryKeys() async throws -> [PushSummaryKey] {
        let answer: PushSummaryKeys = try await call("push_summary_keys")
        return answer.keys
    }

    public func joinAttach(link: String, deviceName: String, answerKey: Data) async throws -> AttachInfo {
        try await call(
            "join_attach",
            ["link": link, "device_name": deviceName, "answer_key": Base64URL.encode(answerKey)])
    }

    public func joinAttachPoll() async throws -> AttachInfo { try await call("join_attach_poll") }

    public func joinAttachCancel() async throws { try await call("join_attach_cancel") }
}
#endif
