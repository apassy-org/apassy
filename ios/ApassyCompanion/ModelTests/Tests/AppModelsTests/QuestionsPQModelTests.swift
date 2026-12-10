import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing
@testable import AppModels

private final class QuestionPQKeys: AccessOwnerApprovalKeys, AccessOwnerApprovalAttempt {
    let key = Data(repeating: 8, count: 1952)
    let purposes = Mutex<[String]>([])
    let available: Bool
    init(available: Bool = true) { self.available = available }
    func publicKey(keyID: String) throws -> Data {
        guard available else { throw CompanionKeyError.invalidKey }
        return key
    }
    func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt { self }
    func cancel() {}
    func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
        throw CompanionKeyError.invalidKey
    }
    func signAuthority(enrollment: AccessOwnerApproval, purpose: String, message: Data, expires: UInt64, reason: String) async throws -> Data {
        purposes.withLock { $0.append(purpose) }
        return Data("APQ2".utf8) + Data(repeating: 4, count: 3309)
    }
}

@MainActor @Suite struct QuestionsPQModelTests {
    @Test(arguments: [false, true]) func enrolledRunAndConnectUseDistinctPQProofs(connect: Bool) async throws {
        let (service, classical, keys, model, question) = await fixture(connect: connect)
        if connect { await model.answerConnect(allow: true, for: question) }
        else { await model.send(AnswerBar.make(for: question.card!).primary!, for: question) }
        #expect(keys.purposes.withLock { $0 } == [connect ? "connect-allow" : "question"])
        #expect(classical.reasons.isEmpty)
        #expect(await service.sentAnswers().first?.signature?.count == 3313)
    }

    @Test(arguments: [false, true]) func missingKeyOrStrippedPreparationCannotUseClassical(strip: Bool) async throws {
        let (service, classical, keys, model, question) = await fixture(strip: strip, available: strip)
        await model.send(AnswerBar.make(for: question.card!).primary!, for: question)
        #expect(keys.purposes.withLock { $0.isEmpty })
        #expect(classical.reasons.isEmpty && classical.renewals == 0)
        #expect(await service.sentAnswers().isEmpty)
    }

    @Test func enrolledDenialUsesNoBiometricSigner() async throws {
        let (service, classical, keys, model, question) = await fixture()
        await model.send(AnswerBar.make(for: question.card!).deny, for: question)
        #expect(keys.purposes.withLock { $0.isEmpty })
        #expect(classical.reasons.isEmpty)
        #expect(await service.sentAnswers().first?.signature == nil)
    }

    private func fixture(connect: Bool = false, strip: Bool = false, available: Bool = true) async -> (PreviewVaultService, ScriptedSigner, QuestionPQKeys, QuestionsModel, RemoteQuestion) {
        let service = PreviewVaultService()
        let classical = ScriptedSigner()
        let keys = QuestionPQKeys(available: available)
        let question = connect ? PreviewVaultService.sampleConnectQuestion() : PreviewVaultService.sampleQuestion()
        await service.setQuestions(enabled: true, questions: [question], answerKey: classical.key)
        let enrolled = AccessOwnerApproval(account: "questions-vault:fixture-vault", team: "t_7k2m5q4x3c",
            vault: "fixture-vault", device: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", relay_device_id: 3,
            epoch: 1, key_id: UUID().uuidString, public_key: Base64URL.encode(keys.key), role: "phone")
        await service.setQuestionsOwnerApproval(enrolled, stripPrepared: strip)
        let model = QuestionsModel(service: service, signers: SharedAnswerSigners(signer: classical), push: nil,
            deviceName: "Synthetic iPhone", ownerKeys: keys)
        await model.refresh()
        return (service, classical, keys, model, question)
    }
}
