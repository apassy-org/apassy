import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The requests of Macs that each serve their own queue, in one vault. Synthetic values only.
@MainActor
@Suite("Queues of independent Macs")
struct MacQueuesModelTests {
    private nonisolated static let primary = "t_7k2m5q4x3c"
    private nonisolated static let studio = "t_studio0001"
    private nonisolated static let laptop = "t_laptop0001"

    private func question(_ qid: String, mac: String, team: String) -> RemoteQuestion {
        var question = PreviewVaultService.sampleQuestion(qid: qid)
        question.askerName = mac
        question.teamID = team
        question.ownQueue = team == Self.primary ? nil : true
        return question
    }

    private struct World {
        let service: PreviewVaultService
        let model: QuestionsModel
        let signer: ScriptedSigner
    }

    private func world(_ questions: [RemoteQuestion], macs: [QuestionsMac]) async -> World {
        let service = PreviewVaultService()
        let signer = ScriptedSigner()
        let suite = "mac-queues-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let model = QuestionsModel(
            service: service, signer: signer, push: nil, deviceName: "Test iPhone", defaults: defaults,
            retryInterval: .milliseconds(10))
        await service.setQuestionsMacs(macs)
        await service.setQuestions(enabled: true, questions: questions)
        await model.refresh()
        return World(service: service, model: model, signer: signer)
    }

    private var bothMacs: [QuestionsMac] {
        [QuestionsMac(teamID: Self.studio, macName: "Studio"), QuestionsMac(teamID: Self.laptop, macName: "Laptop")]
    }

    private func question(of team: String, in model: QuestionsModel) throws -> RemoteQuestion {
        try #require(model.questions.first { $0.teamID == team })
    }

    private func bar(_ question: RemoteQuestion) throws -> AnswerBar {
        AnswerBar.make(for: try #require(question.card))
    }

    @Test("the same qid from two Macs is two requests, and each answer goes to its own Mac")
    func sameQid() async throws {
        let world = await world(
            [question("same", mac: "Studio", team: Self.studio), question("same", mac: "Laptop", team: Self.laptop)],
            macs: bothMacs)
        #expect(world.model.waitingCount == 2)
        let laptop = try question(of: Self.laptop, in: world.model)
        let waitingStudio = try question(of: Self.studio, in: world.model)
        #expect(laptop.requestIdentity != waitingStudio.requestIdentity)

        await world.model.send(try bar(laptop).deny, for: laptop)
        var sent = await world.service.sentAnswers()
        #expect(sent.map(\.teamID) == [Self.laptop])
        #expect(world.model.delivery(for: laptop) == .sent(.deny))
        // The request of the other Mac still waits.
        let studio = try question(of: Self.studio, in: world.model)
        #expect(studio.answered == nil)
        #expect(world.model.delivery(for: studio) == nil)
        #expect(world.model.waiting.map(\.teamID) == [Self.studio])

        await world.model.send(try #require(try bar(studio).primary), for: studio)
        sent = await world.service.sentAnswers()
        #expect(sent.map(\.teamID) == [Self.laptop, Self.studio])
        #expect(sent.last?.signature != nil)
        #expect(world.signer.reasons.count == 1)
        #expect(Set(world.model.history.map(\.id)).count == 2)
    }

    @Test("the primary route and a queue of the same qid stay apart")
    func primaryAndQueue() async throws {
        let world = await world(
            [question("same", mac: "Main", team: Self.primary), question("same", mac: "Studio", team: Self.studio)],
            macs: [QuestionsMac(teamID: Self.studio, macName: "Studio")])
        let primary = try question(of: Self.primary, in: world.model)
        #expect(primary.queueTeam == nil)
        await world.model.send(try bar(primary).deny, for: primary)
        #expect(await world.service.sentAnswers().map(\.teamID) == [Self.primary])
        #expect(world.model.waiting.map(\.teamID) == [Self.studio])
    }

    @Test("the first Mac is away: the second one gets its answer")
    func firstMacAway() async throws {
        let world = await world(
            [question("a", mac: "Studio", team: Self.studio), question("b", mac: "Laptop", team: Self.laptop)],
            macs: [
                QuestionsMac(teamID: Self.studio, macName: "Studio", error: VaultError.Code.relayUnreachable.rawValue),
                QuestionsMac(teamID: Self.laptop, macName: "Laptop"),
            ])
        #expect(world.model.questions.map(\.teamID) == [Self.laptop])
        let laptop = try question(of: Self.laptop, in: world.model)
        #expect(world.model.listActions(for: laptop, now: .now).canDeny)
        await world.model.send(try #require(try bar(laptop).primary), for: laptop)
        #expect(await world.service.sentAnswers().map(\.teamID) == [Self.laptop])
    }

    @Test("another Mac that goes away during Face ID does not stop the answer")
    func otherMacLeavesDuringFaceID() async throws {
        let world = await world(
            [question("a", mac: "Studio", team: Self.studio), question("b", mac: "Laptop", team: Self.laptop)],
            macs: bothMacs)
        let laptop = try question(of: Self.laptop, in: world.model)
        world.signer.beforeSigning { [service = world.service] in
            await service.setQuestionsMacs([
                QuestionsMac(teamID: Self.studio, macName: "Studio", error: "relay_unreachable"),
                QuestionsMac(teamID: Self.laptop, macName: "Laptop"),
            ])
        }
        await world.model.send(try #require(try bar(laptop).primary), for: laptop)
        #expect(await world.service.sentAnswers().map(\.teamID) == [Self.laptop])
    }

    @Test("the queue ends during Face ID: nothing is sent, on no other way either")
    func revokedDuringFaceID() async throws {
        let world = await world(
            [question("same", mac: "Studio", team: Self.studio), question("same", mac: "Laptop", team: Self.laptop)],
            macs: bothMacs)
        let laptop = try question(of: Self.laptop, in: world.model)
        world.signer.beforeSigning { [service = world.service] in
            await service.setQuestionsMacs([QuestionsMac(teamID: Self.studio, macName: "Studio")])
        }
        await world.model.send(try #require(try bar(laptop).primary), for: laptop)
        #expect(await world.service.sentAnswers().isEmpty)
        guard case .failed = world.model.delivery(for: laptop) else {
            Issue.record("the answer to a Mac that left did not fail")
            return
        }
        #expect(world.model.questions.map(\.teamID) == [Self.studio])
    }

    // MARK: Access requests

    /// Signs only as the key of one team, as the keychain of an iPhone that joined that team.
    private struct OneTeamSigners: AnswerSigners {
        let team: String
        let signer = AccessKey()

        func joinKey(team: String?) throws -> Data { try signer.publicKey() }
        func signer(team: String?, registered: Data?) -> (any AnswerSigner)? {
            team == self.team && registered == AccessKey.key ? signer : nil
        }
        func renew(team: String?) throws -> Data { try signer.renew() }
    }

    private struct AccessKey: AnswerSigner {
        static let key = Data([4] + [UInt8](repeating: 1, count: 64))

        var canSignAccess: Bool { true }
        func publicKey() throws -> Data { Self.key }
        func renew() throws -> Data { Self.key }
        func sign(_ message: Data, reason: String) async throws -> Data { Data("ordinary".utf8) }
        func signAccess(_ message: Data, reason: String, authentication: ApprovalAuthentication) async throws -> Data {
            Data("access".utf8)
        }
    }

    /// The sample request, asked by the Mac behind `team`.
    private func access(team: String, device: String, ownQueue: Bool?) throws -> RelayAccessRequest {
        let sample = PreviewVaultService.sampleAccessRequest()
        var json = try #require(
            try JSONSerialization.jsonObject(with: JSONEncoder().encode(sample)) as? [String: Any])
        var card = try #require(json["card"] as? [String: Any])
        var asker = try #require(card["asker"] as? [String: Any])
        asker["device"] = device
        card["asker"] = asker
        card["team_id"] = team
        json["card"] = card
        json["own_queue"] = ownQueue
        return try JSONDecoder().decode(RelayAccessRequest.self, from: JSONSerialization.data(withJSONObject: json))
    }

    @Test("an access request in a queue is signed with the key of the vault's team, and only its Mac gets it")
    func accessInAQueue() async throws {
        let service = PreviewVaultService()
        let first = try access(team: Self.studio, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000001", ownQueue: true)
        let second = try access(team: Self.laptop, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000002", ownQueue: true)
        #expect(first.card.qid == second.card.qid && first.id != second.id)
        await service.setAccessRequests([first, second])
        let model = AccessRequestsModel(service: service, signers: OneTeamSigners(team: Self.primary))
        await model.refresh()
        #expect(!model.canAllow(second), "no key is known for the queue alone")
        model.primaryTeam = { _ in Self.primary }
        #expect(model.canAllow(second))
        await model.answer(second, choice: .allow_once)
        let posts = await service.accessPosts()
        #expect(posts.map(\.identity) == [second.id])
        #expect(posts.first?.signature == Data("access".utf8))
        #expect(model.actionable(first))
    }

    @Test("the key of the vault's team never stands in for another team that is no queue")
    func primaryRowKeepsItsKey() async throws {
        let row = try access(team: Self.studio, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000001", ownQueue: nil)
        let service = PreviewVaultService()
        await service.setAccessRequests([row])
        let model = AccessRequestsModel(service: service, signers: OneTeamSigners(team: Self.primary))
        model.primaryTeam = { _ in Self.primary }
        await model.refresh()
        #expect(!model.canAllow(row))
    }

    // MARK: Declaration requests

    /// The sample request, asked by the Mac behind `team`.
    private func declaration(team: String, device: String, ownQueue: Bool?) throws -> RelayDeclarationRequest {
        let sample = PreviewVaultService.sampleDeclarationRequest(answerKey: AccessKey.key)
        var json = try #require(
            try JSONSerialization.jsonObject(with: JSONEncoder().encode(sample)) as? [String: Any])
        var card = try #require(json["card"] as? [String: Any])
        var asker = try #require(card["asker"] as? [String: Any])
        asker["device"] = device
        card["asker"] = asker
        card["team_id"] = team
        json["card"] = card
        json["own_queue"] = ownQueue
        return try JSONDecoder().decode(
            RelayDeclarationRequest.self, from: JSONSerialization.data(withJSONObject: json))
    }

    @Test("a declaration in a queue is approved with the key of the vault's team, and only its Mac gets it")
    func declarationInAQueue() async throws {
        let service = PreviewVaultService()
        let first = try declaration(team: Self.studio, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000001", ownQueue: true)
        let second = try declaration(team: Self.laptop, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000002", ownQueue: true)
        #expect(first.card.qid == second.card.qid && first.id != second.id)
        await service.setDeclarationRequests([first, second])
        let model = DeclarationRequestsModel(service: service, signers: OneTeamSigners(team: Self.primary))
        await model.refresh()
        #expect(!model.canSign(second), "no key is known for the queue alone")
        model.primaryTeam = { _ in Self.primary }
        #expect(model.canSign(second))
        await model.approve(second)
        #expect(!model.actionable(second) && model.actionable(first))
    }

    @Test("the key of the vault's team approves no declaration of another team that is no queue")
    func declarationKeepsItsKey() async throws {
        let row = try declaration(team: Self.studio, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000001", ownQueue: nil)
        let service = PreviewVaultService()
        await service.setDeclarationRequests([row])
        let model = DeclarationRequestsModel(service: service, signers: OneTeamSigners(team: Self.primary))
        model.primaryTeam = { _ in Self.primary }
        await model.refresh()
        #expect(!model.canSign(row))
    }

    @Test("an access card hides only the question of its own Mac")
    func cardHidesItsOwnQuestion() async throws {
        let card = try access(team: Self.studio, device: "0b7e5c3a-9d1f-4a2b-8c6d-000000000001", ownQueue: true)
        let service = PreviewVaultService()
        let vaultID = try #require(try await service.info().selected)
        #expect(card.vault_id == vaultID)
        await service.setAccessRequests([card])
        await service.setQuestionsMacs(bothMacs)
        await service.setQuestions(
            enabled: true,
            questions: [
                question(card.card.qid, mac: "Studio", team: Self.studio),
                question(card.card.qid, mac: "Laptop", team: Self.laptop),
            ])
        let suite = "mac-queues-\(UUID().uuidString)"
        let model = QuestionsModel(
            service: service, signer: ScriptedSigner(), push: nil, deviceName: "Test iPhone",
            defaults: UserDefaults(suiteName: suite)!)
        await model.refresh()
        #expect(model.questions.map(\.teamID) == [Self.laptop])
    }
}
