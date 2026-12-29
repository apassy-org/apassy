import Foundation
import Testing
@testable import ApassyMacKit

struct FixtureTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let request: Data
    let response: String

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        try bytes.consume { buffer in
            let actual = try JSONSerialization.jsonObject(with: Data(buffer.dropLast())) as? NSDictionary
            let expected = try JSONSerialization.jsonObject(with: request) as? NSDictionary
            #expect(actual == expected)
        }
        return response
    }
}

@Test func readsSharedContractFixtures() async throws {
    let fixtureFile = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/s1.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: fixtureFile)) as? [String: [String: Any]])
    #expect(cases.count == 12)

    for (name, fixture) in cases {
        let request = try #require(fixture["request"] as? [String: Any])
        let response = try #require(fixture["response"])
        let core = MacCore(transport: FixtureTransport(
            request: try JSONSerialization.data(withJSONObject: request),
            response: String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
        ))
        switch name {
        case "info":
            #expect(!(try await core.info()).version.isEmpty)
        case "vaults":
            #expect(try await core.vaults().vaults.first?.name == "Personal")
        case "session_no_vault":
            #expect(try await core.session().state == .noVault)
        case "vault_open":
            let path = try #require(request["path"] as? String)
            #expect(try await core.vaultOpen(path: path).state == .locked)
        case "vault_create":
            let name = try #require(request["name"] as? String)
            let passphrase = VaultPassphrase(try #require(request["passphrase"] as? String))
            let touchID = try #require(request["touch_id"] as? Bool)
            #expect(try await core.vaultCreate(name: name, passphrase: passphrase, touchID: touchID).state == .unlocked)
        case "unlock":
            let passphrase = VaultPassphrase(try #require(request["passphrase"] as? String))
            #expect(try await core.unlock(passphrase: passphrase).state == .unlocked)
        case "unlock_touch_id":
            #expect(try await core.unlockTouchID().state == .unlocked)
        case "unlock_touch_id_no_vault":
            await #expect(throws: CoreError.noVault) { try await core.unlockTouchID() }
        case "lock":
            #expect(try await core.lock().state == .locked)
        case "activity":
            try await core.activity()
        case "items":
            let query = try #require(request["query"] as? String)
            #expect(try await core.items(query: query).first?.name == "Stripe test")
        case "item":
            let id = try #require(request["id"] as? Int64)
            let item = try await core.item(id: id)
            #expect(item.secretFields.map(\.name) == ["token", "x_5265636f76657279"])
            #expect(item.details.map(\.value) == ["STRIPE_SECRET_KEY", nil])
        default:
            Issue.record("Unknown fixture: \(name)")
        }
    }
}

func loadS2Fixtures() throws -> [String: [String: Any]] {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/s2.json")
    return try #require(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]])
}

@Test func readsSharedS2ContractFixtures() async throws {
    let cases = try loadS2Fixtures()
    #expect(cases.count == 17)
    func snapshotData(for name: String) throws -> Data {
        let snapshot = try #require(cases[name]?["response"] as? [String: Any])
        let result = try #require(snapshot["result"])
        return try JSONSerialization.data(withJSONObject: result)
    }
    let questionData = try snapshotData(for: "questions")
    let projectData = try snapshotData(for: "questions_in_project")
    let decoder = JSONDecoder()
    let question = try #require(decoder.decode(QuestionSnapshot.self, from: questionData).questions.first)
    let projectQuestion = try #require(decoder.decode(QuestionSnapshot.self, from: projectData).questions.first)

    for (name, fixture) in cases {
        if let callback = fixture["callback"] {
            let data = try JSONSerialization.data(withJSONObject: callback)
            let event = try JSONDecoder().decode(OwnerCheckEvent.self, from: data)
            switch (name, event) {
            case ("check", .check(let check)):
                #expect(check.question == question.id)
                #expect(check.subject == "question")
                #expect(check.item == nil)
                #expect(check.attempt == 1)
                #expect(check.method == .touchID)
                #expect(check.error == nil)
            case ("check_passphrase", .check(let check)):
                #expect(check.question == question.id)
                #expect(check.subject == "question")
                #expect(check.item == nil)
                #expect(check.attempt == 1)
                #expect(check.method == .passphrase)
                #expect(check.error == .touchIDFailed)
            case ("cancel", .cancel(let id)):
                let check = try #require(cases["check"]?["callback"] as? [String: Any])
                #expect(id == check["check_id"] as? String)
            default:
                Issue.record("Unexpected S2 callback: \(name)")
            }
            continue
        }

        let request = try #require(fixture["request"] as? [String: Any])
        let response = try #require(fixture["response"])
        let core = MacCore(transport: FixtureTransport(
            request: try JSONSerialization.data(withJSONObject: request),
            response: String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
        ))
        switch name {
        case "questions":
            #expect(try await core.questions().questions == [question])
        case "questions_waiting_for_unlock":
            let locked = try await core.questions()
            let waiting = try #require(locked.questions.first)
            #expect(locked.vault == .locked)
            #expect(locked.questions.count == 1)
            #expect(waiting.waitingForUnlock)
            #expect(waiting.action.isEmpty)
            #expect(waiting.reason == "Other")
            #expect(waiting.credentials.isEmpty)
            #expect(waiting.answers.once == false)
            let encoded = try JSONEncoder().encode(locked)
            #expect(try JSONDecoder().decode(QuestionSnapshot.self, from: encoded) == locked)
        case "questions_in_project":
            #expect(try await core.questions().questions == [projectQuestion])
            #expect(projectQuestion.answers.inProject?.scopes == [.untilLock, .day, .always])
        case "questions_closed":
            let closed = try await core.questions()
            #expect(closed.attempt?.state == .success)
            #expect(closed.closed.first?.kind == .answeredHere)
        case "question_answer":
            let reply = try await core.questionAnswer(question, answer: .once, auto: request["auto"] as? Bool)
            #expect(reply.state == .checking)
        case "question_deny":
            #expect(try await core.questionAnswer(question, answer: .deny).outcome == "denied")
        case "question_in_project":
            #expect(try await core.questionAnswer(projectQuestion, answer: .inProject, scope: .always).state == .checking)
        case "question_in_project_until_lock":
            let reply = try await core.questionAnswer(projectQuestion, answer: .inProject, scope: .untilLock)
            #expect(reply.state == .checking)
            #expect(reply.attempt == 2)
        case "question_in_project_24h":
            let reply = try await core.questionAnswer(projectQuestion, answer: .inProject, scope: .day)
            #expect(reply.state == .checking)
            #expect(reply.attempt == 2)
        case "changed":
            let staleJSON = String(decoding: questionData, as: UTF8.self).replacingOccurrences(
                of: question.view, with: try #require(request["view"] as? String)
            )
            let stale = try JSONDecoder().decode(QuestionSnapshot.self, from: Data(staleJSON.utf8))
            let staleQuestion = try #require(stale.questions.first)
            await #expect(throws: CoreError.changed) { try await core.questionAnswer(staleQuestion, answer: .once) }
        case "question_later":
            try await core.questionLater()
        case "owner_check_finish":
            let id = try #require(request["check_id"] as? String)
            try await core.ownerCheckFinish(id, outcome: .passed)
        case "owner_check_finish_passphrase":
            let id = try #require(request["check_id"] as? String)
            let passphrase = VaultPassphrase(try #require(request["passphrase"] as? String))
            try await core.ownerCheckFinish(id, outcome: .passphrase, passphrase: passphrase)
        case "stale_check_id":
            let id = try #require(request["check_id"] as? String)
            await #expect(throws: CoreError.notFound) { try await core.ownerCheckFinish(id, outcome: .passed) }
        default:
            Issue.record("Unknown S2 fixture: \(name)")
        }
    }
}

@Test func readsSharedAgentsFixtureEnvelopes() throws {
    let fixtureFile = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/agents.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: fixtureFile)) as? [String: [String: Any]])
    #expect(Set(cases.keys) == [
        "agents_empty", "agents_two", "agent_setting_up", "agent_ready",
        "agent_hook_untrusted", "agent_add", "agent_setup_done_codex",
        "agent_setup_done_other_token", "agent_setup_done_other_again",
        "agent_setup_failed_conflict", "agent_remove", "agent_add_busy",
    ])
    for (name, fixture) in cases {
        let request = try #require(fixture["request"] as? [String: Any])
        let response = try #require(fixture["response"] as? [String: Any])
        #expect(request["op"] is String)
        #expect(response["ok"] as? Bool == (name != "agent_add_busy"))
        if name != "agent_add_busy" {
            #expect(response["result"] is [String: Any])
        } else {
            let error = try #require(response["error"] as? [String: Any])
            #expect(error["code"] as? String == "busy")
        }
    }
}

@Test func readsSharedCredentialQuestionFixtures() throws {
    let file = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/questions.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: [String: Any]])
    let decoder = JSONDecoder()

    func result(_ name: String) throws -> Data {
        let response = try #require(cases[name]?["response"] as? [String: Any])
        return try JSONSerialization.data(withJSONObject: #require(response["result"]))
    }

    let snapshot = try decoder.decode(QuestionSnapshot.self, from: result("credential"))
    let question = try #require(snapshot.questions.first)
    #expect(question.kind == .credential)
    #expect(question.id == 4_503_599_627_370_497)
    #expect(question.fields?.map(\.envName) == ["TEST_CLIENT_ID", "TEST_CLIENT_SECRET"])
    #expect(question.fields?.map(\.secret) == [false, true])
    #expect(question.saveTo == "Personal")
    #expect(question.panelTitle == question.title)
    #expect(question.answers.save == true && question.answers.useExisting == true)
    #expect(!question.allowsReturn)

    var future = try #require(JSONSerialization.jsonObject(with: result("credential")) as? [String: Any])
    var questions = try #require(future["questions"] as? [[String: Any]])
    questions[0]["kind"] = "access"
    future["questions"] = questions
    let reserved = try decoder.decode(QuestionSnapshot.self, from: JSONSerialization.data(withJSONObject: future))
    #expect(reserved.questions.first?.kind == .unknown)

    let items = try decoder.decode(QuestionItemsReply.self, from: result("items"))
    #expect(items.items.first?.envNames == ["TEST_KEY"])
    for (fixture, outcome, answer) in [
        ("saved", "saved", QuestionAnswer.save),
        ("linked", "linked", QuestionAnswer.useExisting),
    ] {
        let closed = try decoder.decode(QuestionSnapshot.self, from: result(fixture))
        #expect(closed.closed.first?.outcome == outcome)
        #expect(closed.closed.first?.questionKind == .credential)
        #expect(closed.attempt?.answer == answer)
    }

    let check = try #require(cases["link_check"]?["callback"])
    let event = try decoder.decode(OwnerCheckEvent.self, from: JSONSerialization.data(withJSONObject: check))
    guard case .check(let ownerCheck) = event else {
        Issue.record("Expected an owner check.")
        return
    }
    #expect(ownerCheck.subject == "credential")
    #expect(ownerCheck.question == question.id)
    #expect(ownerCheck.item == items.items.first?.id)
}

@Test func readsSharedCardsFixture() throws {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/cards.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]])
    let reply = try #require(cases["interrupted"]?["reply"] as? [String: Any])
    let result = try JSONSerialization.data(withJSONObject: try #require(reply["result"]))
    let snapshot = try JSONDecoder().decode(CardSnapshot.self, from: result)
    #expect(snapshot.interruptedRun == 7)
    #expect(snapshot.interruption == 2)
    let card = try #require(snapshot.questions.first)
    #expect(card.priority && card.autoStart)
    #expect(CardRow.targetGroups(card.rows).map(\.noun) == ["origins", "accounts"])
    #expect(card.request == nil && card.defaultChoice == nil)

    let accessReply = try #require(cases["access"]?["reply"] as? [String: Any])
    let access = try JSONSerialization.data(withJSONObject: try #require(accessReply["result"]))
    let request = try #require(JSONDecoder().decode(CardSnapshot.self, from: access).questions.first)
    let ask = try #require(request.request)
    #expect(request.defaultChoice == 0)
    #expect(ask.limitedToHosts == true)
    #expect(ask.command == nil)
    let summary = RequestSummary(ask, rows: request.rows, facts: request.facts)
    #expect(summary.headline == "Read data")
    #expect(summary.hosts == ["api.example.test"])
    #expect(RequestDurations(card: request)?.entries.map(\.title) == ["Once", "Today"])
}
