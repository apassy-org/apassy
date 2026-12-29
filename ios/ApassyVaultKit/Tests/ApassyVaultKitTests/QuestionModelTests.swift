import Foundation
import Testing

@testable import ApassyVaultKit

/// The models of questions through the relay (ios-core-v1 section 5.10). Synthetic values of the
/// contract's test vectors.
@Suite struct QuestionModelTests {
    @Test func currentAnswerNormalizationAndChoiceBytes() {
        #expect(RemoteAnswer.normalizeComment(" \tN\u{0000}o\n\u{0085}\u{2028}\u{2029} ") == "No")
        #expect(RemoteAnswer.normalizeComment("\u{2003}No\u{00A0}") == "No")
        #expect(RemoteAnswer.normalizeComment("\u{200B}No\u{200B}") == "\u{200B}No\u{200B}")
        #expect(RemoteAnswer.normalizeComment(" " + String(repeating: "a", count: 500)) == String(repeating: "a", count: 499))
        #expect(RemoteAnswer.normalizeComment(String(repeating: "😀", count: 501)) == String(repeating: "😀", count: 500))
        #expect(RemoteAnswer.normalizeComment(String(repeating: "e\u{0301}", count: 251)).unicodeScalars.count == 500)
        let empty = RemoteAnswer(kind: .denyWithComment, comment: "\n\u{2028} \t")
        #expect(empty.kind == .deny)
        #expect(empty.parameters["comment"] == nil)
        let comment = RemoteAnswer(kind: .denyWithComment, comment: " N\no ")
        #expect(comment.comment == "No")
        #expect(comment.signedChoice == "deny_with_comment:Tm8")
        #expect(comment.parameters["comment"] as? String == "No")
        #expect(!comment.needsFaceID)
        for kind in [AnswerKind.approve, .approveAsDevelopment, .approveAsProduction, .deny] {
            let answer = RemoteAnswer(kind: kind)
            #expect(answer.signedChoice == kind.rawValue)
            #expect(answer.needsFaceID == (kind != .deny))
            #expect(answer.parameters.count == 1)
        }
    }

    @Test func aListOfTheCoreDecodes() throws {
        let json = """
            {"status": {"enabled": true, "team_id": "t_7k2m5q4x3c", "relay_device_id": 2,
              "device_uuid": "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
              "answer_key": "BAotqUNjRqTfgIY4YuJGS5yZV2N5Jat0I5dFMlv29IqSFmgkZk2dzWe-n2AcgOt933rMrBOrK054Bc7RwNTeyts",
              "has_key": true},
             "questions": [
              {"qid": "oKGio6SlpqeoqaqrrK2urw", "state": "open", "asker_name": "MacBook Pro",
               "created_at": 1790000001, "expires_at": 1790000300, "problem": null, "settle": null,
               "answered": "deny",
               "card": {"asker_device": "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", "created_at": 1790000000,
                 "digest": "f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d",
                 "run": {"id": "123456789012345", "agent": "claude-code", "command": ["npm", "run", "migrate"],
                   "cwd": "/tmp/synthetic-shop", "env_names": ["DATABASE_URL"], "purpose": "p", "risk": "r",
                   "user_request": "u", "request_source": "s", "agent_request": "a",
                   "hosts": ["api.example.test"], "purpose_author": "agent",
                   "remember": {"pattern": "npm run migrate", "approvals": 1, "needed": 3}},
                 "question": {"items": [{"item_id": "9", "name": "API token", "production": false,
                     "unconfirmed": true, "always_ask": false}],
                   "project": {"key": "/tmp/synthetic-shop/.git", "label": "synthetic-shop"},
                   "action": "deploy", "effect": "deploy", "production": true, "why": "w",
                   "valid_answers": ["once", "production:deploy", "correct_environment"]}}},
              {"qid": "AAAAAAAAAAAAAAAAAAAAAA", "state": "settled", "asker_name": "MacBook Pro",
               "created_at": 1790000001, "expires_at": 1790000300,
               "problem": "Sync this vault to read this question.", "card": null, "answered": null,
               "settle": {"outcome": "approved", "device_name": "Test iPhone", "device_kind": "iphone",
                 "kind": "allow_production", "at": 1790000031, "replaced_by": null}}]}
            """
        let list = try JSONDecoder().decode(QuestionsList.self, from: Data(json.utf8))
        #expect(list.status.enabled)
        #expect(list.status.relayDeviceID == 2)
        #expect(list.status.answerKey?.count == 65)
        let open = list.questions[0]
        #expect(open.state == .open)
        #expect(open.answered == .deny)
        #expect(open.card?.run.remember?.needed == 3)
        #expect(open.card?.run.hosts == ["api.example.test"])
        #expect(open.card?.run.purposeAuthor == "agent")
        #expect(open.card?.question.action == .deploy)
        #expect(open.card?.question.effect == "deploy")
        #expect(open.card?.question.items[0].unconfirmed == true)
        let settled = list.questions[1]
        #expect(settled.card == nil)
        #expect(settled.problem == "Sync this vault to read this question.")
        #expect(settled.settle?.deviceName == "Test iPhone")
        // An older core: no vaults, and no vault on a question.
        #expect(list.vaults == nil)
        #expect(open.vaultID == nil)
    }

    @Test func currentKindsHaveExactSevenLineUTF8Messages() async throws {
        let service = PreviewVaultService()
        let question = PreviewVaultService.sampleQuestion()
        await service.setQuestions(enabled: true, questions: [question])
        let status = try await service.questionsList().status
        for (answer, line) in [
            (RemoteAnswer(kind: .approve), "approve"),
            (RemoteAnswer(kind: .approveAsDevelopment), "approve_as_development"),
            (RemoteAnswer(kind: .approveAsProduction), "approve_as_production"),
            (RemoteAnswer(kind: .deny), "deny"),
            (RemoteAnswer(kind: .denyWithComment, comment: " N\no "), "deny_with_comment:Tm8"),
        ] {
            let prepared = try await service.questionAnswerString(qid: question.qid, answer: answer)
            let expected = ["apassy-question-answer-v1", status.deviceUUID ?? "", status.teamID ?? "",
                question.qid, line, question.card?.digest ?? "", String(prepared.time)].joined(separator: "\n")
            #expect(Data(prepared.answerString.utf8) == Data(expected.utf8))
            #expect(!prepared.answerString.hasSuffix("\n"))
        }
    }

    @Test func aListOfEveryVaultDecodes() throws {
        let json = """
            {"status": {"enabled": true, "team_id": "t_7k2m5q4x3c", "has_key": true, "registered": true},
             "vaults": [
              {"vault_id": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", "vault_name": "Personal",
               "status": {"enabled": true, "team_id": "t_7k2m5q4x3c", "has_key": true, "registered": true}},
              {"vault_id": "8e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b", "vault_name": "Work",
               "status": {"enabled": true, "team_id": "t_wq3k7m2p5x", "has_key": false, "removed": true}}],
             "questions": [
              {"qid": "AAAAAAAAAAAAAAAAAAAAAA", "state": "open", "asker_name": "MacBook Pro",
               "created_at": 1790000001, "expires_at": 1790000300, "card": null,
               "vault_id": "8e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b", "vault_name": "Work"}]}
            """
        let list = try JSONDecoder().decode(QuestionsList.self, from: Data(json.utf8))
        #expect(list.vaults?.map(\.vaultName) == ["Personal", "Work"])
        #expect(list.vaults?[1].status.teamID == "t_wq3k7m2p5x")
        #expect(list.vaults?[1].status.removed == true)
        #expect(list.questions[0].vaultID == "8e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b")
        #expect(list.questions[0].vaultName == "Work")
    }

    /// Two Macs with a queue of their own in one vault, and the primary route of an older core's shape.
    @Test func theQueuesOfTheMacsDecode() throws {
        let json = """
            {"status": {"enabled": true, "team_id": "t_7k2m5q4x3c", "has_key": true, "registered": true},
             "vaults": [
              {"vault_id": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", "vault_name": "Personal",
               "status": {"enabled": true, "team_id": "t_7k2m5q4x3c", "has_key": true, "registered": true},
               "macs": [{"team_id": "t_studio0001", "mac_name": "Studio", "error": "relay_unreachable"},
                        {"team_id": "t_laptop0001", "mac_name": "Laptop", "error": null}]}],
             "questions": [
              {"qid": "AAAAAAAAAAAAAAAAAAAAAA", "state": "open", "asker_name": "Laptop",
               "created_at": 1790000001, "expires_at": 1790000300, "card": null, "team_id": "t_laptop0001",
               "own_queue": true, "vault_id": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", "vault_name": "Personal"},
              {"qid": "AAAAAAAAAAAAAAAAAAAAAA", "state": "open", "asker_name": "Main",
               "created_at": 1790000001, "expires_at": 1790000300, "card": null, "team_id": "t_7k2m5q4x3c",
               "vault_id": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", "vault_name": "Personal"}]}
            """
        let list = try JSONDecoder().decode(QuestionsList.self, from: Data(json.utf8))
        #expect(list.vaults?[0].macs?.map(\.error) == ["relay_unreachable", nil])
        #expect(list.vaults?[0].macs?.map(\.macName) == ["Studio", "Laptop"])
        #expect(list.questions.map(\.queueTeam) == ["t_laptop0001", nil])
        #expect(list.questions.map(\.teamID) == ["t_laptop0001", "t_7k2m5q4x3c"])
    }

    @Test func aListOfVaultsThatDoesNotDecodeIsLeftOut() throws {
        let json = """
            {"status": {"enabled": true, "team_id": "t_7k2m5q4x3c", "has_key": true},
             "vaults": [{"id": "renamed", "name": "Personal"}], "questions": []}
            """
        let list = try JSONDecoder().decode(QuestionsList.self, from: Data(json.utf8))
        #expect(list.vaults == nil)
        #expect(list.status.teamID == "t_7k2m5q4x3c")
    }

    @Test func theCoreAnswersOfAnAnswerDecode() throws {
        let prepared = try JSONDecoder().decode(
            PreparedAnswer.self,
            from: Data(#"{"time": 1790000030, "answer_string": "apassy-question-answer-v1\nx", "needs_face_id": true}"#.utf8))
        #expect(prepared.needsFaceID)
        #expect(prepared.answerString.hasPrefix("apassy-question-answer-v1\n"))
        let sent = try JSONDecoder().decode(
            SentAnswer.self, from: Data(#"{"id": 7, "at": 1790000032, "kind": "allow_production"}"#.utf8))
        #expect(sent.kind == .allowProduction)
        let attach = try JSONDecoder().decode(
            AttachInfo.self,
            from: Data(#"{"state": "attached", "team": "Notifications", "words": ["a", "b"], "expires_at": 1}"#.utf8))
        #expect(attach.state == .attached)
    }

    /// Contract section 5.3: Face ID for the answers that give authority, none for the others.
    @Test func onlyTheAnswersThatGiveAuthorityNeedFaceID() {
        #expect(RemoteAnswer(kind: .approveOnce).needsFaceID)
        #expect(RemoteAnswer(kind: .approveInProject).needsFaceID)
        #expect(RemoteAnswer(kind: .allowProduction).needsFaceID)
        #expect(RemoteAnswer(kind: .correctEnvironment, itemID: "9", environment: .development).needsFaceID)
        #expect(!RemoteAnswer(kind: .correctEnvironment, itemID: "9", environment: .production).needsFaceID)
        for kind in [AnswerKind.deny, .neverForAgent, .alwaysAskForAgent, .disconnect] {
            #expect(!RemoteAnswer(kind: kind).needsFaceID)
        }
        let params = RemoteAnswer(kind: .correctEnvironment, itemID: "9", environment: .development).parameters
        #expect(params["kind"] as? String == "correct_environment")
        #expect(params["item_id"] as? String == "9")
        #expect(params["environment"] as? String == "development")
        #expect(RemoteAnswer(kind: .deny).parameters.count == 1)
    }

    @Test func base64URLRoundTripsWithoutPadding() {
        let key = "BAotqUNjRqTfgIY4YuJGS5yZV2N5Jat0I5dFMlv29IqSFmgkZk2dzWe-n2AcgOt933rMrBOrK054Bc7RwNTeyts"
        let data = Base64URL.decode(key)
        #expect(data?.count == 65)
        #expect(data.map(Base64URL.encode) == key)
        #expect(Base64URL.decode("AA==") == nil)
        #expect(Base64URL.decode("a+b/") == nil)
    }

    @Test func theStatusReadsRegisteredAndRemovedAndDefaultsToFalse() throws {
        let old = try JSONDecoder().decode(
            QuestionsStatus.self, from: Data(#"{"enabled":true,"has_key":true}"#.utf8))
        #expect(!old.registered && !old.removed)
        let gone = try JSONDecoder().decode(
            QuestionsStatus.self,
            from: Data(#"{"enabled":true,"has_key":true,"registered":true,"removed":true}"#.utf8))
        #expect(gone.registered && gone.removed)
        let again = try JSONDecoder().decode(QuestionsStatus.self, from: JSONEncoder().encode(gone))
        #expect(again == gone)
    }

    @Test func thePreviewServiceTakesAnAnswerOnlyWithItsSignature() async throws {
        let service = PreviewVaultService()
        #expect(try await service.questionsList() == .off)
        await #expect(throws: VaultError.self) {
            try await service.answerKeyRegister(publicKey: Data([4] + [UInt8](repeating: 1, count: 64)))
        }
        let question = PreviewVaultService.sampleQuestion()
        await service.setQuestions(enabled: true, questions: [question])
        _ = try await service.answerKeyRegister(publicKey: Data([4] + [UInt8](repeating: 1, count: 64)))
        let prepared = try await service.questionAnswerString(
            qid: question.qid, answer: RemoteAnswer(kind: .allowProduction))
        #expect(prepared.needsFaceID)
        #expect(prepared.answerString.contains("\nallow_production:deploy:/tmp/synthetic-shop/.git\n"))
        await #expect(throws: VaultError.self) {
            try await service.questionAnswer(
                qid: question.qid, answer: RemoteAnswer(kind: .allowProduction), time: prepared.time, signature: nil)
        }
        let sent = try await service.questionAnswer(
            qid: question.qid, answer: RemoteAnswer(kind: .deny), time: prepared.time, signature: nil)
        #expect(sent.kind == .deny)
        await service.settleQuestion(qid: question.qid, by: "Test iPhone")
        do {
            _ = try await service.questionAnswer(
                qid: question.qid, answer: RemoteAnswer(kind: .deny), time: prepared.time, signature: nil)
            Issue.record("a settled question took an answer")
        } catch let error as VaultError {
            #expect(error.code == .alreadyAnswered)
        }
    }
}
