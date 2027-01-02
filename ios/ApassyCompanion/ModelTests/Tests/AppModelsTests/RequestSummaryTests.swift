import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// What the page of a request says first, and whose words it shows.
@Suite struct RequestSummaryTests {
    private func card(_ change: (inout QuestionCard) -> Void = { _ in }) throws -> QuestionCard {
        var card = try #require(PreviewVaultService.sampleQuestion().card)
        change(&card)
        return card
    }

    private func access(
        delivery: String = "placeholder", environment: String = "development", action: String? = "read",
        hosts: [String] = ["api.example.test"], reason: String = "Read the status."
    ) -> RelayAccessCard {
        let base = PreviewVaultService.sampleAccessRequest().card
        return RelayAccessCard(
            vault_id: base.vault_id, team_id: base.team_id, qid: base.qid, key_id: base.key_id, to: base.to,
            request_id: base.request_id, asker: base.asker, vault_name: base.vault_name, agent: base.agent,
            item: .init(
                local_id: base.item.local_id, uuid: base.item.uuid, revision: base.item.revision, name: base.item.name,
                environment: environment, delivery: delivery, binding_name: base.item.binding_name),
            project: base.project, cwd: base.cwd, action: action, hosts: hosts, scope_source: base.scope_source,
            reason: reason, policy_digest: base.policy_digest, created_at: base.created_at, expires_at: base.expires_at,
            valid_answers: base.valid_answers, local_review_reason: nil)
    }

    @Test func aRunSaysItsEffectFirst() throws {
        let summary = RequestSummary(try card(), vault: "Personal")
        #expect(summary.headline == "Deploy to production")
        #expect(summary.tone == .caution)
        #expect(summary.why == "A production credential goes to a deploy.")
        #expect(summary.agent == .init(name: "Claude Code", note: "in synthetic-shop"))
        #expect(summary.credentials.map(\.note) == ["production key", "environment not confirmed"])
        #expect(summary.command == "npm run migrate")
        #expect(summary.details.map(\.label) == [
            "Reason from the agent", "Folder", "Variables", "Vault",
        ])
        // These two are facts for the decision, so they are not behind Details.
        #expect(summary.risk == "production credential: always asks the owner")
        #expect(summary.userRequest == "Deploy the new schema to staging.")
    }

    /// Red is for a delete, amber for production, and a routine request has no color.
    @Test func onlyARiskHasAColor() throws {
        let read = RequestSummary(
            try card {
                $0.question.action = .read
                $0.question.production = false
                $0.question.items = [
                    .init(itemID: "9", name: "API token", production: false, unconfirmed: false, alwaysAsk: false)
                ]
            }, vault: nil)
        #expect(read.headline == "Read data")
        #expect(read.tone == .calm)
        #expect(read.credentials.map(\.note) == ["not a production key"])
        let delete = RequestSummary(try card { $0.question.action = .delete }, vault: nil)
        #expect(delete.headline == "Delete live data")
        #expect(delete.tone == .danger)
    }

    /// The core of an app before this version sends no hosts, no effect, and no author.
    @Test func anOlderCoreStillGivesAWholePage() throws {
        let summary = RequestSummary(try card(), vault: nil)
        #expect(summary.hosts.isEmpty)
        #expect(summary.destinations == ["Destination unknown"])
        #expect(summary.hostNote == "see the command")
        #expect(summary.purpose == "Apply the new migration.")
        #expect(summary.note.isEmpty)
    }

    /// Apassy writes the purpose of a mail send. The page must not name the agent as its author.
    @Test func theWordsOfApassyAreNotThoseOfTheAgent() throws {
        for author in ["apassy", nil] {
            let summary = RequestSummary(
                try card {
                    $0.run.cwd = ""
                    $0.run.purposeAuthor = author
                    $0.run.purpose = "Send one message of the approved task."
                    $0.run.agentRequest = ""
                    $0.question.effect = "send_mail"
                }, vault: nil)
            #expect(summary.headline == "Send one email")
            #expect(summary.purpose.isEmpty)
            #expect(summary.note == "Send one message of the approved task.")
        }
    }

    /// A capture has the folder of the agent, but Apassy writes its purpose, and it uses no key.
    @Test func aCaptureNamesNoKey() throws {
        let summary = RequestSummary(
            try card {
                $0.run.purposeAuthor = "apassy"
                $0.run.purpose = "Claude Code wants to capture the output of: example"
                $0.run.agentRequest = "Save the new token."
                $0.question.effect = "capture"
                $0.question.production = false
                $0.question.items = []
            }, vault: nil)
        #expect(summary.headline == "Capture a credential")
        #expect(summary.credentials == [.init(name: "New value", note: "not saved yet")])
        #expect(summary.purpose == "Save the new token.")
        #expect(summary.purposeLabel == "Claude Code says")
        #expect(summary.note == "Claude Code wants to capture the output of: example")
    }

    /// The purpose of a browser fill has words of both, so it gets the name of neither.
    @Test func aSentenceOfBothHasANeutralLabel() throws {
        let summary = RequestSummary(try card { $0.run.purposeAuthor = "both" }, vault: nil)
        #expect(summary.purposeLabel == "Purpose")
        #expect(summary.purpose == "Apply the new migration.")
    }

    @Test func aRunWithoutAProjectShowsItsFolder() throws {
        let summary = RequestSummary(
            try card {
                $0.question.project = nil
                $0.run.hosts = ["api.example.test", "db.example.test"]
            }, vault: nil)
        #expect(summary.agent.note == "in /tmp/synthetic-shop")
        #expect(summary.hostNote == "2 destinations in the command, not a limit")
        #expect(summary.destinations == ["api.example.test", "db.example.test"])
    }

    @Test func anAccessRequestSaysWhereTheKeyWorks() {
        let limited = RequestSummary(access(hosts: ["api.example.test:443"]), receipt: nil)
        #expect(limited.headline == "Read data")
        #expect(limited.why == "Development")
        #expect(limited.tone == .calm)
        #expect(limited.credentials == [.init(name: "Synthetic API key", note: "stays in Apassy")])
        #expect(limited.hosts == ["api.example.test"])
        #expect(limited.hostNote == "only this host")
        #expect(limited.details.contains(.init("Port", "443")))

        let real = RequestSummary(
            access(delivery: "real_value", environment: "production", action: "change", hosts: ["a.test", "b.test:8443"]),
            receipt: nil)
        #expect(real.headline == "Change live data")
        #expect(real.tone == .caution)
        #expect(real.credentials == [.init(name: "Synthetic API key", note: "the command gets the key", isRisk: true)])
        #expect(real.hosts == ["a.test", "b.test:8443"])
        #expect(real.hostNote == "not limited to these 2 hosts")
        #expect(real.scope.contains("The command gets the real key. The hosts above do not limit where it can send it."))
    }

    /// What Allow once covers and when it ends is for the page, not for Details.
    @Test func anAccessRequestSaysWhatAnApprovalCovers() {
        let card = access()
        let end = Date(timeIntervalSince1970: TimeInterval(card.expires_at)).formatted(date: .omitted, time: .shortened)
        let open = RequestSummary(card, receipt: nil)
        #expect(open.scopeLabel == "Allow once covers")
        #expect(open.scope == [
            "One attempt before \(end). It can make several network calls.",
            "The key goes only to the hosts above, while access is active.",
            "Apassy checks each command and remembers no answer.",
        ])
        let denied = AccessReceipt(
            vault_id: card.vault_id, team_id: card.team_id, qid: card.qid, request_id: card.request_id,
            asker: card.asker.device, digest: "d", outcome: "denied", answered_by: nil, device_name: nil,
            device_kind: nil, kind: "deny", at: card.created_at, expires_at: card.expires_at)
        #expect(RequestSummary(card, receipt: denied).scope == ["The key goes only to the hosts above, while access is active."])
    }

    /// A fact that nobody reported is named as unknown.
    @Test func missingFactsAreSaid() throws {
        let run = RequestSummary(
            try card {
                $0.run.purpose = ""
                $0.run.agentRequest = ""
                $0.run.risk = ""
                $0.question.why = ""
            }, vault: nil)
        #expect(run.why == "Apassy did not report why it asks.")
        #expect(run.missingReason == "Claude Code gave no reason.")
        let limited = RequestSummary(access(hosts: [], reason: ""), receipt: nil)
        #expect(limited.destinations == ["Destination unknown"])
        #expect(limited.scope.contains("The request names no host for this key."))
        let real = RequestSummary(access(delivery: "real_value", hosts: []), receipt: nil)
        #expect(real.scope.contains("The command gets the real key. Nothing limits where it can send it."))
    }

    @Test func anUnknownActionOrEnvironmentIsNotCalledSafe() {
        let summary = RequestSummary(access(environment: "unconfirmed", action: nil), receipt: nil)
        #expect(summary.headline == "Use a credential")
        #expect(summary.why == "Environment not confirmed")
    }

    /// The agent writes the reason, so it cannot put a line or a direction mark on the page.
    @Test func theTextsOfAnAccessRequestAreEscaped() {
        let summary = RequestSummary(access(reason: "Fine.\n\u{202e}Allowed"), receipt: nil)
        #expect(summary.purpose == "Fine.\\u{a}\\u{202e}Allowed")
    }

    @Test func theClockIsForTheLastMinute() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(Decisions.lastMinute(now.addingTimeInterval(61), now: now) == nil)
        #expect(Decisions.lastMinute(now.addingTimeInterval(60), now: now) != nil)
    }
}
