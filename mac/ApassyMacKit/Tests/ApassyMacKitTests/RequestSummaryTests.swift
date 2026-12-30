import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

/// What the card of a request says first, whose words it shows, and what Touch ID gives.
@Suite struct RequestSummaryTests {
    private func question(_ change: (inout [String: Any]) -> Void = { _ in }) throws -> Question {
        var fields: [String: Any] = [
            "id": 1, "view": "v", "position": 1, "count": 1, "kind": "run", "agent": "claude-code",
            "credentials": ["Stripe live"], "title": "Production: allow it once.",
            "project": ["label": "atlas"], "project_text": "atlas", "action": "change", "hosts": ["api.example.test"],
            "reason": "Production", "why": "A longer reason.", "command": "pnpm run sync", "production": true,
            "cloud": false, "flags": [String](), "fresh": true, "seconds_left": 200, "default_once": false,
            "waiting_for_unlock": false, "effect": "change", "purpose": "Publish the prices.", "note": "",
            "folder": "/tmp/atlas", "variables": ["STRIPE_KEY"],
            "answers": [
                "once": true,
                "in_project": ["action": "change", "production": true, "scopes": ["until_lock", "24h", "always"]],
            ],
        ]
        change(&fields)
        return try JSONDecoder().decode(Question.self, from: JSONSerialization.data(withJSONObject: fields))
    }

    @Test func aRunSaysItsEffectFirst() throws {
        let summary = RequestSummary(try question(), vault: "Personal")
        #expect(summary.headline == "Change live data")
        #expect(summary.tone == .caution)
        #expect(summary.why == "Production: allow it once.")
        #expect(summary.agent == "Claude Code")
        #expect(summary.agentNote == "in atlas")
        #expect(summary.credentialNote == "production key")
        #expect(summary.hostNote == "destination")
        #expect(summary.details.map(\.label) == ["Why you are asked", "Folder", "Variable", "Vault"])
    }

    /// Red is for a delete, amber for another risk, and a routine request has no color.
    @Test func onlyARiskHasAColor() throws {
        let read = RequestSummary(
            try question { $0.merge(["action": "read", "effect": "read", "production": false, "reason": "NewProject"]) { $1 } },
            vault: "Personal")
        #expect(read.headline == "Read data")
        #expect(read.tone == .calm)
        let foreign = RequestSummary(
            try question { $0.merge(["production": false, "reason": "ForeignProject"]) { $1 } }, vault: "Personal")
        #expect(foreign.tone == .caution)
        #expect(foreign.credentialNote == "from another project")
        let delete = RequestSummary(
            try question { $0.merge(["action": "delete", "effect": "delete", "production": false]) { $1 } }, vault: "Personal")
        #expect(delete.headline == "Delete data")
        #expect(delete.tone == .danger)
    }

    @Test func theWordsOfApassyAreNotThoseOfTheAgent() throws {
        let summary = RequestSummary(
            try question {
                $0.merge(["effect": "send_mail", "purpose": "", "note": "Send one message.", "folder": ""]) { $1 }
            }, vault: "Personal")
        #expect(summary.headline == "Send one email")
        #expect(summary.purpose.isEmpty)
        #expect(summary.note == "Send one message.")

        #expect(RequestSummary(try question(), vault: "Personal").purposeLabel == "Claude Code says")
        let fill = RequestSummary(
            try question { $0.merge(["effect": "fill_login", "purpose_is_mixed": true]) { $1 } }, vault: "Personal")
        #expect(fill.headline == "Fill in a login")
        #expect(fill.purposeLabel == "Purpose")
    }

    /// A capture uses no key of the vault, so the card must not name one.
    @Test func aCaptureNamesNoKey() throws {
        let summary = RequestSummary(
            try question {
                $0.merge(["effect": "capture", "credentials": [String](), "action": "read", "production": false]) { $1 }
            }, vault: "Personal")
        #expect(summary.headline == "Capture a credential")
        #expect(summary.credentials == ["New value"])
        #expect(summary.credentialNote == "not saved yet")
    }

    @Test func anAccessRequestSaysWhereTheKeyWorks() {
        var ask = RequestAsk(
            agent: "codex-helper", credentials: ["Stripe test"], project: nil, folder: "/tmp/atlas", effect: "read",
            environment: "Unconfirmed", hosts: ["a.test:443", "b.test:8443"], limitedToHosts: true)
        let limited = RequestSummary(ask, rows: [], facts: ["A fact."])
        #expect(limited.agent == "codex-helper")
        #expect(limited.agentNote == "in /tmp/atlas")
        #expect(limited.why == "Environment not confirmed")
        #expect(limited.credentialNote == "stays in Apassy")
        #expect(!limited.isCredentialRisk)
        #expect(limited.hosts == ["a.test", "b.test:8443"])
        #expect(limited.hostNote == "only these 2 hosts")
        #expect(limited.details == [.init("Port", "443")])
        #expect(limited.remarks == ["A fact."])

        ask.limitedToHosts = false
        ask.effect = ""
        let real = RequestSummary(ask, rows: [], facts: [])
        #expect(real.headline == "Use a credential")
        #expect(real.credentialNote == "the command gets the key")
        #expect(real.isCredentialRisk)
        #expect(real.hostNote == "not limited to these 2 hosts")
    }

    /// The first entry is what a touch gives. A delete is never remembered, and accounts are no durations.
    @Test func theMenuStartsWithOnce() throws {
        let run = try question()
        let durations = try #require(RequestDurations(run: run, scopes: [.untilLock, .day, .always]))
        #expect(durations.entries.map(\.title) == ["Once", "Until Apassy Locks", "For 24 Hours", "Always"])
        #expect(durations.entries.first?.choice == .once)
        #expect(durations.header?.contains("every agent in atlas") == true)
        #expect(RequestDurations.touchTitle(durations.entries[2], project: "atlas") == "Touch ID to allow in atlas for 24 hours")

        let delete = try question { $0["action"] = "delete" }
        #expect(RequestDurations(run: delete, scopes: [.always]) == nil)
        #expect(RequestDurations(card: .fixture(.browser, accounts: true)) == nil)

        let access = try #require(RequestDurations(card: .fixture(.access)))
        #expect(access.entries.first == .init(title: "Once", choice: .card(0)))
        #expect(access.entries.contains { $0.title == "Today" && $0.detail == "Until midnight on the requesting Mac" })
        #expect(RequestDurations.touchTitle(access.entries[1]) == "Touch ID to allow until Apassy locks")
    }

    /// The owner check of a lasting answer says all that the menu said. One time has nothing to add.
    @Test func aLastingAnswerOfAnotherMacKeepsItsReachForTheCheck() throws {
        let reach = "Every agent in shop can change data with “\(String(repeating: "Long name ", count: 30))” without asking."
        var card = CardRequest.fixture(.remote)
        card.choices = [.init(label: "Allow Once", detail: ""), .init(label: "Always", detail: reach)]
        card.defaultChoice = 0
        let durations = try #require(RequestDurations(card: card))
        #expect(RequestDurations.reach(durations.entries[1], of: card) == reach)
        #expect(RequestDurations.reach(durations.entries[0], of: card) == nil)
        #expect(RequestDurations.reach(nil, of: card) == nil)

        let access = CardRequest.fixture(.access)
        let today = try #require(RequestDurations(card: access)?.entries.first { !$0.detail.isEmpty })
        #expect(RequestDurations.reach(today, of: access) == nil)
    }

    @Test func onlyAnExactNameHasAMark() {
        #expect(AgentBrand(name: "Claude Code") == .claude)
        #expect(AgentBrand(name: "codex-helper") == nil)
        #expect(ServiceMark.of("GITHUB_TOKEN")?.asset == "mark-github")
        #expect(ServiceMark.of("Nonlinear") == nil)
    }

    /// Every mark that a card can ask for is in the asset catalog.
    @Test func everyMarkHasAnImage() throws {
        let marks = (0..<3).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
            .appending(path: "Sources/ApassyMacKit/Assets.xcassets/Marks")
        let agents: [AgentBrand] = [.claude, .codex, .cursor, .t3]
        for asset in Set(ServiceMark.all.map(\.asset) + agents.compactMap(\.asset)) {
            let folder = marks.appending(path: "\(asset).imageset")
            #expect(FileManager.default.fileExists(atPath: folder.path), "\(asset)")
        }
    }

    /// The Requests list reads the fields that the card moved out of its rows.
    @Test func theRequestsListNamesTheKeyAndTheRisk() {
        let access = R9WaitingRequest(question(of: .fixture(.access, hostile: true)), deadline: nil)
        #expect(access.title == "Test credential")
        // The agent filter of the page compares this name with the one of the vault.
        #expect(access.agent == "Test agent")
        #expect(access.project == "Demo")
        #expect(access.marks.map(\.text) == ["Delete", "Production"])
        #expect(R9WaitingRequest(question(of: .fixture(.access)), deadline: nil).marks.isEmpty)
    }

    private func question(of card: CardRequest) -> Question { Question(card: card) }

    private struct Answer: Decodable {
        let auto: Bool
        let choice: Int?
    }

    /// Touch ID at once gives the one-time answer of an access request; accounts still wait.
    @Test(arguments: [true, false])
    @MainActor func anAccessRequestStartsWithItsOneTimeAnswer(isAccess: Bool) async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .zero)
        var card = CardRequest.fixture(isAccess ? .access : .browser, accounts: !isAccess)
        card.autoStart = true
        await fake.showCards([card])
        let sent = Mutex<[Answer]>([])
        await fake.register(op: "card_answer") { _, data in
            let answer = try JSONDecoder().decode(Answer.self, from: data)
            sent.withLock { $0.append(answer) }
            return #"{"ok":false,"error":{"code":"busy","message":"A check is active."}}"#
        }
        await model.load()
        await model.panelDidShow()
        #expect(sent.withLock { $0.map(\.auto) } == (isAccess ? [true] : []))
        #expect(sent.withLock { $0.first?.choice } == (isAccess ? 0 : nil))
        if !isAccess {
            await model.answer(.once)
            #expect(sent.withLock { $0.isEmpty }, "An account needs a choice")
        }
    }
}
