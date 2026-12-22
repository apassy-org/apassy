import Foundation
import Testing

@testable import ApassyVaultKit

/// The numbers of `week` and of each agent in a feed of v1 and v2 (ios-core-v1 section 5.12): a number that the core
/// did not send is missing, never zero.
@Suite struct FeedMetricsTests {
    private func read(_ json: String) throws -> FeedWeek? {
        let mac = """
            {"device": "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", "name": "MacBook Pro", "seq": 5, "generated_at": 5,
             "week": \(json), "agents": [{"id": "4", "name": "Codex"}]}
            """
        let decoded = try JSONDecoder().decode(FeedMac.self, from: Data(mac.utf8))
        // The numbers of the week never cost the Mac its agents.
        #expect(decoded.agents.count == 1)
        return decoded.week
    }

    private static let sevenDays =
        #"[{"runs":5,"asked":2},{"runs":3,"asked":0},{"runs":0,"asked":0},{"runs":0,"asked":0},{"runs":4,"asked":1},{"runs":0,"asked":0},{"runs":1,"asked":1}]"#

    @Test func aFeedOfV2HasDaysAndTheMedian() throws {
        let week = try #require(
            try read(#"{"by_you": 3, "automatic": 128, "days": \#(Self.sevenDays), "answer_p50_secs": 42}"#))
        #expect(week.byYou == 3)
        #expect(week.automatic == 128)
        #expect(week.days.count == FeedWeek.dayCount)
        // The day of the report is first.
        #expect(week.days.first == FeedDay(runs: 5, asked: 2))
        #expect(week.days.last == FeedDay(runs: 1, asked: 1))
        #expect(week.answerP50Seconds == 42)
    }

    @Test func aFeedOfV1HasNeither() throws {
        #expect(try read(#"{"by_you": 3, "automatic": 128}"#) == FeedWeek(byYou: 3, automatic: 128))
        // The core sends the empty fields for v1.
        let empty = try read(#"{"by_you": 3, "automatic": 128, "days": [], "answer_p50_secs": null}"#)
        #expect(empty == FeedWeek(byYou: 3, automatic: 128))
    }

    @Test func noAnswerIsNoMedian() throws {
        let week = try #require(
            try read(#"{"by_you": 0, "automatic": 9, "days": \#(Self.sevenDays), "answer_p50_secs": null}"#))
        #expect(week.days.count == 7)
        #expect(week.answerP50Seconds == nil)
    }

    @Test(arguments: [
        // Six days.
        #"[{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0}]"#,
        // One of seven cannot be read: without it the others would move to other days.
        #"[{"runs":1,"asked":0},{"runs":"x","asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0}]"#,
        // More asked than run.
        #"[{"runs":1,"asked":2},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0},{"runs":1,"asked":0}]"#,
        #""later""#,
    ])
    func daysThatCannotBeReadAreLeftOut(_ days: String) throws {
        let week = try #require(try read(#"{"by_you": 3, "automatic": 128, "days": \#(days)}"#))
        #expect(week.days.isEmpty)
        #expect(week.automatic == 128)
    }

    @Test func theTotalsAreOfTheDaysOrMissing() throws {
        let week = try #require(try read(#"{"by_you": 3, "automatic": 128, "days": \#(Self.sevenDays)}"#))
        #expect(week.runTotals == FeedDay(runs: 13, asked: 4))
        #expect(FeedWeek(byYou: 3, automatic: 128).runTotals == nil)
    }

    // MARK: The days of an agent

    private func agent(_ days: String?) throws -> FeedAgent {
        let member = days.map { #", "days": \#($0)"# } ?? ""
        let json = #"{"id": "4", "name": "Codex", "uses_this_week": 9\#(member)}"#
        return try JSONDecoder().decode(FeedAgent.self, from: Data(json.utf8))
    }

    private static func agentDays(_ first: String, count: Int = 7) -> String {
        let zero = #"{"runs":0,"asked":0,"not_allowed":0}"#
        return "[" + ([first] + Array(repeating: zero, count: count - 1)).joined(separator: ",") + "]"
    }

    @Test func anAgentOfV2HasItsRuns() throws {
        let agent = try agent(
            #"[{"runs":5,"asked":2,"not_allowed":1},{"runs":3,"asked":0,"not_allowed":3},{"runs":0,"asked":0,"not_allowed":0},{"runs":0,"asked":0,"not_allowed":0},{"runs":0,"asked":0,"not_allowed":0},{"runs":0,"asked":0,"not_allowed":0},{"runs":1,"asked":1,"not_allowed":0}]"#
        )
        #expect(agent.days.count == FeedWeek.dayCount)
        #expect(agent.days.first == FeedAgentDay(runs: 5, asked: 2, notAllowed: 1))
        #expect(agent.runTotals == FeedAgentDay(runs: 9, asked: 3, notAllowed: 4))
    }

    @Test func sevenZerosAreZeroRunsAndNoDaysAreMissing() throws {
        let zeros = try agent(Self.agentDays(#"{"runs":0,"asked":0,"not_allowed":0}"#))
        #expect(zeros.runTotals == FeedAgentDay(runs: 0, asked: 0, notAllowed: 0))
        // The core sends an empty list for a feed of v1; an older core sends none.
        #expect(try agent("[]").runTotals == nil)
        #expect(try agent(nil).runTotals == nil)
    }

    @Test(arguments: [
        FeedMetricsTests.agentDays(#"{"runs":1,"asked":0,"not_allowed":0}"#, count: 6),
        FeedMetricsTests.agentDays(#"{"runs":1,"asked":2,"not_allowed":0}"#),
        FeedMetricsTests.agentDays(#"{"runs":1,"asked":0,"not_allowed":2}"#),
        // Without this count the day is not known; it is not zero.
        FeedMetricsTests.agentDays(#"{"runs":1,"asked":0}"#),
        FeedMetricsTests.agentDays(#"{"runs":18446744073709551615,"asked":0,"not_allowed":0}"#),
        #""later""#,
    ])
    func agentDaysThatCannotBeReadAreMissing(_ days: String) throws {
        let agent = try agent(days)
        #expect(agent.days.isEmpty)
        #expect(agent.runTotals == nil)
        // The agent and its uses stay.
        #expect(agent.usesThisWeek == 9)
    }

    @Test func aMissingCountIsNoWeekAndNotZero() throws {
        #expect(try read(#"{"by_you": 3}"#) == nil)
        #expect(try read(#"{"by_you": 3, "automatic": "128"}"#) == nil)
        #expect(try read("null") == nil)
    }
}
