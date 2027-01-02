import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The reports of the Macs on the Agents tab: whose they are, how old they are, and what the app
/// says when one is missing. Synthetic feeds; no value is real.
@MainActor
@Suite("Agent reports")
struct AgentsReportTests {
    /// 20 Dec 2026, 12:00 UTC.
    static let now = Date(timeIntervalSince1970: 1_797_768_000)
    static let at = Int64(now.timeIntervalSince1970)
    static let calendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        calendar.locale = Locale(identifier: "en_GB")
        return calendar
    }()

    @MainActor
    private final class Clock {
        var now = AgentsReportTests.now
    }

    private func mac(
        _ device: String = "a", number: UInt64? = 2, name: String = "Mac mini", age: Int64? = 120, stale: Bool = false,
        truncated: Bool = false, problem: String? = nil, week: FeedWeek? = FeedWeek(byYou: 7, automatic: 128),
        agents: [FeedAgent] = []
    ) -> FeedMac {
        FeedMac(
            device: device, relayDeviceID: number, name: name, seq: 5, generatedAt: age.map { Self.at - $0 }, stale: stale,
            truncated: truncated, problem: problem, week: week, agents: agents)
    }

    private func model(_ vaults: [FeedVault], now: @escaping @MainActor () -> Date = { AgentsReportTests.now }) async
        -> (AgentsModel, PreviewVaultService)
    {
        let service = PreviewVaultService()
        await service.setFeed(vaults)
        let model = AgentsModel(
            service: service, signers: TeamAnswerSigners(store: ScriptedKeyStore()), now: now,
            retryInterval: .milliseconds(10), actionWait: 0)
        await model.refresh()
        return (model, service)
    }

    // MARK: The age

    @Test func theStateComesFromTheTimeOfTheReport() {
        let day: Int64 = 86_400
        #expect(AgentReportState(mac(age: 120), now: Self.now) == .current(Self.now.addingTimeInterval(-120)))
        #expect(!AgentReportState(mac(age: day), now: Self.now).isOutdated)
        // The list was read before the report got old.
        #expect(AgentReportState(mac(age: day + 1), now: Self.now).isOutdated)
        #expect(AgentReportState(mac(age: 120, stale: true), now: Self.now).isOutdated)
        // Ahead of this iPhone's clock is not old.
        #expect(!AgentReportState(mac(age: -600), now: Self.now).isOutdated)
        #expect(AgentReportState(mac(age: nil), now: Self.now) == .undated)
        #expect(AgentReportState(FeedMac(device: "a", name: "iMac"), now: Self.now) == .missing)
    }

    @Test func theDateOfAReportIsInWords() {
        func created(_ mac: FeedMac) -> String { AgentsText.created(mac, now: Self.now, calendar: Self.calendar) }
        #expect(created(mac(age: 120)) == "Report created today, 11:58")
        #expect(created(mac(age: -600)) == "Report created today, 12:00")
        #expect(created(mac(age: 86_400)) == "Report created yesterday, 12:00")
        #expect(created(mac(age: 2 * 86_400)) == "Report created 18 Dec, 12:00")
        #expect(created(mac(age: nil)) == "Report date unknown")
        #expect(created(FeedMac(device: "a", name: "iMac")) == "No report received")
        // A report came, but it did not open: not "No report received".
        let closed = FeedMac(device: "a", name: "iMac", problem: "Update Apassy to see the agents of iMac.")
        #expect(created(closed) == "Report could not be opened")
    }

    @Test func theCountsOfAnOldReportAreNotOfTheLastSevenDays() {
        func period(_ mac: FeedMac) -> String {
            AgentsText.period(AgentReportState(mac, now: Self.now), now: Self.now, calendar: Self.calendar)
        }
        #expect(period(mac()) == "Last 7 days")
        #expect(period(mac(age: 2 * 86_400)) == "7 days to 18 Dec")
        #expect(period(mac(age: nil)) == "7 days before the report")
    }

    @Test func anOldReportIsNotThisWeekForVoiceOver() async throws {
        let agent = FeedAgent(id: "1", name: "Codex", usesThisWeek: 6, projects: ["atlas"])
        let (model, _) = await model([
            FeedVault(
                vaultID: "v1", vaultName: "Personal", teamID: "t",
                macs: [mac(agents: [agent]), mac("b", name: "Studio", age: 2 * 86_400, agents: [agent])])
        ])
        let labels = model.sections.flatMap(\.agents).map {
            AgentsText.rowLabel($0, now: Self.now, calendar: Self.calendar)
        }
        #expect(
            labels == [
                "Codex, Mac mini · 6 uses this week, atlas, All credentials",
                "Codex, Studio · 6 uses in the 7 days to 18 Dec, atlas, All credentials",
            ])
    }

    @Test func aReportThatGetsOldOnTheScreenTakesNoRemoval() async throws {
        let clock = Clock()
        let never = FeedException(item: "i", itemTitle: "Stripe", kind: .only, createdAt: 1)
        let agent = FeedAgent(id: "1", name: "Codex", exceptions: [never])
        let (model, service) = await model(
            [FeedVault(vaultID: "v1", vaultName: "Personal", teamID: "t", macs: [mac(agents: [agent])])],
            now: { clock.now })
        let entry = try #require(model.sections.first?.agents.first)
        #expect(model.removalBlock(of: never, in: entry) == nil)
        clock.now = Self.now.addingTimeInterval(86_400)
        #expect(model.removalBlock(of: never, in: entry) == "You can change this when Mac mini reports again.")
        await model.remove(never, in: entry)
        #expect(await service.preparedFeedActions().isEmpty)
    }

    // MARK: Vaults and Macs

    @Test func eachVaultKeepsItsOwnMacsAndProblem() async {
        let (model, _) = await model([
            FeedVault(vaultID: "v1", vaultName: "Personal", teamID: "t", macs: [mac()]),
            FeedVault(vaultID: "v2", vaultName: "Work", teamID: "u", error: "relay_unreachable", macs: [mac()]),
            FeedVault(vaultID: "v3", vaultName: "Family", teamID: "w", macs: []),
        ])
        #expect(model.reports.map(\.vaultName) == ["Personal", "Work", "Family"])
        #expect(model.reports.map(\.macs.count) == [1, 1, 0])
        #expect(model.reports[0].problem == nil)
        // The relay does not answer now; the report on the screen is still current.
        #expect(model.reports[1].problem?.contains("cannot reach the relay") == true)
        #expect(!AgentReportState(model.reports[1].macs[0].mac, now: Self.now).isOutdated)
        // The same Mac in two vaults is two reports.
        #expect(Set(model.sections.map(\.id)).count == 2)
        for section in model.sections { #expect(model.section(section.id) == section) }
    }

    @Test func theEndOfTheRelayAndUnknownCodesAreSaid() {
        func problem(_ error: String?, ended: Bool = false) -> String? {
            AgentsText.vaultProblem(
                FeedVault(vaultID: "v", vaultName: "Personal", teamID: "t", error: error, relayEnded: ended, macs: []))
        }
        #expect(problem(nil) == nil)
        #expect(problem("relay_ended", ended: true)?.contains("Pair this iPhone again") == true)
        #expect(problem("a_later_code") == "This iPhone could not look for new reports.")
    }

    @Test func twoMacsOfOneNameShowTheirNumbers() async {
        let agent = FeedAgent(id: "1", name: "Codex")
        let (model, _) = await model([
            FeedVault(
                vaultID: "v1", vaultName: "Personal", teamID: "t",
                macs: [mac("a", number: 2, agents: [agent]), mac("b", number: 5), mac("c", number: 6, name: "Studio")])
        ])
        #expect(model.sections.map(\.macLabel) == ["Mac mini (device 2)", "Mac mini (device 5)", "Studio"])
        // An action signs the name of the Mac, not the label.
        #expect(model.sections[0].agents[0].mac.name == "Mac mini")
        #expect(model.sections[0].agents[0].macLabel == "Mac mini (device 2)")
    }

    // MARK: The numbers

    @Test func theRowOfAReportHasItsCountsOnlyWhileItIsCurrent() async throws {
        let days = Array(repeating: FeedDay(runs: 2, asked: 1), count: FeedWeek.dayCount)
        let week = FeedWeek(byYou: 7, automatic: 128, days: days)
        let agents = [FeedAgent(id: "1", name: "Codex")]
        let (model, _) = await model([
            FeedVault(
                vaultID: "v1", vaultName: "Personal", teamID: "t",
                macs: [
                    mac(week: week, agents: agents), mac("b", name: "Studio", age: 2 * 86_400, week: week, agents: agents),
                    FeedMac(device: "c", name: "iMac"),
                ])
        ])
        #expect(
            model.sections.map { AgentsText.reportLabel($0, now: Self.now) } == [
                "Mac report, Mac mini, Personal, 128 automatic · 7 by you · 1 agent, 14 runs · 7 asked you",
                "Mac report, Studio, Personal, Outdated", "Mac report, iMac, Personal",
            ])
    }

    @Test func aShortenedReportDoesNotCountAllAgents() {
        let agents = [FeedAgent(id: "1", name: "Codex"), FeedAgent(id: "2", name: "T3 Code")]
        #expect(AgentsText.agents(mac(agents: agents)) == "2 agents")
        #expect(AgentsText.agents(mac(truncated: true, agents: agents)) == "At least 2 agents")
        #expect(AgentsText.shortUses(0) == "—")
        #expect(AgentsText.shortUses(1) == "1 use")
    }

    @Test func theDaysAndTheMedianAreInWords() {
        #expect(AgentsText.spokenDay(FeedDay(runs: 5, asked: 2), index: 0) == "Report day, 5 runs, 2 asked you")
        #expect(AgentsText.spokenDay(FeedDay(runs: 1, asked: 0), index: 1) == "1 day before, 1 run, 0 asked you")
        #expect(AgentsText.reportDay(6) == "6 days before")
        #expect(AgentsText.answerTime(0) == "0s")
        #expect(AgentsText.answerTime(42) == "42s")
        #expect(AgentsText.answerTime(185) == "3m 5s")
        #expect(AgentsText.answerTime(7_800) == "2h 10m")
        // The feed does not say how many decisions the bouncer made.
        #expect(AgentsText.countsNote.contains("a remembered command, or an earlier answer"))
        #expect(AgentsText.countsNote.contains("does not say how many of these Apassy decided itself"))
    }

    private static func week(_ first: FeedAgentDay) -> [FeedAgentDay] {
        [first] + Array(repeating: FeedAgentDay(runs: 0, asked: 0, notAllowed: 0), count: FeedWeek.dayCount - 1)
    }

    @Test func theRowOfAnAgentNamesTheUnitOfItsCount() {
        let runs = Self.week(FeedAgentDay(runs: 5, asked: 2, notAllowed: 1))
        let zeros = Self.week(FeedAgentDay(runs: 0, asked: 0, notAllowed: 0))
        #expect(AgentsText.rowCount(FeedAgent(id: "1", name: "Codex", usesThisWeek: 8, days: runs)) == "5 runs")
        // Without runs in the report the uses show, as uses.
        #expect(AgentsText.rowCount(FeedAgent(id: "1", name: "Codex", usesThisWeek: 8)) == "8 uses")
        #expect(AgentsText.rowCount(FeedAgent(id: "1", name: "Codex", days: zeros)) == "—")
        #expect(AgentsText.rowCount(FeedAgent(id: "1", name: "Codex", revoked: true, days: zeros)) == nil)
        // Its runs before it was disconnected are still of these days.
        #expect(AgentsText.rowCount(FeedAgent(id: "1", name: "Codex", revoked: true, days: runs)) == "5 runs")
        // A run that was refused before it read a credential has no use.
        #expect(!AgentsText.isUnused(FeedAgent(id: "1", name: "Codex", days: runs)))
        #expect(AgentsText.isUnused(FeedAgent(id: "1", name: "Codex", days: zeros)))
    }

    @Test func theRunsOfAnAgentAreInWords() async throws {
        let day = FeedAgentDay(runs: 5, asked: 2, notAllowed: 1)
        #expect(AgentsText.runParts(day) == "2 asked you · 1 not allowed")
        #expect(AgentsText.runParts(FeedAgentDay(runs: 1, asked: 0, notAllowed: 0)) == "0 asked you")
        #expect(AgentsText.spokenDay(day, index: 0) == "Report day, 5 runs, 2 asked you, 1 not allowed")
        let agent = FeedAgent(id: "1", name: "Codex", usesThisWeek: 6, days: Self.week(day))
        let (model, _) = await model([
            FeedVault(vaultID: "v1", vaultName: "Personal", teamID: "t", macs: [mac(agents: [agent])])
        ])
        let entry = try #require(model.sections.first?.agents.first)
        #expect(
            AgentsText.rowLabel(entry, now: Self.now, calendar: Self.calendar)
                == "Codex, Mac mini · 6 uses this week, 5 runs, 2 asked you, 1 not allowed, All credentials")
    }

    @Test func aShortenedReportKeepsItsRunsByDay() {
        let days = Array(repeating: FeedDay(runs: 1, asked: 0), count: FeedWeek.dayCount)
        let new = FeedWeek(byYou: 1, automatic: 2, days: days)
        #expect(AgentsText.shortened(mac(week: new), label: "Mac mini") == nil)
        #expect(
            AgentsText.shortened(mac(truncated: true, week: new), label: "Mac mini")?.hasSuffix(
                "The runs by day still count every agent.") == true)
        #expect(
            AgentsText.shortened(mac(truncated: true), label: "Mac mini")
                == "This report was shortened. Some uses or agents may be on Mac mini only.")
    }

    // MARK: The long poll

    private func eventually(_ condition: () async -> Bool) async -> Bool {
        for _ in 0..<300 {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return await condition()
    }

    @Test func twoScreensShareOneLongPoll() async throws {
        let (model, service) = await model([
            FeedVault(vaultID: "v1", vaultName: "Personal", teamID: "t", macs: [mac()])
        ])
        let before = await service.feedListCalls()
        let first = Task { await model.watch() }
        #expect(await eventually { await service.feedWaitCalls() >= 1 })
        let second = Task { await model.watch() }
        try await Task.sleep(for: .milliseconds(60))
        // The second screen reads nothing while the first one follows the feeds.
        #expect(await service.feedListCalls() == before + 1)
        first.cancel()
        // It takes over when the first one ends.
        #expect(await eventually { await service.feedListCalls() >= before + 2 })
        second.cancel()
        await first.value
        await second.value
    }
}
