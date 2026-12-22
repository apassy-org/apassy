import Foundation
import Testing
@testable import ApassyMacKit

private func summary(_ id: UInt64, _ name: String, _ state: AgentState = .ready) -> AgentSummary {
    AgentSummary(id: id, name: name, host: .codex, state: state, lastRequestAt: nil)
}

private func period(
    _ agents: [AgentReport.Agent], runs: Int = 0, asked: Int = 0
) -> AgentReport.Period {
    AgentReport.Period(
        since: 1, until: 2, complete: true, runs: runs, asked: asked, denied: 0,
        allowedWithoutAsking: runs - asked, medianAnswerMs: nil, ownerAnswers: 0, agents: agents
    )
}

private func figures(
    _ id: UInt64, source: AgentReport.Source = .local, runs: Int, asked: Int
) -> AgentReport.Agent {
    AgentReport.Agent(
        id: id, name: "Agent \(id)", source: source, runs: runs, asked: asked, denied: 0,
        allowedWithoutAsking: runs - asked
    )
}

@Test func reportDecodesTheContractAndAFutureSource() throws {
    let json = #"""
    {"total": {"since": 10, "until": 20, "complete": false, "runs": 3, "asked": 1, "denied": 1,
      "allowed_without_asking": 1, "median_answer_ms": null, "owner_answers": 0,
      "agents": [{"id": 7, "name": "Codex", "source": "future", "runs": 3, "asked": 1, "denied": 1,
        "allowed_without_asking": 1}]}, "days": []}
    """#
    let report = try JSONDecoder().decode(AgentReport.self, from: Data(json.utf8))
    #expect(!report.total.complete)
    #expect(report.total.medianAnswerMs == nil)
    #expect(report.total.withoutAsking == 2)
    #expect(report.total.agents.first?.source == .unknown)
    #expect(report.total.runs(from: .unknown) == 3)
}

@Test func missingDataIsNotZeroAndZeroRunsHaveNoRate() {
    let agent = summary(7, "Codex")
    let unknown = AgentTableRow(agent: agent, period: nil)
    #expect(unknown.runs == nil && unknown.askRate == nil)
    let idle = AgentTableRow(agent: agent, period: period([]))
    #expect(idle.runs == 0 && idle.askRate == nil)
    #expect(period([]).withoutAskingRate == nil)
    #expect(unknown.runsOrder < idle.runsOrder)
}

@Test func anAgentAsksOftenOnlyWithEnoughRuns() {
    let agent = summary(7, "Codex")
    #expect(!AgentTableRow(agent: agent, period: period([figures(7, runs: 9, asked: 9)])).asksOften)
    #expect(AgentTableRow(agent: agent, period: period([figures(7, runs: 12, asked: 3)])).asksOften)
    #expect(!AgentTableRow(agent: agent, period: period([figures(7, runs: 13, asked: 3)])).asksOften)
}

@Test func reportDaysFollowTheCalendarThroughAClockChange() throws {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = try #require(TimeZone(identifier: "Europe/Warsaw"))
    // The clocks went back on 25 October 2026.
    let now = try #require(calendar.date(from: DateComponents(year: 2026, month: 10, day: 26, hour: 12)))
    let days = AgentReportRange.week.dayStarts(now: now, calendar: calendar)
    #expect(days.count == 7)
    #expect(days.last == UInt64(calendar.startOfDay(for: now).timeIntervalSince1970))
    #expect(zip(days, days.dropFirst()).map { $1 - $0 } == [86_400, 86_400, 86_400, 86_400, 86_400, 90_000])
    #expect(AgentReportRange.today.dayStarts(now: now, calendar: calendar).count == 1)
}

@Test @MainActor func modelReadsTheReportOnlyForAVisiblePage() async throws {
    let model = AgentsModel(core: MacCore(transport: await FakeAgents.transport(.list)))
    defer { model.stop() }
    await model.reload()
    #expect(model.report == nil && !model.reportFailed)

    model.setReportVisible(true)
    await model.reload()
    let report = try #require(model.report)
    #expect(report.days.count == 7)
    #expect(model.reportUpdatedAt != nil)
    #expect(model.reportPeriod == report.total)

    let day = try #require(report.days.first)
    model.selectReportDay(day.since)
    #expect(model.reportPeriod == day)
    #expect(model.rows().first { $0.id == 7 }?.runs == day.agents.first { $0.id == 7 }?.runs)
    model.selectReportDay(day.since)
    #expect(model.reportPeriod == report.total)
    model.selectReportDay(1)
    #expect(model.reportDay == nil)

    model.selectReportDay(day.since)
    await model.setReportRange(.month)
    #expect(model.reportDay == nil)
    #expect(model.report?.days.count == 30)
}

@Test @MainActor func remoteAgentsAreInTheTotalButNotInTheTable() async throws {
    let model = AgentsModel(core: MacCore(transport: await FakeAgents.transport(.list)))
    defer { model.stop() }
    model.setReportVisible(true)
    await model.reload()
    let total = try #require(model.report?.total)
    #expect(total.runs(from: .remote) > 0)
    #expect(Set(model.rows().map(\.id)) == Set(model.agents.map(\.id)))
    #expect(model.rows().reduce(0) { $0 + ($1.runs ?? 0) } == total.runs - total.runs(from: .remote))
}

@Test @MainActor func filterAndSearchNarrowTheTable() async {
    let model = AgentsModel(core: MacCore(transport: await FakeAgents.transport(.list)))
    defer { model.stop() }
    model.setReportVisible(true)
    await model.reload()
    #expect(model.rows().count == 2)
    #expect(model.rows(filter: .withRuns).map(\.id) == [7])
    #expect(model.rows(filter: .needsAttention).map(\.id) == [8])
    #expect(model.rows(query: "  CODE claude ").map(\.id) == [7])
    #expect(model.rows(filter: .needsAttention, query: "claude").isEmpty)
}

@Test @MainActor func aFailedReportShowsNoOldFiguresAndKeepsTheAgents() async {
    let transport = await FakeAgents.transport(.list)
    let model = AgentsModel(core: MacCore(transport: transport))
    defer { model.stop() }
    model.setReportVisible(true)
    await model.reload()
    #expect(model.report != nil)
    await transport.register(op: "agent_report") { fake, _ in try fake.failure("internal", "Synthetic failure.") }
    await model.reloadReport()
    #expect(model.report == nil && model.reportFailed)
    #expect(model.agents.count == 2)
    #expect(model.rows().allSatisfy { $0.runs == nil })
}

@Test @MainActor func lockingRemovesTheReport() async throws {
    let transport = await FakeAgents.transport(.list)
    let model = AgentsModel(core: MacCore(transport: transport))
    defer { model.stop() }
    model.setReportVisible(true)
    await model.reload()
    #expect(model.report != nil)
    await transport.simulateAutoLock()
    await model.receive(CoreEvent(topics: ["session"]))?.value
    #expect(model.report == nil && !model.reportFailed)
    #expect(model.agents.isEmpty)
}
