import Foundation
import Testing
@testable import ApassyMacKit

private let day: UInt64 = 86_400
private let today: UInt64 = 1_799_971_200

@Test func theFakeReportFollowsTheDaysOfTheRequest() async throws {
    let core = MacCore(transport: await FakeAgents.transport(.list))
    let report = try await core.agentReport(days: [today - day, today], until: today + 100)
    #expect(report.days.map(\.since) == [today - day, today])
    #expect(report.days.map(\.until) == [today, today + 100])
    #expect(report.total.since == today - day && report.total.until == today + 100)
    #expect(report.total.runs == report.days.reduce(0) { $0 + $1.runs })
}

@Test func theFakeReportRefusesTheDaysThatTheCoreRefuses() async {
    let core = MacCore(transport: await FakeAgents.transport(.list))
    let many = (UInt64(0)...31).map { today + $0 * day }
    for (days, until) in [
        ([], today), ([today], today), ([today, today], today + 1), ([today, today - 1], today + 1),
        ([today], UInt64.max), (many, today + 40 * day),
    ] as [([UInt64], UInt64)] {
        await #expect(throws: CoreError.invalidInput) { try await core.agentReport(days: days, until: until) }
    }
}

@Test func theFakeReportNeedsAnUnlockedVault() async {
    let locked = MacCore(transport: FakeTransport(state: .locked))
    await #expect(throws: CoreError.locked) { try await locked.agentReport(days: [today], until: today + 1) }
    let empty = MacCore(transport: FakeTransport())
    await #expect(throws: CoreError.noVault) { try await empty.agentReport(days: [today], until: today + 1) }
}

@Test func theFakeReportKeepsTheRunsOfARemovedAgent() async throws {
    let core = MacCore(transport: await FakeAgents.transport(.ready))
    let before = try await core.agentReport(days: [today], until: today + 1)
    #expect(before.total.agents.map(\.source) == [.local])
    _ = try await core.removeAgent(id: 7)
    let after = try await core.agentReport(days: [today], until: today + 1)
    #expect(after.total.agents.map(\.source) == [.removed])
    #expect(after.total.runs == before.total.runs)
    #expect(try await core.agents().agents.isEmpty)
}
