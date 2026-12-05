import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct HistoryTests {
    @Test func routeParsesDecisionAndAgentIDs() {
        #expect(HistoryRoute(nil) == nil)
        #expect(HistoryRoute("entry=812") == .entry(812))
        #expect(HistoryRoute("agent=52") == .agent(52))
        for value in ["agent=", "agent=0", "entry=-1", "entry=9=2", "filter=denied"] {
            #expect(HistoryRoute(value) == nil)
        }
    }

    @Test func routeOpensAFilteredOutDecision() async {
        let model = HistoryModel(core: MacCore(transport: FakeTransport(state: .unlocked)))
        await model.show(route: .agent(2))
        #expect(model.entries.map(\.key) == ["d:811"])
        await model.show(route: .entry(812))
        #expect(model.selection == nil)
        #expect(model.detail?.id == 812)
        model.stop()
    }

    @Test func wireDecodesAllHistoryFixtures() throws {
        let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
            url.deletingLastPathComponent()
        }.appending(path: "docs/contracts/mac-core-v1/fixtures/history.json")
        let bytes = try Data(contentsOf: path)
        let fixtures = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: [String: Any]])
        #expect(fixtures.count == 16)
        let decoder = JSONDecoder()
        for (name, fixture) in fixtures {
            if let callback = fixture["callback"] {
                let event = try decoder.decode(OwnerCheckEvent.self, from: JSONSerialization.data(withJSONObject: callback))
                switch event {
                case .check(let check):
                    #expect(check.subject == "history")
                    #expect(check.question == nil)
                case .cancel(let id): #expect(!id.isEmpty)
                }
                continue
            }
            let request = try #require(fixture["request"] as? [String: Any])
            let response = try #require(fixture["response"])
            let data = try JSONSerialization.data(withJSONObject: response)
            switch request["op"] as? String {
            case "history":
                let envelope = try decoder.decode(CoreEnvelope<HistorySnapshot>.self, from: data)
                if name == "history_locked" {
                    #expect(envelope.error?.code == "locked")
                } else {
                    #expect(envelope.ok)
                    let snapshot = try #require(envelope.result)
                    #expect(snapshot.stamp.count == 16)
                    #expect((snapshot.entries == nil) == snapshot.unchanged)
                }
            case "history_entry":
                let envelope = try decoder.decode(CoreEnvelope<PastDetail>.self, from: data)
                let detail = try #require(envelope.result)
                #expect(detail.view.count == 64)
                #expect(!detail.reason.isEmpty)
                #expect(detail.id == (request["id"] as? UInt64))
            case "history_act":
                let envelope = try decoder.decode(CoreEnvelope<HistoryActResult>.self, from: data)
                #expect(envelope.result?.state == (name == "history_done" ? .done : .checking))
            default: Issue.record("Unknown History fixture \(name).")
            }
        }
        let unknown = try decoder.decode(HistoryOutcome.self, from: Data(#""future_outcome""#.utf8))
        #expect(unknown == .other("future_outcome"))
    }

    @Test func outcomeLabelsAndDayBoundaries() {
        let cases: [(HistoryOutcome, String, Tone)] = [
            (.allowedByBouncer, "Allowed automatically", .success),
            (.allowedByYou, "Allowed by you", .success), (.allowedOn, "Allowed on iPhone", .success),
            (.deniedByYou, "Denied by you", .neutral), (.deniedOn, "Denied on iPhone", .neutral),
            (.deniedByBouncer, "Denied automatically", .neutral), (.denied, "Denied automatically", .neutral),
            (.notAllowed, "Denied automatically", .neutral), (.tokenExpired, "Token expired", .neutral),
            (.noAnswer, "Expired", .warning), (.timedOut, "Expired", .warning),
            (.invalidated, "Request invalidated", .warning),
            (.anotherQuestionPending, "Another question was pending", .warning),
            (.failed, "Request failed", .warning), (.other("future"), "Unknown outcome", .neutral),
        ]
        for (outcome, label, tone) in cases {
            let status = HistoryPresentation.status(outcome, device: "iPhone")
            #expect(status.label == label)
            #expect(status.tone == tone)
        }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 3600)!
        let start = Date(timeIntervalSince1970: 86_400 * 4 - 3600)
        let entries = [0.0, -1.0, -86_401.0].enumerated().map { id, delta in
            HistoryEntry(
                key: "d:\(id)", source: .decision, id: UInt64(id), at: start.timeIntervalSince1970 + delta,
                kind: .run, agent: nil, remoteAgent: false, credential: nil, production: false, project: "",
                outcome: .allowedByYou, device: nil, reason: "", text: nil, detail: true
            )
        }
        let groups = HistoryPresentation.groups(entries, calendar: calendar, now: start)
        #expect(groups.map(\.day) == [.today, .yesterday, .earlier])
        #expect(groups.map { $0.entries[0].id } == [0, 1, 2])

        var time = Date.FormatStyle.dateTime.hour().minute()
        time.calendar = calendar
        time.timeZone = calendar.timeZone
        #expect(HistoryPresentation.timestamp(entries[0].at, calendar: calendar, now: start)
                == start.formatted(time))
        for entry in entries.dropFirst() {
            #expect(HistoryPresentation.timestamp(entry.at, calendar: calendar, now: start)
                    == Date(timeIntervalSince1970: entry.at).formatted(time.month(.abbreviated).day()))
        }
    }

    @Test func modelFiltersAndKeepsRowsOnAnUnchangedReply() async throws {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        let model = HistoryModel(core: core)
        await model.show()
        let rows = model.entries
        #expect(!rows.isEmpty)
        await model.load()
        #expect(model.entries == rows)
        await model.setFilter(.automatic)
        #expect(model.entries.count == 2)
        #expect(model.entries.allSatisfy { $0.outcome == .allowedByBouncer })
        await model.setAgent("Claude Code")
        #expect(model.entries.map(\.key) == ["d:811"])
        await model.act(.forget)
        #expect(model.message == "Forgotten. Matching runs ask you again.")
        #expect(model.actionMessage?.tone == .success)
        #expect(model.detail?.next.flatMap(\.buttons).allSatisfy { $0.id != .forget } == true)
        model.stop()
    }

    @Test(arguments: ["items", "agents"])
    func nameChangesReloadAnUnchangedStamp(topic: String) async throws {
        let transport = FakeTransport(state: .unlocked)
        let model = HistoryModel(core: MacCore(transport: transport))
        await model.show()
        let expected = HistorySnapshot(
            stamp: "0000000000000000", unchanged: false, entries: model.entries,
            agents: ["Updated Name"], more: false, noneYet: false, attempt: nil
        )
        await transport.register(op: "history") { fake, data in
            let request = try JSONDecoder().decode(HistoryRequest.self, from: data)
            #expect(request.stamp == nil)
            return try fake.success(expected)
        }
        await model.receive(CoreEvent(topics: [topic]))?.value
        #expect(model.agents == ["Updated Name"])
        model.stop()
    }

    @Test(.timeLimit(.minutes(1)))
    func historyCombinesPendingEventsAndClearsOnSessionChange() async throws {
        let transport = FakeTransport(state: .unlocked)
        let model = HistoryModel(core: MacCore(transport: transport))
        await model.show()
        #expect(!model.entries.isEmpty)
        #expect(model.detail != nil)

        let (reads, didRead) = AsyncStream<Bool>.makeStream()
        let (release, allowReply) = AsyncStream<Void>.makeStream()
        defer {
            allowReply.finish()
            model.stop()
        }
        await transport.registerCallGate(op: "history") { _, data in
            let request = try JSONDecoder().decode(HistoryRequest.self, from: data)
            didRead.yield(request.stamp != nil)
            var wait = release.makeAsyncIterator()
            _ = await wait.next()
            return nil
        }

        var requests = reads.makeAsyncIterator()
        let reload = try #require(model.receive(CoreEvent(topics: ["history"])))
        #expect(await requests.next() == true)

        await transport.simulateAutoLock()
        model.receive(CoreEvent(topics: ["items"]))
        model.receive(CoreEvent(topics: ["session"]))
        model.receive(CoreEvent(topics: ["agents"]))
        #expect(model.entries.isEmpty)
        #expect(model.detail == nil)

        allowReply.finish()
        await reload.value
        didRead.finish()
        #expect(await requests.next() == false)
        #expect(await requests.next() == nil)
        #expect(model.error == "Unlock the vault first.")
    }

    @Test func ownerCheckHandlesOnlyHistoryAndUpdatesTheRule() async throws {
        let transport = FakeTransport(state: .unlocked)
        let model = HistoryModel(core: MacCore(transport: transport), resultHold: .milliseconds(150))
        await model.show()
        await model.act(.allow)
        let id = try #require(model.attempt?.id)
        let other = OwnerCheck(
            checkID: "question-check", attempt: id, question: 1, method: .touchID, title: "",
            reason: "", fresh: true, allowPassphrase: true, error: nil
        )
        await model.handle(.check(other))
        let deadline = ContinuousClock.now + .seconds(2)
        while model.ownerCheck == nil, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        let check = try #require(model.ownerCheck)
        #expect(check.subject == "history")
        #expect(check.checkID != other.checkID)
        #expect(model.machine.strip == .touch(check))
        await model.finishTouch(check.checkID, outcome: .passed)
        #expect(model.machine.state == .success("Saved. Safety rules can still ask."))
        #expect(model.detail?.next.flatMap(\.buttons).contains { $0.id == .removeAnswer } == true)
        let resetDeadline = ContinuousClock.now + .seconds(2)
        while model.machine.state != .idle, ContinuousClock.now < resetDeadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(model.machine.state == .idle)
        #expect(model.actionMessage?.text == "Saved. Safety rules can still ask.")
        #expect(model.actionMessage?.tone == .success)
        await transport.simulateAutoLock()
        let reload = model.receive(CoreEvent(topics: ["session"]))
        #expect(model.detail == nil)
        #expect(model.entries.isEmpty)
        await reload?.value
        #expect(model.error == "Unlock the vault first.")
        model.stop()
    }
}
