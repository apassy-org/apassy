import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct NoticesTests {
    private let info = Notice(id: 1, source: "cli", kind: .info, text: "Command line: GitHub is added.")
    private let warning = Notice(id: 2, source: "autofill", kind: .warning, text: "macOS stopped waiting.")

    @Test func loadsNewestAndCountAndAnnouncesEachNoticeOnce() async {
        let (transport, model) = makeModel()
        let newest = Notice(id: 3, source: "browser", kind: .warning, text: "The History entry could not be saved.")
        await transport.setNotices([newest, warning, info])
        var events = transport.events.makeAsyncIterator()
        let json = await events.next()
        let event = try? JSONDecoder().decode(CoreEvent.self, from: Data((json ?? "").utf8))
        #expect(event?.topics == ["notices"])
        await model.receive(event ?? CoreEvent(topics: []))?.value
        #expect(model.newest == newest)
        #expect(model.moreLabel == "2 more")
        #expect(model.takeAnnouncement() == nil)
        model.setWindowActive(true)
        #expect(model.takeAnnouncement() == newest)
        #expect(model.takeAnnouncement() == nil)

        await model.dismiss(newest.id)
        #expect(model.takeAnnouncement() == warning)
        let next = Notice(id: 4, source: "browser", kind: .info, text: "The passkey is saved.")
        await transport.setNotices([next, warning, info])
        await reload(model)
        #expect(model.takeAnnouncement() == next)
        await model.dismiss(next.id)
        #expect(model.newest == warning)
        #expect(model.moreLabel == "1 more")
        #expect(model.takeAnnouncement() == nil)
        model.stop()
    }

    @Test func autoDismissesOnlyVisibleInfo() async throws {
        let (transport, model) = makeModel(infoDuration: .milliseconds(50))
        await transport.setNotices([info, warning])
        await reload(model)
        try await Task.sleep(for: .milliseconds(120))
        #expect(model.newest == info)

        model.setWindowActive(true)
        let end = ContinuousClock.now.advanced(by: .seconds(2))
        while model.newest == info, ContinuousClock.now < end {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(model.newest == warning)
        try await Task.sleep(for: .milliseconds(120))
        #expect(model.newest == warning)

        await model.dismiss(warning.id)
        #expect(model.newest == nil)
        #expect(model.moreLabel == nil)
        model.stop()
    }

    @Test func pausesInfoWhenWindowLosesKeyStatus() async throws {
        let (transport, model) = makeModel(infoDuration: .milliseconds(100))
        await transport.setNotices([info])
        await reload(model)
        model.setWindowActive(true)
        model.setWindowActive(false)
        try await Task.sleep(for: .milliseconds(140))
        #expect(model.newest == info)

        model.setWindowActive(true)
        let end = ContinuousClock.now.advanced(by: .seconds(2))
        while model.newest == info, ContinuousClock.now < end {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(model.newest == nil)
        model.stop()
    }

    @Test func fixtureDecodesTheNoticeAndDismissal() throws {
        let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
            url.deletingLastPathComponent()
        }.appending(path: "docs/contracts/mac-core-v1/fixtures/notices.json")
        let bytes = try Data(contentsOf: path)
        let fixture = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: [String: Any]])
        let read = try #require(fixture["read"]?["reply"])
        let readBytes = try JSONSerialization.data(withJSONObject: read)
        let envelope = try JSONDecoder().decode(CoreEnvelope<NoticeList>.self, from: readBytes)
        #expect(envelope.ok)
        #expect(envelope.result?.notices == [
            Notice(
                id: 1, source: "autofill", kind: .warning,
                text: "The passkey is saved in Apassy, but macOS stopped waiting."
            ),
        ])
        let wire = try #require(fixture["dismiss"]?["request"] as? NSDictionary)
        let request = try JSONSerialization.jsonObject(with: JSONEncoder().encode(NoticeDismiss(id: 1))) as? NSDictionary
        #expect(request == wire)
    }

    private func makeModel(infoDuration: Duration = .seconds(10)) -> (FakeTransport, NoticesModel) {
        let transport = FakeTransport(state: .unlocked)
        return (transport, NoticesModel(core: MacCore(transport: transport), infoDuration: infoDuration))
    }

    private func reload(_ model: NoticesModel) async {
        await model.receive(CoreEvent(topics: ["notices"]))?.value
    }
}
