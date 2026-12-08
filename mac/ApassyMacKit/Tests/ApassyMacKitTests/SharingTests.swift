import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct SharingTests {
    @Test func buildsFolderPathsAndKeepsSiblingOrder() async throws {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        let work = try await core.createFolder(name: "Work", parent: nil)
        let ops = try await core.createFolder(name: "Operations", parent: work)
        let billing = try await core.createFolder(name: "Billing", parent: work)
        let tree = try await core.folders()
        #expect(tree.children(of: nil).map(\.uuid) == [work])
        #expect(tree.children(of: work).map(\.uuid) == [ops, billing])
        #expect(tree.path(to: billing).map(\.name) == ["Work", "Billing"])
        #expect(tree.depth(of: billing) == 2)
        #expect(tree.path(to: "unknown").isEmpty)
    }

    @Test func effectUsesTheExpiryAudienceAndShowOnceOption() throws {
        let start = try #require(ISO8601DateFormatter().date(from: "2026-12-04T12:00:00Z"))
        let utc = try #require(TimeZone(secondsFromGMT: 0))
        let format = Locale(identifier: "en_US")
        #expect(EffectSentence.make(name: "Work", count: 12, options: LinkOptions(), now: start, locale: format, timeZone: utc)
                == "Anyone with the link can open the 12 credentials in Work until Dec 11.")
        let emails = LinkOptions(oneTime: true, emails: ["ada@example.com", "lin@example.com"])
        #expect(EffectSentence.make(name: "Work", count: 12, options: emails, now: start, locale: format, timeZone: utc)
                == "Only ada@example.com and 1 more can open the link, until Dec 11. It opens one time.")
    }

    @Test func effectShortensLongNamesAndAddressesInTheMiddle() throws {
        let start = try #require(ISO8601DateFormatter().date(from: "2026-12-04T12:00:00Z"))
        let utc = try #require(TimeZone(secondsFromGMT: 0))
        let format = Locale(identifier: "en_US")
        let prefix = String(repeating: "a", count: 19)
        let suffix = "@example.integration"
        let name = prefix + " with a long portion " + suffix
        let shortened = prefix + "…" + suffix
        #expect(EffectSentence.make(name: name, options: LinkOptions(), now: start, locale: format, timeZone: utc)
                == "Anyone with the link can open \(shortened) until Dec 11.")
        #expect(EffectSentence.make(name: name, count: 1, options: LinkOptions(), now: start, locale: format, timeZone: utc)
                == "Anyone with the link can open the 1 credential in \(shortened) until Dec 11.")

        let address = prefix + "subsystemabcdefghijklmnop" + suffix
        let emails = LinkOptions(emails: [address, "lin@example.com", "ada@example.com"])
        #expect(EffectSentence.make(name: name, options: emails, now: start, locale: format, timeZone: utc)
                == "Only \(shortened) and 2 more can open the link, until Dec 11.")
        let longDomain = LinkOptions(emails: ["anna.development.environment.administration@accounts.example.test"])
        #expect(EffectSentence.make(name: name, options: longDomain, now: start, locale: format, timeZone: utc)
                == "Only anna.development.…@accounts.example.test can open the link, until Dec 11.")
        let exactLimit = prefix + "b" + suffix
        #expect(EffectSentence.make(name: exactLimit, options: LinkOptions(), now: start, locale: format, timeZone: utc)
                == "Anyone with the link can open \(exactLimit) until Dec 11.")
    }

    @Test func usesOnlySharingOwnerChecksAndCompletesTheAttempt() async throws {
        let transport = FakeTransport(state: .unlocked)
        let core = MacCore(transport: transport)
        let model = SharingModel(core: core)
        model.start()
        defer { model.stop() }
        await model.receive(CoreEvent(topics: ["session"]))?.value
        let item = try #require(try await core.items().first)
        await model.openSheet(target: .item(item.id))
        await model.createLink(target: .item(item.id), options: LinkOptions())
        try await wait { model.ownerCheck != nil }
        let check = try #require(model.ownerCheck)
        #expect(check.subject == "sharing")
        await transport.emitOwnerCheck(.check(OwnerCheck(
            checkID: "different-subject", attempt: check.attempt, question: nil, method: .passphrase,
            title: "Test", reason: "Test", fresh: true, allowPassphrase: true,
            error: nil, subject: "item", item: check.item
        )))
        try await Task.sleep(for: .milliseconds(20))
        #expect(model.ownerCheck == check)
        await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID)
        #expect(model.attempt?.outcome == .created)
        #expect(model.attempt?.link != nil)
        #expect(model.ownerCheck == nil)
        await model.receive(CoreEvent(topics: ["items"]))?.value
        let link = try #require(model.sheetLinks?.links.first)
        #expect(link.state == .live)
        let copied = try await core.copyLink(link.uuid)
        #expect(copied.clearIn == 120)
        await model.revoke(link.uuid)
        #expect(model.attempt?.outcome == .revoked)
        #expect(model.ownerCheck == nil)
    }

    @Test func filtersCredentialsAndUsesUndoManager() async throws {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        let session = SessionModel(core: core)
        let model = SharingModel(core: core)
        await session.load()
        let item = try #require(session.items.first)
        let manager = UndoManager()
        manager.groupsByEvent = false
        let work = try await model.createFolder(name: "Work", parent: nil)
        let billing = try await model.createFolder(name: "Billing", parent: work)
        manager.beginUndoGrouping()
        try await model.applyFolderChanges([.add(id: item.id, to: billing)], undoManager: manager)
        manager.endUndoGrouping()
        session.folder = FolderFilter(uuid: work, name: "Work")
        await session.search()
        #expect(session.items.map(\.id) == [item.id])
        #expect(manager.canUndo)
        manager.undo()
        try await wait { try await core.itemFolders(item.id).isEmpty }
        await session.search()
        #expect(session.items.isEmpty)
    }

    @Test func movesFromTheFilteredSubtreeAndKeepsOtherMemberships() async throws {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        let model = SharingModel(core: core)
        let item = try #require(try await core.items().first)
        let work = try await model.createFolder(name: "Work", parent: nil)
        let billing = try await model.createFolder(name: "Billing", parent: work)
        let destination = try await model.createFolder(name: "Ops", parent: nil)
        let personal = try await model.createFolder(name: "Personal", parent: nil)
        _ = try await core.changeItemFolders([.add(id: item.id, to: billing)])
        _ = try await core.changeItemFolders([.add(id: item.id, to: personal)])

        let source = try await model.moveSource(id: item.id, within: work)
        #expect(source == billing)
        let before = try await core.itemFolders(item.id)
        #expect(!before.contains { $0.uuid == work })

        await model.moveItems([item.id], from: work, to: destination, undoManager: nil)
        #expect(Set(try await core.itemFolders(item.id).map(\.uuid)) == [destination, personal])
        await model.moveItems([item.id], from: work, to: billing, undoManager: nil)
        #expect(model.error == "The folders changed elsewhere. Try again.")
        #expect(Set(try await core.itemFolders(item.id).map(\.uuid)) == [destination, personal])
    }

    @Test func usesDirectMembershipBeforeAChildFolder() async throws {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        let model = SharingModel(core: core)
        let item = try #require(try await core.items().first)
        let work = try await model.createFolder(name: "Work", parent: nil)
        let billing = try await model.createFolder(name: "Billing", parent: work)
        _ = try await core.changeItemFolders([.add(id: item.id, to: billing)])
        _ = try await core.changeItemFolders([.add(id: item.id, to: work)])
        #expect(try await model.moveSource(id: item.id, within: work) == work)
    }

    private func wait(_ condition: () async throws -> Bool) async throws {
        for _ in 0..<100 {
            if try await condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        Issue.record("The sharing step did not finish.")
    }
}
