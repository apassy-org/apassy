import Foundation
import Testing
@testable import ApassyMacKit

struct AccessChangeTests {
    private let ola = AccessPerson(id: "ola", name: "Ola Nowak")
    private let jan = AccessPerson(id: "jan", name: "Jan Lis")
    private let ewa = AccessPerson(id: "ewa", name: "Ewa Park")

    @Test func namesEachPersonAndCountsEveryGrant() {
        let vault = AccessGrant(person: ola, role: .edit, source: .vault(name: "Studio"))
        let olaFolder = AccessGrant(person: ola, role: .read, source: .folder(uuid: "f1", name: "Atlas"))
        let janFolder = AccessGrant(person: jan, role: .read, source: .folder(uuid: "f1", name: "Atlas"))
        let ewaFolder = AccessGrant(person: ewa, role: .read, source: .folder(uuid: "f2", name: "Launch"))
        let changes = AccessChange.between([olaFolder, vault, janFolder], [vault, ewaFolder])
        #expect(changes.map(\.person.id) == ["jan", "ewa", "ola"])
        #expect(changes.map(\.effect) == [.loses, .gains, .keeps])
        #expect(changes[0].detail == "Via Atlas folder")
        #expect(changes[2].detail == "Via Studio vault")
    }

    @Test func showsAChangedRole() {
        let before = AccessGrant(person: ola, role: .edit, source: .item)
        let after = AccessGrant(person: ola, role: .read, source: .folder(uuid: "f1", name: "Atlas"))
        #expect(AccessChange.between([before], [after]).map(\.effect) == [.changes(from: .edit, to: .read)])
        #expect(!before.source.isInherited)
        #expect(after.source.isInherited)
    }

    @Test func keepsTwoPeopleWithOneNameApart() {
        let other = AccessPerson(id: "ola-2", name: "Ola Nowak")
        let grants = [ola, other].map { AccessGrant(person: $0, role: .edit, source: .vault(name: "Studio")) }
        #expect(AccessChange.between(grants, [grants[0]]).map(\.person.id) == ["ola-2", "ola"])
        #expect(ola.initials == "ON")
    }
}

@MainActor
struct MoveItemTests {
    private struct Fixture {
        let transport: FakeTransport
        let core: MacCore
        let sharing: SharingModel
        let item: Int64
        let billing: String
        let launch: String
        let research: String
    }

    private func fixture() async throws -> Fixture {
        let transport = FakeTransport(state: .unlocked)
        let core = MacCore(transport: transport)
        let sharing = SharingModel(core: core)
        let item = try #require(try await core.items().first).id
        let billing = try await sharing.createFolder(name: "Billing", parent: nil)
        let launch = try await sharing.createFolder(name: "Launch", parent: nil)
        let research = try await sharing.createFolder(name: "Research", parent: nil)
        _ = try await core.changeItemFolders([.add(id: item, to: billing)])
        _ = try await core.changeItemFolders([.add(id: item, to: launch)])
        return Fixture(
            transport: transport, core: core, sharing: sharing, item: item,
            billing: billing, launch: launch, research: research
        )
    }

    private func folders(_ fixture: Fixture) async throws -> Set<String> {
        Set(try await fixture.core.itemFolders(fixture.item).map(\.uuid))
    }

    @Test func changesOneMembershipAndKeepsTheOthers() async throws {
        let f = try await fixture()
        let model = MoveItemModel(sharing: f.sharing, item: f.item, source: f.billing)
        await model.load()
        #expect(model.source == f.billing)
        #expect(!model.canReview)
        model.destination = .folder(f.launch)
        #expect(!model.canReview, "The item is in this folder already.")
        model.destination = .folder(f.research)
        await model.review()
        #expect(model.step == .review)
        #expect(model.remaining == ["Launch"])
        #expect(await model.commit(undoManager: nil))
        #expect(try await folders(f) == [f.launch, f.research])
    }

    @Test func noFolderRemovesOnlyTheChosenMembership() async throws {
        let f = try await fixture()
        let model = MoveItemModel(sharing: f.sharing, item: f.item, source: f.billing)
        await model.load()
        model.destination = .noFolder
        await model.review()
        #expect(await model.commit(undoManager: nil))
        #expect(try await folders(f) == [f.launch])
    }

    @Test func severalFoldersWithoutASourceNeedAChoice() async throws {
        let f = try await fixture()
        let model = MoveItemModel(sharing: f.sharing, item: f.item)
        await model.load()
        #expect(model.needsSource)
        model.destination = .folder(f.research)
        #expect(!model.canReview)
        model.source = f.launch
        #expect(model.destination == nil)
        model.destination = .folder(f.research)
        await model.review()
        #expect(await model.commit(undoManager: nil))
        #expect(try await folders(f) == [f.billing, f.research])
    }

    @Test func anItemWithoutAFolderKeepsAFolderThatArrivesMeanwhile() async throws {
        let f = try await fixture()
        _ = try await f.core.changeItemFolders([.move(id: f.item, from: nil, to: nil)])
        let model = MoveItemModel(sharing: f.sharing, item: f.item)
        await model.load()
        #expect(model.source == nil)
        model.destination = .folder(f.research)
        await model.review()
        _ = try await f.core.changeItemFolders([.add(id: f.item, to: f.launch)])
        #expect(await model.commit(undoManager: nil) == false)
        #expect(model.step == .choose)
        #expect(model.error != nil)
        #expect(try await folders(f) == [f.launch])
    }

    @Test func showsTheRealPeopleAndAsksAgainWhenTheyChange() async throws {
        let f = try await fixture()
        await f.transport.register(op: "people") { fake, _ in try fake.success(people(["Ola"])) }
        let model = MoveItemModel(sharing: f.sharing, item: f.item, source: f.billing)
        await model.load()
        model.destination = .folder(f.research)
        await model.review()
        #expect(model.preview?.changes.map(\.person.name) == ["Ola"])
        #expect(model.preview?.changes.map(\.effect) == [.keeps])

        await f.transport.register(op: "people") { fake, _ in try fake.success(people(["Ola", "Jan"])) }
        #expect(await model.commit(undoManager: nil) == false)
        #expect(model.step == .review)
        #expect(model.preview?.changes.count == 2)
        #expect(try await folders(f) == [f.billing, f.launch])
        #expect(await model.commit(undoManager: nil))
    }

    @Test func doesNotMoveWhenItCannotReadWhoHasAccess() async throws {
        let f = try await fixture()
        await f.transport.register(op: "people") { fake, _ in try fake.failure("internal", "Synthetic failure") }
        let model = MoveItemModel(sharing: f.sharing, item: f.item, source: f.billing)
        await model.load()
        model.destination = .noFolder
        await model.review()
        #expect(model.step == .choose)
        #expect(model.error == "Synthetic failure")
    }

    @Test func aDragWithoutASourceDoesNotEmptySeveralFolders() async throws {
        let f = try await fixture()
        await f.sharing.moveItems([f.item], from: nil, to: f.research, undoManager: nil)
        #expect(f.sharing.error != nil)
        #expect(try await folders(f) == [f.billing, f.launch])
    }
}

@MainActor
struct AccessSummaryTests {
    private func summary(
        _ people: VaultPeople, _ change: (FakeTransport) async -> Void = { _ in }
    ) async throws -> String {
        let transport = FakeTransport(state: .unlocked)
        await transport.register(op: "people") { fake, _ in try fake.success(people) }
        await change(transport)
        let core = MacCore(transport: transport)
        let sharing = SharingModel(core: core)
        await sharing.reloadPeople()
        await sharing.inspect(try #require(try await core.items().first).id)
        return sharing.accessSummary
    }

    @Test func saysNotSharedOnlyWithCompleteLists() async throws {
        #expect(try await summary(people([])) == "Not shared")
        #expect(try await summary(people(["Ola", "Jan"])) == "2 people")
        // Connect was not asked yet: only the account file is known.
        #expect(try await summary(people([], checkedAt: nil)) == "No links · People not checked")
        #expect(try await summary(people(["Ola"], checkedAt: nil)) == "1 person")
        let failed: (FakeTransport) async -> Void = { transport in
            await transport.register(op: "links") { fake, _ in try fake.failure("internal", "Synthetic failure") }
        }
        #expect(try await summary(people([]), failed) == "No other people · Links not checked")
        #expect(try await summary(people(["Ola"]), failed) == "1 person · Links not checked")
        #expect(try await summary(people([], checkedAt: nil), failed) == "Not checked")
    }
}

private func people(_ names: [String], checkedAt: UInt64? = 1) -> VaultPeople {
    VaultPeople(
        account: .open, scope: .own, checkedAt: checkedAt, refreshing: false, error: nil,
        people: names.map {
            VaultPerson(accountID: $0, name: "", hint: $0, you: false, role: .member, state: .joined, canStop: true)
        },
        invite: [], offers: [], step: nil
    )
}

@Test func readsAPeopleStepWithoutItsCode() throws {
    let json = #"""
    {"account":"open","scope":"own","checked_at":null,"refreshing":true,"error":null,
     "people":[{"account_id":"a1","name":"Ola's MacBook","hint":"Ola Nowak","you":false,"role":"member",
                "state":"later_state","can_stop":true}],
     "invite":null,"offers":[{"team_id":"t1","owner":"a2","owner_name":"Jan","vault_name":null}],
     "step":{"attempt":3,"action":"share","person":"Ola Nowak","state":"words","expires_at":9,
             "words":["one","two","three","four","five","six"],"device":"MacBook","code":null,"message":null}}
    """#
    let people = try JSONDecoder().decode(VaultPeople.self, from: Data(json.utf8))
    #expect(people.people.first?.state == .unknown)
    #expect(people.people.first?.displayName == "Ola Nowak")
    #expect(people.step?.runs == true)
    #expect(people.step?.words?.count == 6)
    #expect(people.offers.first?.vaultName == nil)
}
