import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
private struct Fixture {
    let transport = FakeTransport(state: .unlocked)
    let core: MacCore
    let session: SessionModel
    let router = AppRouter()

    init() async {
        core = MacCore(transport: transport)
        session = SessionModel(core: core)
        await session.load()
        router.currentScope = { [weak session = self.session] in session?.vaultScope }
    }

    func unlock() async {
        await session.unlock(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase))
    }

    /// The scope of a result, as "Open in Apassy" sends it.
    func searchScope() async throws -> VaultScope {
        let quick = QuickAccessModel(core: core)
        quick.open()
        await quick.searchTask?.value
        #expect(quick.activeResult != nil)
        return try #require(quick.scope)
    }
}

@MainActor
@Test func aSnapshotOpensOnlyInTheUnlockThatItCameFrom() async throws {
    let fixture = await Fixture()
    let scope = try await fixture.searchScope()
    #expect(await fixture.session.isCurrent(scope))

    await fixture.session.lock()
    #expect(await !fixture.session.isCurrent(scope))
    await fixture.unlock()
    #expect(await !fixture.session.isCurrent(scope))

    let next = try await fixture.searchScope()
    #expect(await fixture.session.isCurrent(next))
    await fixture.session.open(path: "/fake/Family.apassy")
    #expect(await !fixture.session.isCurrent(next))
    await fixture.unlock()
    #expect(fixture.session.session?.state == .unlocked)
    #expect(await !fixture.session.isCurrent(next))
}

@MainActor
@Test func aLockThatTheModelDoesNotKnowYetRefusesTheScope() async throws {
    let fixture = await Fixture()
    let scope = try await fixture.searchScope()
    // No event reader runs, so the model still shows the vault as unlocked.
    await fixture.transport.simulateAutoLock()
    #expect(fixture.session.session?.state == .unlocked)
    #expect(await !fixture.session.isCurrent(scope))
}

@MainActor
@Test func aVaultWithTheSameNameIsAnotherVault() async throws {
    let fixture = await Fixture()
    let menu = MenuModel(core: fixture.core)
    await menu.show()
    #expect(menu.snapshot(for: fixture.session.session)?.today.isEmpty == false)

    let other = Session(
        state: .unlocked, vault: .init(name: "Personal", path: "/other/Personal.apassy"), touchIDUnlock: false
    )
    #expect(menu.snapshot(for: other) == nil)
    #expect(menu.snapshot(for: nil) == nil)
    let scope = try #require(menu.snapshot?.scope)
    #expect(await !fixture.session.isCurrent(VaultScope(path: "/other/Personal.apassy", unlockID: scope.unlockID)))
}

@MainActor
@Test func aPendingRouteKeepsItsVault() async throws {
    let fixture = await Fixture()
    let router = fixture.router
    let scope = try await fixture.searchScope()
    router.openItem(12, in: scope)
    let first = try #require(router.request)
    #expect(first.scope == scope && router.route == .item(12))

    // The same number from another list is another request. The first one cannot clear it.
    router.openItem(12)
    let second = try #require(router.request)
    #expect(second != first)
    #expect(second.scope == VaultScope(path: "/fake/Personal.apassy", unlockID: nil))
    router.didHandle(first)
    #expect(router.request == second)
    router.didHandle(.item(12))
    #expect(router.request == nil)

    await fixture.session.lock()
    router.openHistory("entry=812")
    #expect(router.request?.scope == nil)
    #expect(router.request?.route.namesRecord == true)
    router.openHistory()
    #expect(router.request?.route.namesRecord == false)
}
