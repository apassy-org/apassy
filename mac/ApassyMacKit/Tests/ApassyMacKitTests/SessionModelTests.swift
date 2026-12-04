import Testing
@testable import ApassyMacKit

@MainActor
@Test func createLockAndUnlock() async throws {
    let core = MacCore(transport: FakeTransport())
    let model = SessionModel(core: core)

    await model.load()
    #expect(model.session?.state == .noVault)
    #expect(model.vaults.isEmpty)
    #expect(model.touchIDAvailable)

    await model.create(name: "Personal", passphrase: "fixture passphrase", touchID: false)
    #expect(model.session?.state == .unlocked)
    #expect(model.items.isEmpty)
    #expect(model.vaults.first?.current == true)

    await model.lock()
    #expect(model.session?.state == .locked)

    await model.unlock(passphrase: "wrong")
    #expect(model.session?.state == .locked)
    #expect(model.error == .wrongPassphrase)

    await model.unlock(passphrase: "fixture passphrase")
    #expect(model.session?.state == .unlocked)
    #expect(model.error == nil)
}

@MainActor
@Test func searchAndSwitchVaults() async throws {
    let model = SessionModel(core: MacCore(transport: FakeTransport(state: .unlocked)))
    await model.load()
    #expect(model.items.count == 6)
    #expect(model.selectedItem?.name == "Stripe test")

    model.query = "GitHub"
    await model.search()
    #expect(model.items.map(\.name) == ["GitHub"])
    #expect(model.selectedItem?.name == "GitHub")

    model.kind = .sshKey
    await model.search()
    #expect(model.items.isEmpty)
    #expect(model.selection == nil)
    #expect(model.selectedItem == nil)

    let family = try #require(model.vaults.first { !$0.current })
    await model.open(path: family.path)
    #expect(model.session?.vault?.name == "Family")
    #expect(model.session?.state == .locked)
    #expect(model.query.isEmpty)
    #expect(model.kind == nil)

    await model.unlockTouchID()
    #expect(model.error == .needsPassphrase)
}

@MainActor
@Test func eventsRefreshSessionAndItems() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let model = SessionModel(core: core)
    await model.load()

    model.query = "Resend"
    await model.receiveEvent(#"{"topics":["items"]}"#)
    #expect(model.items.map(\.name) == ["Resend"])
    #expect(model.selectedItem?.name == "Resend")

    _ = try await core.lock()
    await model.receiveEvent(#"{"topics":["session","items"]}"#)
    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(model.selectedItem == nil)
    #expect(model.selection == nil)

    await model.unlockTouchID()
    #expect(model.session?.state == .unlocked)
    #expect(model.selectedItem?.name == "Resend")
}
