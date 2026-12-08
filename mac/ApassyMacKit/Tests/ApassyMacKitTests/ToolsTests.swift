import Testing
@testable import ApassyMacKit

@MainActor
@Test func fakeToolsInstallLinksAndChangeBrowserConnection() async throws {
    let fake = FakeTransport(state: .unlocked)
    let model = ToolsModel(core: MacCore(transport: fake))
    await model.show()
    await model.loadAutoFill()
    let snapshot = try #require(model.snapshot)
    #expect(snapshot.cli.canInstall)
    #expect(model.autofill?.state == .off)
    #expect(model.activity?.cliSessions == 2)

    await model.installLinks()
    #expect(model.snapshot?.cli.installed == true)
    #expect(model.snapshot?.cli.canInstall == false)

    await model.setConnected(true, browser: "helium")
    #expect(model.snapshot?.browsers.first?.state == .connected)
    #expect(model.activity?.lastRequestSeconds == 90)
    await model.setConnected(false, browser: "helium")
    #expect(model.snapshot?.browsers.first?.state == .notConnected)
    await model.endSessions()
    #expect(model.activity?.cliSessions == 0)
    model.hide()
}

@MainActor
@Test func fakeToolsShowsConflictsAndRefusesReplacement() async {
    let fake = FakeTransport(state: .unlocked)
    await fake.configureToolsPreview(.conflict)
    let model = ToolsModel(core: MacCore(transport: fake))
    await model.show()
    #expect(model.snapshot?.cli.conflict == "/fake/.local/bin/apassy")
    await model.installLinks()
    #expect(model.failure?.code == "conflict")
    await model.setConnected(true, browser: "helium")
    #expect(model.failure?.code == "conflict")
    #expect(model.snapshot?.browsers.first?.state == .conflict)
    model.hide()
}

@MainActor
@Test func fakeToolsTrustRequiresASettingsCheckAndRemoveDoesNot() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let settings = SettingsModel(core: core)
    let tools = ToolsModel(core: core)
    await settings.show()
    await tools.show()
    let profile = try #require(tools.activity?.untrusted)
    let trust = Task { await settings.trustBrowser(profile) }
    defer { trust.cancel() }
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while settings.ownerCheck == nil, ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(5))
    }
    let check = try #require(settings.ownerCheck)
    #expect(check.title == "Trust a browser profile")
    #expect(tools.snapshot?.profiles.isEmpty == true)
    await settings.finishTouch(check.checkID, outcome: .passed)
    await trust.value
    await tools.load()
    #expect(tools.snapshot?.profiles == [profile])
    await tools.remove(profile)
    #expect(tools.snapshot?.profiles.isEmpty == true)
    #expect(settings.ownerCheck == nil)
    tools.hide()
    await settings.hide()
    settings.stop()
}
