import Testing
@testable import ApassyMacKit

@Test func settingsShowEveryImplementedSection() {
    #expect(SettingsSection.allCases.filter(\.isAvailable) == [
        .general, .security, .approvals, .devices, .vault, .updates, .tools, .connect,
    ])
    let target = SettingsSection(routerValue: SettingsSection.connect.rawValue)
    #expect(target == .connect)
    #expect(target.availableOrSecurity == .connect)
}

@Test func accountSectionKeepsTheConnectSearchWords() {
    let section = SettingsSection.connect
    #expect(section.title == "Account")
    #expect(section.icon == "user-round")
    for query in ["account", "Account", "connect", "plan", "sync"] {
        #expect(section.matches(query))
    }
    #expect(!section.matches("passphrase"))
}
