import Testing
@testable import ApassyMacKit

@Test func scaffoldSettingsHideUnimplementedSections() {
    #expect(SettingsSection.allCases.filter(\.isAvailable) == [
        .general, .security, .approvals, .devices, .vault, .updates, .tools,
    ])
    for section: SettingsSection in [.connect] {
        let target = SettingsSection(routerValue: section.rawValue)
        #expect(target == section)
        #expect(target.availableOrSecurity == .security)
    }
}
