import Testing
@testable import ApassyMacKit

@Test func scaffoldSettingsHideUnimplementedSections() {
    #expect(SettingsSection.allCases.filter(\.isAvailable) == [
        .general, .security, .approvals, .devices, .vault, .updates,
    ])
    for section: SettingsSection in [.tools, .connect] {
        let target = SettingsSection(routerValue: section.rawValue)
        #expect(target == section)
        #expect(target.availableOrSecurity == .security)
    }
}
