import Testing
@testable import ApassyMacKit

/// `MenuBarExtra` ignores `frame()` on its label: an image larger than the menu bar covers it.
@MainActor
@Test func menuBarMarkHasTheSizeOfAnIcon() {
    let image = MenuBarMark.image
    #expect(image.isTemplate)
    #expect(image.size.height == DS.icon)
    #expect(image.size.width > 0 && image.size.width <= 1.5 * DS.icon)
}
