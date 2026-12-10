import AppKit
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

/// The size of the mark in its SVG file. `swift test` of Xcode 26 does not compile the asset
/// catalog, so the test above can see the fallback symbol instead of the mark.
@MainActor
@Test func menuBarMarkScalesALargeImage() {
    let large = NSImage(size: NSSize(width: 458, height: 412))
    let image = MenuBarMark.iconSized(large)
    #expect(image.isTemplate)
    #expect(image.size.height == DS.icon)
    #expect(abs(image.size.width - DS.icon * 458 / 412) < 0.01)
    #expect(large.size.height == 412)
}
