import UIKit
import XCTest

/// The vaults of `-ApassyPreviewVault -ApassyPreviewDecisions locked`: Personal is the home vault, and
/// Family is on this iPhone too, locked. Both have an item 100, "GitHub", in a folder "Acme".
enum PreviewVaultID {
    static let personal = "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c"
    static let family = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
    static let personalUsername = "octocat"
    static let familyUsername = "household@example.invalid"
    static let passphrase = "preview passphrase"
}

/// The pictures for a person to compare with the design. They are on in Xcode and in Xcode Cloud. Only a
/// routine run of `scripts/ci-ios-app.sh` (`APASSY_IOS_SCENES=0`) sets the condition that turns them
/// off. The checks of a test and the pictures that XCTest makes of a failure do not depend on it.
enum ReviewPictures {
    #if APASSY_NO_REVIEW_PICTURES
        static let areOn = false
    #else
        static let areOn = true
    #endif
}

/// What the suites share to find the R9 rows. A row of a list is one button whose label starts with
/// its name; its place, its type, and its marks follow.
@MainActor
extension XCUIApplication {
    /// The library as a new install shows it. The app keeps these options between launches, so a test
    /// that changes them must not change the next one. A later argument of the same name wins.
    static let libraryDefaults = [
        "-library.hidesFolders", "NO", "-library.expandsFolders", "NO", "-library.sort", "changed",
    ]

    /// The first button whose label has every one of `parts`.
    func button(containing parts: String...) -> XCUIElement {
        buttons.matching(Self.contains(parts)).firstMatch
    }

    /// The row of an item or a folder.
    func row(_ name: String) -> XCUIElement {
        buttons.matching(NSPredicate(format: "label BEGINSWITH %@", name)).firstMatch
    }

    /// Any element whose label has every one of `parts`.
    func anything(containing parts: String...) -> XCUIElement {
        descendants(matching: .any).matching(Self.contains(parts)).firstMatch
    }

    /// The identity of the item on the item screen: its name, then its vault and its type.
    func itemHeader(_ title: String) -> XCUIElement {
        descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", title)).firstMatch
    }

    /// A search field that the owner can use now. The field of a list stays hidden above its first
    /// row until a pull, and can be in the element tree all that time.
    var showsSearchField: Bool {
        (searchFields.allElementsBoundByIndex + librarySearchFields.allElementsBoundByIndex).contains { $0.isHittable }
    }

    /// The search field of the library, on the Vault tab after a pull and on the Search tab.
    var librarySearchField: XCUIElement { librarySearchFields.firstMatch }

    private var librarySearchFields: XCUIElementQuery {
        descendants(matching: .any).matching(identifier: "library.search.field")
    }

    /// A slow pull of a list by `distance` points, from the middle of the screen. A short one shows
    /// the search field; a long one refreshes.
    func pullDown(by distance: CGFloat) {
        let start = coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.4))
        start.press(
            forDuration: 0.05, thenDragTo: start.withOffset(CGVector(dx: 0, dy: distance)),
            withVelocity: .slow, thenHoldForDuration: 0.1)
    }

    /// Scroll down, then back up, until `element` can be tapped.
    func scroll(to element: XCUIElement, swipes: Int = 6) {
        // Return at once: each check asks the app several times, and takes up to a second on CI.
        for _ in 0..<swipes {
            if canTap(element) { return }
            swipeUp()
        }
        for _ in 0..<(2 * swipes) {
            if canTap(element) { return }
            swipeDown()
        }
    }

    /// `isHittable` fails the test, and does not return false, for an element without a point to tap:
    /// one outside the screen, or one that shows only its edge. So the middle must be on the screen first.
    func canTap(_ element: XCUIElement) -> Bool {
        guard element.exists else { return false }
        let place = element.frame
        return frame.contains(CGPoint(x: place.midX, y: place.midY)) && element.isHittable
    }

    /// Go down in steps shorter than half a screen, without a fling, until `element` can be tapped.
    /// A fling can jump over a row at the accessibility text sizes.
    func stepDown(to element: XCUIElement, steps: Int = 15) {
        let start = coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.70))
        let end = coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.28))
        for _ in 0..<steps {
            if canTap(element) { return }
            start.press(forDuration: 0.05, thenDragTo: end, withVelocity: .default, thenHoldForDuration: 0.1)
        }
    }

    // MARK: The vault picker

    func openVaultPicker() {
        let selector = buttons["vault.selector"]
        XCTAssertTrue(selector.waitForExistence(timeout: 15))
        selector.tap()
        XCTAssertTrue(navigationBars["Vaults"].waitForExistence(timeout: 5))
    }

    /// A control of the picker. Only up: a swipe down can close the sheet.
    func pickerButton(_ identifier: String) -> XCUIElement {
        let button = buttons[identifier]
        _ = button.waitForExistence(timeout: 5)
        for _ in 0..<4 {
            if button.exists && button.isHittable { break }
            swipeUp()
        }
        XCTAssertTrue(button.exists, identifier)
        return button
    }

    /// Type a passphrase in the picker's screen for one more vault.
    func typeVaultPassphrase(_ passphrase: String) {
        let field = secureTextFields["Passphrase"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText(passphrase + "\n")
    }

    /// Unlock Family beside Personal. The picker stays on the screen.
    func openFamilyVault() {
        openVaultPicker()
        pickerButton("vault.unlock.\(PreviewVaultID.family)").tap()
        typeVaultPassphrase(PreviewVaultID.passphrase)
        XCTAssertTrue(buttons["vault.lock.\(PreviewVaultID.family)"].waitForExistence(timeout: 10))
    }

    /// The plain username field of the item screen, one button that copies its value.
    func usernameField(_ username: String) -> XCUIElement {
        buttons.matching(NSPredicate(format: "label BEGINSWITH %@ AND label CONTAINS %@", "Username", username)).firstMatch
    }

    /// Change the look of the running app (`PreviewAppearance`) and wait for it. True when it shows.
    func setAppearance(dark: Bool) -> Bool {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName("com.wydrox.apassy.preview.\(dark ? "dark" : "light")" as CFString), nil, nil, true)
        return waitForAppearance(dark: dark)
    }

    /// Wait until the screen shows this appearance. It looks at a strip near the lower
    /// edge, which every screen and every sheet covers with its own surface.
    func waitForAppearance(dark: Bool, timeout: TimeInterval = 6) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            if let light = Self.brightness(of: screenshot()), dark ? light < 0.4 : light > 0.6 { return true }
            _ = otherElements["appearance.never"].waitForExistence(timeout: 0.3)
        } while Date() < deadline
        return false
    }

    /// The mean brightness of the strip, from 0 (black) to 1 (white).
    private static func brightness(of screenshot: XCUIScreenshot) -> Double? {
        guard let image = screenshot.image.cgImage else { return nil }
        let height = CGFloat(image.height)
        let strip = CGRect(x: 0, y: height * 0.96, width: CGFloat(image.width), height: height * 0.015)
        guard let part = image.cropping(to: strip),
            let context = CGContext(
                data: nil, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        else { return nil }
        context.interpolationQuality = .medium
        context.draw(part, in: CGRect(x: 0, y: 0, width: 1, height: 1))
        guard let pixel = context.data?.assumingMemoryBound(to: UInt8.self) else { return nil }
        return (Double(pixel[0]) + Double(pixel[1]) + Double(pixel[2])) / (3 * 255)
    }

    func goBack() {
        let back = navigationBars.buttons["BackButton"]
        if back.exists { back.tap() } else { navigationBars.buttons.firstMatch.tap() }
    }

    private static func contains(_ parts: [String]) -> NSPredicate {
        NSCompoundPredicate(andPredicateWithSubpredicates: parts.map { NSPredicate(format: "label CONTAINS %@", $0) })
    }
}

@MainActor
extension XCUIElement {
    /// Wait until a field has exactly this text. `typeText` can return before the app has handled the
    /// last keys. A key that the app loses still fails the test.
    func waitForValue(_ text: String, timeout: TimeInterval = 5) -> Bool {
        let hasText = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", text), object: self)
        return XCTWaiter().wait(for: [hasText], timeout: timeout) == .completed
    }
}

extension XCTestCase {
    /// A review picture: nothing in a routine CI run (`ReviewPictures`).
    @MainActor
    func keepScreenshot(_ app: XCUIApplication, _ name: String) {
        guard ReviewPictures.areOn else { return }
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}
