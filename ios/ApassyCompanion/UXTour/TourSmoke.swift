import XCTest

/// Proves that the tour itself works: pictures, elements, the audit, the dark look, and Face ID.
@MainActor
final class TourSmoke: XCTestCase {
    func testVault() {
        let t = Tour(self, flow: "Z01", job: "J2", Tour.vault)
        t.wait(t.app.buttons["vault.selector"], 30)
        t.captureAll("Z01-01-library", "Library", both: true, audit: true)
        t.tap("Settings")
        t.capture("Z01-02-settings", "Settings", both: true)
    }

    func testDemoFaceID() {
        Tour.faceID(enrolled: true)
        let t = Tour(self, flow: "Z02", job: "J5", Tour.demo + ["-ApassyOpen", "access:demo-81"])
        t.settle(6)
        t.capture("Z02-01-access", "Access request of the demo")
        if t.tap(t.app.button(containing: "Allow once"), "Allow once") { t.faceIDMatches() }
        t.capture("Z02-02-allowed", "After Allow once", state: "success")
        Tour.faceID(enrolled: false)
    }
}
