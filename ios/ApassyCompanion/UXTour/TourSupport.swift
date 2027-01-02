import UIKit
import XCTest
import notify

/// The UX tour: it walks the real app in the Simulator as an owner does, with synthetic data only, and
/// keeps evidence of every screen: the picture, the elements that VoiceOver gets, the taps so far, and
/// the issues of Apple's accessibility audit. It judges nothing. A step that the app does not allow is
/// recorded as blocked, and the tour goes on, so a missing screen never looks like a covered one.
///
/// `scripts/ux-tour.sh` builds and runs it. It is not a part of the app or of the release tests.
@MainActor
final class Tour {
    struct Element: Encodable {
        let type: String
        let label: String
        let value: String
        let id: String
        let x, y, w, h: Int
        let enabled: Bool
    }

    struct Step: Encodable {
        let id: String
        let flow: String
        let job: String
        let title: String
        let state: String
        let appearance: String
        let textSize: String
        /// Taps, and fields typed into, since the launch of this flow.
        let taps: Int
        let typed: Int
        let path: [String]
        let seconds: Double
        let blocked: String?
        let elements: [Element]
        let auditIssues: [String]?
    }

    enum TextSize: String {
        case standard = "L"
        case largest = "AX5"
        var arguments: [String] {
            self == .standard
                ? [] : ["-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"]
        }
    }

    static let vault = ["-ApassyPreviewVault", "-ApassyPreviewUnlocked"]
    static let lockedVault = ["-ApassyPreviewVault"]
    static let noVault = ["-ApassyPreviewEmpty"]
    static let design = vault + ["-ApassyPreviewScenes", "design"]
    static let demo = ["-ApassyDemo", "YES"]

    let app = XCUIApplication()
    private unowned let test: XCTestCase
    private let flow: String
    private let job: String
    private let textSize: TextSize
    private var dark = false
    private var taps = 0
    private var typed = 0
    private var path: [String] = []
    private var started = Date()

    /// - Parameters:
    ///   - flow: the flow ID of the inventory, such as `V03`.
    ///   - job: the job to be done that this flow serves, such as `J2`.
    init(_ test: XCTestCase, flow: String, job: String, _ arguments: [String], textSize: TextSize = .standard) {
        self.test = test
        self.flow = flow
        self.job = job
        self.textSize = textSize
        test.continueAfterFailure = true
        app.launchArguments =
            arguments + XCUIApplication.libraryDefaults + textSize.arguments
            + ["-AppleLanguages", "(en)", "-AppleLocale", "en_GB"]
        app.launch()
        _ = app.wait(for: .runningForeground, timeout: 30)
        started = Date()
    }

    // MARK: Steps of the owner

    /// Tap as the owner does. False, and a note in the log, when the element does not come or cannot be
    /// tapped. Scrolling to it counts as no tap, but it is noted in the path.
    @discardableResult
    func tap(_ element: XCUIElement, _ name: String, wait: TimeInterval = 6, scrolls: Bool = true) -> Bool {
        guard element.waitForExistence(timeout: wait) || scrolls else { return miss(name) }
        if !isClear(element), scrolls {
            scroll(to: element)
            path.append("scroll")
        }
        guard element.exists, app.canTap(element) else { return miss(name) }
        element.tap()
        taps += 1
        path.append(name)
        settle()
        return true
    }

    /// The first button whose label is, or starts with, `name`.
    @discardableResult
    func tap(_ name: String, wait: TimeInterval = 6, scrolls: Bool = true) -> Bool {
        let exact = app.buttons[name].firstMatch
        return tap(exact.waitForExistence(timeout: wait) ? exact : app.row(name), name, wait: 1, scrolls: scrolls)
    }

    /// Type into a field. The field gets one tap for the focus, unless it has the keyboard already.
    @discardableResult
    func type(_ text: String, into field: XCUIElement, _ name: String) -> Bool {
        let focused = field.waitForExistence(timeout: 6) && field.value(forKey: "hasKeyboardFocus") as? Bool == true
        guard focused || tap(field, name) else { return false }
        field.typeText(text)
        typed += 1
        settle(0.3)
        return true
    }

    /// Close the offer of iOS to save a strong password in its Passwords app. The sheet belongs to
    /// another process, so its close button has no element here: it stands above the field and hides it.
    func closeStrongPasswordOffer(over field: XCUIElement) {
        settle(1)
        guard !app.keyboards.firstMatch.exists, !app.canTap(field) else { return }
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.908, dy: 0.580)).tap()
        gesture("Close “Use Strong Password?”")
    }

    /// A tap at a point of an element that takes no tap in its middle.
    func tap(_ element: XCUIElement, at x: CGFloat, _ name: String) {
        element.coordinate(withNormalizedOffset: CGVector(dx: x, dy: 0.5)).tap()
        gesture(name)
    }

    /// The button on top, where a sheet and the page below it have the same one.
    func top(_ id: String) -> XCUIElement {
        let all = app.buttons.matching(identifier: id)
        return all.allElementsBoundByIndex.last(where: { app.canTap($0) }) ?? all.firstMatch
    }

    /// A long press, a swipe, or a pull that a suite made itself: it costs the owner as much as a tap.
    func gesture(_ name: String) {
        taps += 1
        path.append(name)
        settle()
    }

    func back() {
        // A sheet over a pushed page: both have a back button, and only the one on top takes a tap.
        let buttons = app.navigationBars.buttons.matching(identifier: "BackButton").allElementsBoundByIndex
        if let back = buttons.last(where: { app.canTap($0) }) { back.tap() } else { app.goBack() }
        taps += 1
        path.append("Back")
        settle()
    }

    /// Whether a tap reaches the element. A row under the glass of the tab bar counts as hittable, but
    /// the bar takes its tap.
    private func isClear(_ element: XCUIElement) -> Bool {
        guard app.canTap(element) else { return false }
        let bar = app.tabBars.firstMatch
        guard bar.exists, element.frame.midY >= bar.frame.minY else { return true }
        return !bar.isHittable || bar.buttons[element.label].exists
    }

    /// Go down in short steps until the element can be tapped. Above an open keyboard only: a drag on the
    /// keyboard would type.
    private func scroll(to element: XCUIElement) {
        let keyboard = app.keyboards.firstMatch.exists
        let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: keyboard ? 0.48 : 0.70))
        let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: keyboard ? 0.22 : 0.28))
        for _ in 0..<(keyboard ? 10 : 6) {
            if isClear(element) { return }
            start.press(forDuration: 0.05, thenDragTo: end, withVelocity: .default, thenHoldForDuration: 0.1)
        }
    }

    /// Wait for something without a check. False when it does not come.
    @discardableResult
    func wait(_ element: XCUIElement, _ timeout: TimeInterval = 10) -> Bool {
        element.waitForExistence(timeout: timeout)
    }

    /// Let a transition end. The accessibility tree changes before the picture does.
    func settle(_ seconds: TimeInterval = 0.8) {
        _ = app.otherElements["tour.never"].waitForExistence(timeout: seconds)
    }

    // MARK: Face ID of the Simulator

    /// Set up Face ID on the Simulator, or remove it. Post `faceIDMatches` while the prompt shows.
    static func faceID(enrolled: Bool) {
        let name = "com.apple.BiometricKit.enrollmentChanged"
        var token: Int32 = 0
        guard notify_register_check(name, &token) == NOTIFY_STATUS_OK else { return }
        notify_set_state(token, enrolled ? 1 : 0)
        notify_post(name)
        notify_cancel(token)
    }

    func faceIDMatches(_ matches: Bool = true) {
        settle(1)
        notify_post("com.apple.BiometricKit_Sim.pearl.\(matches ? "match" : "nomatch")")
        path.append(matches ? "Face ID" : "Face ID fails")
        settle(1.5)
    }

    // MARK: Evidence

    /// Keep this screen as evidence `id` (stable between iterations).
    /// - Parameters:
    ///   - state: `normal`, `empty`, `loading`, `offline`, `error`, `locked`, `success`, `confirm`.
    ///   - both: also in the dark appearance.
    ///   - audit: also run Apple's accessibility audit here (several seconds).
    func capture(_ id: String, _ title: String, state: String = "normal", both: Bool = false, audit: Bool = false) {
        keep(id, title, state, audit: audit)
        if both {
            if setAppearance(dark: true) { keep(id, title, state, audit: false) }
            _ = setAppearance(dark: false)
        }
    }

    /// The whole of a long screen: `id`, then `id-2`, `id-3`, … after each step down, until it ends.
    func captureAll(_ id: String, _ title: String, state: String = "normal", both: Bool = false, audit: Bool = false, pages: Int = 5) {
        capture(id, title, state: state, both: both, audit: audit)
        var before = app.screenshot().pngRepresentation
        for page in 2...max(2, pages) {
            let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.78))
            let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.22))
            start.press(forDuration: 0.05, thenDragTo: end, withVelocity: .default, thenHoldForDuration: 0.2)
            settle()
            let now = app.screenshot().pngRepresentation
            if now == before { return }
            before = now
            keep("\(id)-\(page)", title, state, audit: false)
        }
    }

    /// A screen or a state that the tour cannot reach, with the reason as it is.
    func blocked(_ id: String, _ title: String, _ reason: String) {
        write(step(id, title, "blocked", blocked: reason, elements: [], issues: nil), id)
    }

    private func miss(_ name: String) -> Bool {
        path.append("MISSED \(name)")
        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "missed-\(flow)-\(path.count)"
        shot.lifetime = .keepAlways
        test.add(shot)
        return false
    }

    private func setAppearance(dark: Bool) -> Bool {
        guard app.setAppearance(dark: dark) else { return false }
        self.dark = dark
        settle(0.5)
        return true
    }

    private func keep(_ id: String, _ title: String, _ state: String, audit: Bool) {
        let name = "\(id)~\(dark ? "dark" : "light")~\(textSize.rawValue)"
        let picture = XCTAttachment(data: app.screenshot().pngRepresentation, uniformTypeIdentifier: "public.png")
        picture.name = name
        picture.lifetime = .keepAlways
        test.add(picture)
        var elements: [Element] = []
        if let root = try? app.snapshot() { collect(root, in: app.frame, &elements) }
        var issues: [String]?
        if audit {
            var found: [String] = []
            do {
                try app.performAccessibilityAudit { issue in
                    let place = issue.element.map { "\($0.elementType.rawValue) “\($0.label.prefix(80))”" } ?? "-"
                    found.append("\(issue.compactDescription) | \(place)")
                    return true
                }
            } catch { found.append("audit failed: \(error.localizedDescription)") }
            issues = found
        }
        write(step(id, title, state, blocked: nil, elements: elements, issues: issues), name)
    }

    private func step(
        _ id: String, _ title: String, _ state: String, blocked: String?, elements: [Element], issues: [String]?
    ) -> Step {
        Step(
            id: id, flow: flow, job: job, title: title, state: state, appearance: dark ? "dark" : "light",
            textSize: textSize.rawValue, taps: taps, typed: typed, path: path,
            seconds: Date().timeIntervalSince(started), blocked: blocked, elements: elements, auditIssues: issues)
    }

    private func write(_ step: Step, _ name: String) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(step) else { return XCTFail("No evidence for \(name)") }
        let file = XCTAttachment(data: data, uniformTypeIdentifier: "public.json")
        file.name = "\(name)~step"
        file.lifetime = .keepAlways
        test.add(file)
    }

    /// The elements with a label, a value, or an identifier that are on the screen. No keyboard.
    private func collect(_ node: any XCUIElementSnapshot, in screen: CGRect, _ found: inout [Element]) {
        if node.elementType == .keyboard || node.elementType == .statusBar { return }
        let value = node.value.map { "\($0)" } ?? ""
        if node.frame.intersects(screen), !(node.label.isEmpty && value.isEmpty && node.identifier.isEmpty) {
            found.append(
                Element(
                    type: Self.name(node.elementType), label: node.label, value: value, id: node.identifier,
                    x: Int(node.frame.minX), y: Int(node.frame.minY), w: Int(node.frame.width),
                    h: Int(node.frame.height), enabled: node.isEnabled))
        }
        for child in node.children { collect(child, in: screen, &found) }
    }

    private static func name(_ type: XCUIElement.ElementType) -> String {
        switch type {
        case .button: "button"
        case .staticText: "text"
        case .image: "image"
        case .switch: "switch"
        case .textField: "textField"
        case .secureTextField: "secureField"
        case .searchField: "searchField"
        case .navigationBar: "navigationBar"
        case .tabBar: "tabBar"
        case .link: "link"
        case .cell: "cell"
        case .alert: "alert"
        case .sheet: "sheet"
        case .picker: "picker"
        case .menuItem: "menuItem"
        case .textView: "textView"
        default: "other\(type.rawValue)"
        }
    }
}
