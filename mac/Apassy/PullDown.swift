import AppKit
import ApassyMacKit
import SwiftUI

struct PullDown: NSViewRepresentable {
    let project: String
    let scopes: [AnswerScope]
    let production: Bool
    let isEnabled: Bool
    let open: () -> Void
    let dismiss: () -> Void
    let select: (AnswerScope) -> Void

    final class Control: NSPopUpButton {
        var menuProject: String?
        var menuScopes: [AnswerScope] = []
        var menuProduction = false
    }

    final class Coordinator: NSObject, NSMenuDelegate {
        var open: () -> Void = {}
        var dismiss: () -> Void = {}
        var select: (AnswerScope) -> Void = { _ in }
        private var selected = false
        private var dismissed: Task<Void, Never>?

        func menuWillOpen(_ menu: NSMenu) {
            dismissed?.cancel()
            selected = false
            open()
        }

        func menuDidClose(_ menu: NSMenu) {
            guard !selected else { return }
            // The menu can dispatch the selected item's action after this delegate call.
            dismissed = Task { @MainActor [weak self] in
                guard !Task.isCancelled else { return }
                self?.dismiss()
            }
        }

        @objc func selectScope(_ item: NSMenuItem) {
            guard let value = item.representedObject as? String, let scope = AnswerScope(rawValue: value) else { return }
            selected = true
            dismissed?.cancel()
            select(scope)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> Control {
        let button = Control(frame: .zero, pullsDown: true)
        button.bezelStyle = .rounded
        button.font = .systemFont(ofSize: NSFont.systemFontSize)
        button.menu?.autoenablesItems = false
        button.menu?.delegate = context.coordinator
        button.setAccessibilityLabel("Allow in \(project)")
        button.toolTip = "Allow in \(project) (⌘↩)"
        return button
    }

    func updateNSView(_ button: Control, context: Context) {
        context.coordinator.open = open
        context.coordinator.dismiss = dismiss
        context.coordinator.select = select
        button.isEnabled = isEnabled
        guard button.menuProject != project || button.menuScopes != scopes
                || button.menuProduction != production else { return }
        button.menuProject = project
        button.menuScopes = scopes
        button.menuProduction = production
        let title = "Allow in \(project)"
        let width = (title as NSString).size(withAttributes: [.font: button.font as Any]).width
        button.removeAllItems()
        button.addItem(withTitle: width > 111 ? "Allow in Project" : title)
        let header = production
            ? "Changes by every agent in \(project). Apassy still checks each run."
            : "Every agent in \(project)"
        button.menu?.addItem(.sectionHeader(title: header))
        for scope in scopes {
            let item = NSMenuItem(title: scope.title, action: #selector(Coordinator.selectScope(_:)), keyEquivalent: "")
            item.target = context.coordinator
            item.representedObject = scope.rawValue
            button.menu?.addItem(item)
        }
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: Control, context: Context) -> CGSize? {
        // Only the label determines the button width. Menu items can be longer.
        let title = nsView.item(at: 0)?.title ?? "Allow in Project"
        let width = (title as NSString).size(withAttributes: [.font: nsView.font as Any]).width
        // The native bezel reserves space for the arrow and both text insets.
        return CGSize(width: ceil(width) + 44, height: 24)
    }
}

extension NSView {
    @MainActor
    func openProjectMenu() -> Bool {
        if let button = self as? PullDown.Control, button.isEnabled, !button.isHiddenOrHasHiddenAncestor {
            button.performClick(nil)
            return true
        }
        return subviews.contains { $0.openProjectMenu() }
    }
}

extension AnswerScope {
    var title: String {
        switch self {
        case .untilLock: "Until Apassy Locks"
        case .day: "For 24 Hours"
        case .always: "Always"
        }
    }
}
