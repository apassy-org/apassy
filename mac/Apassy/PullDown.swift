import AppKit
import ApassyMacKit
import SwiftUI

struct PullDown: NSViewRepresentable {
    let project: String
    let scopes: [AnswerScope]
    let production: Bool
    let open: () -> Void
    let select: (AnswerScope) -> Void

    final class Control: NSPopUpButton {
        var openMenu: (() -> Void)?
        var menuProject: String?
        var menuScopes: [AnswerScope] = []
        var menuProduction = false

        override func mouseDown(with event: NSEvent) {
            if isEnabled { openMenu?() }
            super.mouseDown(with: event)
        }

        override func performClick(_ sender: Any?) {
            if isEnabled { openMenu?() }
            super.performClick(sender)
        }
    }

    final class Coordinator: NSObject {
        var select: (AnswerScope) -> Void

        init(select: @escaping (AnswerScope) -> Void) { self.select = select }

        @objc func selectScope(_ item: NSMenuItem) {
            guard let value = item.representedObject as? String, let scope = AnswerScope(rawValue: value) else { return }
            select(scope)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(select: select) }

    func makeNSView(context: Context) -> Control {
        let button = Control(frame: .zero, pullsDown: true)
        button.bezelStyle = .rounded
        button.font = .systemFont(ofSize: NSFont.systemFontSize)
        button.menu?.autoenablesItems = false
        button.setAccessibilityLabel("Allow in \(project)")
        button.toolTip = "Allow in \(project) (⌘↩)"
        return button
    }

    func updateNSView(_ button: Control, context: Context) {
        button.openMenu = open
        context.coordinator.select = select
        guard button.menuProject != project || button.menuScopes != scopes
                || button.menuProduction != production else { return }
        button.menuProject = project
        button.menuScopes = scopes
        button.menuProduction = production
        let title = "Allow in \(project)"
        let width = (title as NSString).size(withAttributes: [.font: button.font as Any]).width
        button.removeAllItems()
        button.addItem(withTitle: width > 111 ? "Allow in Project" : title)
        let header = "Every agent in \(project)"
        button.menu?.addItem(.sectionHeader(title: header))
        if production {
            let note = NSMenuItem(title: "Apassy still checks each run.", action: nil, keyEquivalent: "")
            note.isEnabled = false
            button.menu?.addItem(note)
        }
        for scope in scopes {
            let item = NSMenuItem(title: scope.title, action: #selector(Coordinator.selectScope(_:)), keyEquivalent: "")
            item.target = context.coordinator
            item.representedObject = scope.rawValue
            button.menu?.addItem(item)
        }
        button.isEnabled = !scopes.isEmpty
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: Control, context: Context) -> CGSize? {
        // Only the label determines the button width. Menu items can be longer.
        let title = nsView.item(at: 0)?.title ?? "Allow in Project"
        let width = (title as NSString).size(withAttributes: [.font: nsView.font as Any]).width
        return CGSize(width: ceil(width) + 32, height: 24)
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
