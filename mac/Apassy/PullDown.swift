import AppKit
import ApassyMacKit
import SwiftUI

/// How long an answer counts: "Once", and a menu with the longer answers. A selection answers at
/// once, with an owner check for that answer.
struct PullDown: View {
    let durations: RequestDurations
    let isEnabled: Bool
    let open: () -> Void
    let dismiss: () -> Void
    let select: (RequestDurations.Entry) -> Void
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        MenuButton(durations: durations, isEnabled: isEnabled, open: open, dismiss: dismiss, select: select)
            .frame(height: R9.buttonHeight)
            .background(R9.raised, in: shape)
            .overlay { if contrast == .increased { shape.strokeBorder(R9.mut) } }
            .opacity(isEnabled ? 1 : 0.55)
    }

    /// A native pull-down button: its menu opens with the keyboard and says when it closes.
    struct MenuButton: NSViewRepresentable {
        let durations: RequestDurations
        let isEnabled: Bool
        let open: () -> Void
        let dismiss: () -> Void
        let select: (RequestDurations.Entry) -> Void

        final class Control: NSPopUpButton {
            var shown: RequestDurations?

            override class var cellClass: AnyClass? {
                get { Cell.self }
                set {}
            }
        }

        /// Without a border the label starts at the edge; here it has the margin of a button.
        final class Cell: NSPopUpButtonCell {
            static let margin: CGFloat = 10

            override func titleRect(forBounds rect: NSRect) -> NSRect {
                var title = super.titleRect(forBounds: rect)
                title.origin.x += Self.margin
                title.size.width -= Self.margin
                return title
            }
        }

        final class Coordinator: NSObject, NSMenuDelegate {
            var entries: [RequestDurations.Entry] = []
            var open: () -> Void = {}
            var dismiss: () -> Void = {}
            var select: (RequestDurations.Entry) -> Void = { _ in }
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

            @objc func selectEntry(_ item: NSMenuItem) {
                guard entries.indices.contains(item.tag) else { return }
                selected = true
                dismissed?.cancel()
                select(entries[item.tag])
            }
        }

        func makeCoordinator() -> Coordinator { Coordinator() }

        func makeNSView(context: Context) -> Control {
            let button = Control(frame: .zero, pullsDown: true)
            button.isBordered = false
            button.font = .systemFont(ofSize: 14, weight: .medium)
            button.menu?.autoenablesItems = false
            button.menu?.delegate = context.coordinator
            button.setAccessibilityLabel("How long: once")
            button.toolTip = "Allow for longer (⌘↩)"
            return button
        }

        func updateNSView(_ button: Control, context: Context) {
            context.coordinator.open = open
            context.coordinator.dismiss = dismiss
            context.coordinator.select = select
            button.isEnabled = isEnabled
            guard button.shown != durations else { return }
            button.shown = durations
            context.coordinator.entries = durations.entries
            button.removeAllItems()
            // The first item of a pull-down button is its label.
            button.addItem(withTitle: durations.entries.first?.title ?? "")
            for (index, entry) in durations.entries.enumerated() {
                if index == 1 {
                    button.menu?.addItem(durations.header.map { .sectionHeader(title: $0) } ?? .separator())
                }
                let item = NSMenuItem(
                    title: entry.title, action: #selector(Coordinator.selectEntry(_:)), keyEquivalent: ""
                )
                item.target = context.coordinator
                item.tag = index
                item.state = index == 0 ? .on : .off
                item.subtitle = entry.detail.isEmpty ? nil : entry.detail
                button.menu?.addItem(item)
            }
        }

        func sizeThatFits(_ proposal: ProposedViewSize, nsView: Control, context: Context) -> CGSize? {
            // Only the label determines the button width. Menu items can be longer.
            let title = nsView.item(at: 0)?.title ?? ""
            let width = (title as NSString).size(withAttributes: [.font: nsView.font as Any]).width
            return CGSize(width: ceil(width) + 38, height: R9.buttonHeight)
        }
    }
}

extension NSView {
    @MainActor
    func openDurationMenu() -> Bool {
        if let button = self as? PullDown.MenuButton.Control, button.isEnabled, !button.isHiddenOrHasHiddenAncestor {
            button.performClick(nil)
            return true
        }
        return subviews.contains { $0.openDurationMenu() }
    }
}
