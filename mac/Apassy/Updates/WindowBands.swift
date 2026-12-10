import AppKit
import SwiftUI

/// Shows the main window bands in a titlebar accessory under the toolbar.
///
/// A band above the split view in SwiftUI makes each new split view fade its first row under a
/// toolbar edge that it no longer touches (macOS 26): at unlock and at each route change. The
/// accessory makes the bands part of the titlebar, so the columns keep their own top edge.
/// The hosted bands get no environment from the window: the caller gives them their models.
struct WindowBands<Bands: View>: NSViewRepresentable {
    let bands: Bands

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView {
        let anchor = Anchor()
        anchor.coordinator = context.coordinator
        return anchor
    }

    func updateNSView(_ view: NSView, context: Context) {
        context.coordinator.show(bands)
        context.coordinator.attach(to: view.window)
    }

    static func dismantleNSView(_ view: NSView, coordinator: Coordinator) {
        coordinator.detach()
    }

    /// Attaches the accessory when SwiftUI puts the anchor in a window.
    final class Anchor: NSView {
        weak var coordinator: Coordinator?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            coordinator?.attach(to: window)
        }

        /// The anchor lies behind the columns and takes no clicks.
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    /// The window builds its key-view loop from AppKit views. The titlebar holds this host apart from the
    /// columns, so it joins the loop itself when Full Keyboard Access makes its buttons focusable.
    final class BandsHost: NSHostingView<AnyView> {
        override var canBecomeKeyView: Bool { NSApp.isFullKeyboardAccessEnabled && !isHiddenOrHasHiddenAncestor }
        override var acceptsFirstResponder: Bool { canBecomeKeyView || super.acceptsFirstResponder }
    }

    @MainActor
    final class Coordinator {
        private let accessory = NSTitlebarAccessoryViewController()
        private let host = BandsHost(rootView: AnyView(EmptyView()))
        private weak var window: NSWindow?
        private var height: CGFloat = 0

        init() {
            host.sizingOptions = []
            host.frame = NSRect(x: 0, y: 0, width: 600, height: 0)
            accessory.layoutAttribute = .bottom
            accessory.view = host
            accessory.isHidden = true
        }

        func show(_ bands: Bands) {
            host.rootView = AnyView(
                bands
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .top)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { [weak self] in
                        self?.resize($0)
                    }
            )
        }

        func attach(to window: NSWindow?) {
            guard let window, window !== self.window else { return }
            detach()
            window.addTitlebarAccessoryViewController(accessory)
            self.window = window
            window.recalculateKeyViewLoop()
        }

        func detach() {
            guard window != nil else { return }
            if let index = window?.titlebarAccessoryViewControllers.firstIndex(of: accessory) {
                window?.removeTitlebarAccessoryViewController(at: index)
            }
            window = nil
        }

        private func resize(_ value: CGFloat) {
            let value = value.rounded(.up)
            guard value != height else { return }
            height = value
            accessory.isHidden = value < 1
            window?.recalculateKeyViewLoop()
            var frame = host.frame
            frame.size.height = max(value, 0)
            host.frame = frame
            accessory.fullScreenMinHeight = frame.size.height
        }
    }
}
