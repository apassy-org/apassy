import AppKit
import ApassyMacKit

/// Tells the core whether the main window or Settings is on screen. Panels (Quick Access, the
/// request panel, the menu bar window) do not count. A hidden app, a minimized or covered window
/// and a closed window count as not visible.
@MainActor
final class OwnerWindowVisibility {
    private let signal: WindowVisibilitySignal
    private var observers: [any NSObjectProtocol] = []

    init(core: MacCore) {
        signal = WindowVisibilitySignal(core: core)
    }

    func start() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        for name in [NSWindow.didChangeOcclusionStateNotification, NSWindow.willCloseNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                let closing = note.name == NSWindow.willCloseNotification
                    ? (note.object as AnyObject?).map { ObjectIdentifier($0) } : nil
                MainActor.assumeIsolated { self?.update(closing: closing) }
            })
        }
        update(closing: nil)
    }

    func stop() {
        for observer in observers { NotificationCenter.default.removeObserver(observer) }
        observers = []
    }

    private func update(closing: ObjectIdentifier?) {
        let visible = NSApp.windows.contains { window in
            ObjectIdentifier(window) != closing && !(window is NSPanel) && window.styleMask.contains(.titled)
                && window.isVisible && window.occlusionState.contains(.visible)
        }
        signal.update(visible)
    }
}
