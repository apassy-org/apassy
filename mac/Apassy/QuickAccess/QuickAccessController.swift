import AppKit
import ApassyMacKit
import Carbon
import SwiftUI

@MainActor
final class QuickAccessController: NSObject, NSWindowDelegate {
    private final class Panel: NSPanel {
        override var canBecomeKey: Bool { true }
        override var canBecomeMain: Bool { false }
    }

    private let model: QuickAccessModel
    private let session: SessionModel
    private let panel: Panel
    private let router: AppRouter
    private var keyMonitor: Any?
    private var screen: NSScreen?
    private var previousApplication: NSRunningApplication?

    init(session: SessionModel, core: MacCore, router: AppRouter, openMain: @escaping () -> Void) {
        self.router = router
        self.session = session
        model = QuickAccessModel(core: core)
        panel = Panel(
            contentRect: CGRect(x: 0, y: 0, width: DS.quickAccess, height: 128),
            styleMask: [.borderless], backing: .buffered, defer: false
        )
        super.init()
        panel.title = "Quick Access"
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        panel.hidesOnDeactivate = true
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.delegate = self
        let host = NSHostingView(rootView: QuickAccessView(
            model: model, session: session,
            close: { [weak self] in self?.close(restoreFocus: true) },
            openMain: { [weak self] in
                self?.close()
                openMain()
            },
            openItem: { [weak self] in self?.openItem() },
            resize: { [weak self] height in self?.resize(height) }
        ))
        host.sizingOptions = []
        panel.contentView = host
    }

    func start() {
        model.start()
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let handled = MainActor.assumeIsolated { self?.keyEvent(event) == true }
            return handled ? nil : event
        }
    }

    func stop() {
        close()
        model.stop()
        if let keyMonitor { NSEvent.removeMonitor(keyMonitor) }
        keyMonitor = nil
    }

    func receive(_ event: CoreEvent) async {
        await model.receive(event)
    }

    func toggle() {
        if model.isOpen { close(restoreFocus: true) } else { show() }
    }

    func show() {
        guard !model.isOpen, !session.isLocking else { return }
        let frontmost = NSWorkspace.shared.frontmostApplication
        previousApplication = frontmost?.processIdentifier == ProcessInfo.processInfo.processIdentifier
            ? nil : frontmost
        screen = NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main
        resize(panel.frame.height)
        model.open()
        NSApplication.shared.activate()
        panel.makeKeyAndOrderFront(nil)
    }

    func windowDidResignKey(_ notification: Notification) { close() }

    private func keyEvent(_ event: NSEvent) -> Bool {
        guard event.window === panel, model.isOpen, !session.isLocking else { return false }
        let modifiers = event.modifierFlags.intersection([.command, .shift, .control, .option])
        if Int(event.keyCode) == kVK_Escape, modifiers.isEmpty {
            close(restoreFocus: true)
            return true
        }
        guard modifiers == .command, !model.isCopying, let result = model.activeResult else { return false }
        switch Int(event.keyCode) {
        case kVK_ANSI_C where result.kind == .login && result.username != nil:
            Task { await model.copyUsername(write: { Self.writeUsername($0) }) }
            return true
        case kVK_ANSI_O:
            openItem()
            return true
        default:
            return false
        }
    }

    private func openItem() {
        // The scope and the result come from one search, so a switch cannot pair them wrongly.
        guard !model.isCopying, let result = model.activeResult, let scope = model.scope,
              let id = UInt64(exactly: result.id) else { return }
        close()
        router.openItem(id, in: scope)
    }

    static func writeUsername(_ username: String) -> Bool {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        return pasteboard.setString(username, forType: .string)
    }

    private func close(restoreFocus: Bool = false) {
        guard model.isOpen else { return }
        let previous = previousApplication
        previousApplication = nil
        model.close()
        panel.orderOut(nil)
        if restoreFocus { previous?.activate() }
    }

    private func resize(_ height: CGFloat) {
        guard let bounds = screen?.visibleFrame, height > 0 else { return }
        let width = DS.quickAccess
        let frame = CGRect(x: bounds.midX - width / 2, y: bounds.midY - height / 2, width: width, height: height)
        if panel.frame != frame { panel.setFrame(frame, display: true) }
    }
}
