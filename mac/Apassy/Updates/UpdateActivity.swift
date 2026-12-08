import AppKit
import ApassyMacKit

/// Samples work that can still be active while the vault is locked.
@MainActor
final class UpdateActivity {
    private let session: SessionModel
    private var panelOpen = false
    private var holdInput = false
    private var editedWindows: Set<Int> = []
    private var monitor: Any?
    private var panelTask: Task<Void, Never>?
    private var pollTask: Task<Void, Never>?
    private var textTask: Task<Void, Never>?

    init(context: DomainContext, updates: UpdatesModel) {
        session = context.session
        let presence = context.panelPresence.subscribe()
        panelTask = Task { [weak self] in
            for await event in presence {
                self?.panelOpen = event == .shown
            }
        }
        textTask = Task { [weak self] in
            for await _ in NotificationCenter.default.notifications(named: NSControl.textDidChangeNotification)
                .map({ _ in true }) {
                self?.noteEdit()
            }
        }
        monitor = NSEvent.addLocalMonitorForEvents(matching: [
            .keyDown, .keyUp, .leftMouseDown, .leftMouseUp,
            .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp,
        ]) { [weak self] event in
            let movesInput = [.keyDown, .rightMouseDown].contains(event.type)
            let quits = event.type == .keyDown && event.modifierFlags.contains(.command)
                && event.charactersIgnoringModifiers == "q"
            let discard = MainActor.assumeIsolated {
                // An explicit Quit shares the same installer.
                if self?.holdInput == true { return !quits }
                if movesInput { self?.noteEdit() }
                return false
            }
            return discard ? nil : event
        }
        pollTask = Task { [weak self, weak updates] in
            await updates?.load()
            while !Task.isCancelled {
                if let self, let updates {
                    await updates.considerAutomaticRestart(
                        sampleBusy: { self.sampleBusy() },
                        holdInput: { self.holdInput = $0 }
                    )
                }
                do { try await Task.sleep(for: .seconds(1)) }
                catch { return }
            }
        }
    }

    func stop() {
        panelTask?.cancel()
        textTask?.cancel()
        pollTask?.cancel()
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        holdInput = false
    }

    private func noteEdit() {
        guard session.session?.state == .locked,
              let window = NSApp.keyWindow,
              let editor = window.firstResponder as? NSTextView, editor.isFieldEditor else { return }
        // Keep a conservative flag after focus moves. No text leaves the field.
        editedWindows.insert(window.windowNumber)
    }

    private func sampleBusy() -> Bool? {
        let windows = NSApp.windows
        editedWindows.formIntersection(windows.map(\.windowNumber))
        if session.session?.state == .unlocked { editedWindows.removeAll() }
        guard let state = session.session?.state, state != .unknown else { return nil }
        let hasSheetOrPanel = windows.contains { window in
            window.attachedSheet != nil || (window.isVisible && (window.isSheet || window is NSPanel))
        }
        return state != .locked || session.isWorking || panelOpen || !editedWindows.isEmpty
            || NSApp.modalWindow != nil || hasSheetOrPanel
    }
}
