import AppKit
import ApassyMacKit
import Observation

/// Samples work that can still be active while the vault is locked.
@MainActor
final class UpdateActivity {
    private let session: SessionModel
    private var panelOpen = false
    var holdInput = false
    private var editedWindows: Set<Int> = []
    private var lastSession: Session?
    private var stopped = false
    private var monitor: Any?
    private var panelTask: Task<Void, Never>?
    private var pollTask: Task<Void, Never>?
    private var textTask: Task<Void, Never>?

    init(context: DomainContext) {
        session = context.session
        watchSession()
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
    }

    func watch(_ updates: UpdatesModel) {
        pollTask = Task { [weak self, weak updates] in
            await updates?.load()
            while !Task.isCancelled {
                if let self, let updates {
                    updates.refreshRestartBlock()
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
        stopped = true
        panelTask?.cancel()
        textTask?.cancel()
        pollTask?.cancel()
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        holdInput = false
    }

    private func noteEdit() {
        refreshEdits()
        guard session.session?.state == .locked,
              let window = NSApp.keyWindow,
              let editor = window.firstResponder as? NSTextView, editor.isFieldEditor,
              !(editor.delegate is NSSecureTextField) else { return }
        // Keep a conservative flag after focus moves. No text leaves the field.
        // The passphrase field is not an edit. It blocks only while it has focus and text.
        editedWindows.insert(window.windowNumber)
    }

    /// The focused passphrase field has text. Only the length is read, never the text.
    private func passphraseTyped(in windows: [NSWindow]) -> Bool {
        windows.contains { window in
            guard window.isVisible, let editor = window.firstResponder as? NSTextView,
                  editor.isFieldEditor, editor.delegate is NSSecureTextField else { return false }
            return (editor.textStorage?.length ?? 0) > 0
        }
    }

    private func watchSession() {
        guard !stopped else { return }
        withObservationTracking {
            refreshEdits()
        } onChange: { [weak self] in
            Task { @MainActor in self?.watchSession() }
        }
    }

    private func refreshEdits() {
        let current = session.session
        if current?.state != lastSession?.state || current?.vault != lastSession?.vault {
            editedWindows.removeAll()
        }
        lastSession = current
        // A closed sheet can stay in the window list. A hidden or minimized window keeps its typed text.
        editedWindows = EditedWindow.kept(editedWindows, windows: NSApp.windows.map { window in
            EditedWindow(
                number: window.windowNumber, visible: window.isVisible,
                minimized: window.isMiniaturized || window.sheetParent?.isMiniaturized == true
            )
        }, appHidden: NSApp.isHidden)
    }

    func restartBlock() -> String? {
        refreshEdits()
        let windows = NSApp.windows
        return RestartBlockers(
            sheet: NSApp.modalWindow != nil || windows.contains(where: { $0.attachedSheet != nil }),
            request: panelOpen,
            edit: !editedWindows.isEmpty || windows.contains(where: { $0.isVisible && $0.isDocumentEdited }),
            passphrase: passphraseTyped(in: windows)
        ).reason
    }

    private func sampleBusy() -> Bool? {
        guard let state = session.session?.state, state != .unknown else { return nil }
        let hasSheetOrPanel = NSApp.windows.contains { window in
            window.isVisible && (window.isSheet || window is NSPanel)
        }
        return state != .locked || session.isWorking || restartBlock() != nil || hasSheetOrPanel
    }
}
