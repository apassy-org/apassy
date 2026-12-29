import AppKit
import ApassyMacKit
import SwiftUI

@MainActor
final class RequestPanelController: NSObject, NSWindowDelegate {
    static let windowID = NSUserInterfaceItemIdentifier("apassy.request-panel")

    private final class Panel: NSPanel {
        override var canBecomeKey: Bool { true }
        override var canBecomeMain: Bool { false }
    }

    private final class HostingView: NSHostingView<RequestPanelView> {
        // A click gives the panel keyboard control without bringing the main window forward.
        override var needsPanelToBecomeKey: Bool { true }
    }

    private struct Presentation: Equatable {
        let id: UInt64
        let view: String
        let locked: Bool

        init(_ question: Question) {
            id = question.id
            view = question.view
            locked = question.waitingForUnlock
        }
    }

    private let model: QuestionsModel
    private let presence: PanelPresenceEvents?
    private let panel: Panel
    private let host: HostingView
    private var presentation: Presentation?
    private var entryAnimation: UUID?
    private var screen: NSScreen?
    private var preferredSize = CGSize(width: DS.panel, height: 160)
    private var keyMonitor: Any?
    private var isRunning = false
    private var touchFocus = RequestPanelTouchFocus()
    private var focusedForTouchOnly = false

    init(
        model: QuestionsModel, session: SessionModel, simulatedTouchID: Bool,
        presence: PanelPresenceEvents? = nil
    ) {
        self.model = model
        self.presence = presence
        panel = Panel(
            contentRect: CGRect(x: 0, y: 0, width: DS.panel, height: 160),
            styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false
        )
        host = HostingView(rootView: RequestPanelView(
            model: model, vaultName: { session.session?.vault?.name ?? "Personal" }, simulatedTouchID: simulatedTouchID
        ))
        super.init()

        panel.identifier = Self.windowID
        panel.isFloatingPanel = true
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.delegate = self
        host.sizingOptions = []
        host.rootView.resize = { [weak self] size in self?.resize(size) }
        panel.contentView = host
    }

    func start() {
        isRunning = true
        CardsRoot.panel = self
        observe()
        observeTouch()
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown]) { [weak self] event in
            let handled = MainActor.assumeIsolated { self?.keyEvent(event) == true }
            return handled ? nil : event
        }
    }

    func stop() {
        isRunning = false
        entryAnimation = nil
        touchFocus.reset()
        focusedForTouchOnly = false
        if let keyMonitor { NSEvent.removeMonitor(keyMonitor) }
        keyMonitor = nil
        panel.orderOut(nil)
        presence?.post(.hidden)
    }

    func summon(id: UInt64?) async {
        await model.summon(id: id)
        if let question = model.question {
            update(question)
            // Summon is an explicit keyboard or menu action.
            focusedForTouchOnly = false
            panel.makeKey()
        }
    }

    func reloadCards() async {
        await model.load()
    }

    func summon(activation: RequestActivation) async -> Bool {
        guard await model.summon(activation: activation), let question = model.question else { return false }
        update(question)
        focusedForTouchOnly = false
        panel.makeKey()
        return true
    }

    func windowDidResignKey(_ notification: Notification) {
        focusedForTouchOnly = false
    }

    func windowWillClose(_ notification: Notification) {
        presentation = nil
        entryAnimation = nil
        Task {
            await model.panelClosed()
            if model.question == nil { presence?.post(.hidden) }
        }
    }

    private func observe() {
        guard isRunning else { return }
        let question = withObservationTracking {
            model.question
        } onChange: { [weak self] in
            Task { @MainActor in self?.observe() }
        }
        update(question)
    }

    private func observeTouch() {
        guard isRunning else { return }
        withObservationTracking {
            _ = model.tray.automaticTouch
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeTouch() }
        }
        focusAutomaticTouch()
    }

    /// Ordering the panel front leaves embedded Touch ID waiting for a click. Make the visible
    /// panel key once per automatic check without bringing the main window forward.
    private func focusAutomaticTouch() {
        let visible = panel.isVisible && panel.alphaValue == 1 && entryAnimation == nil
        guard isRunning, touchFocus.shouldFocus(
            model.tray.automaticTouch, shown: presentation?.id, current: model.question?.id,
            visible: visible, isKey: panel.isKeyWindow
        ) else { return }
        focusedForTouchOnly = true
        panel.makeKey()
    }

    private func update(_ question: Question?) {
        guard let question else {
            guard presentation != nil else { return }
            presentation = nil
            entryAnimation = nil
            NSAnimationContext.runAnimationGroup { context in
                context.duration = 0.2
                panel.animator().alphaValue = 0
            } completionHandler: { [weak self] in
                MainActor.assumeIsolated {
                    guard let self, self.presentation == nil else { return }
                    self.panel.orderOut(nil)
                    self.presence?.post(.hidden)
                }
            }
            return
        }

        let next = Presentation(question)
        guard next != presentation else { return }
        let enters = presentation == nil
        let announce = question.id != presentation?.id
        presentation = next
        if enters {
            let animation = UUID()
            entryAnimation = animation
            screen = NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main
            let frame = frame(for: preferredSize)
            let reduceMotion = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
            panel.setFrame(frame.offsetBy(dx: 0, dy: reduceMotion ? 0 : 8), display: false)
            panel.alphaValue = 0
            panel.orderFrontRegardless()
            presence?.post(.shown)
            NSAnimationContext.runAnimationGroup { context in
                context.duration = 0.2
                panel.animator().setFrame(frame, display: true)
                panel.animator().alphaValue = 1
            } completionHandler: { [weak self] in
                MainActor.assumeIsolated {
                    guard let self, self.entryAnimation == animation else { return }
                    self.entryAnimation = nil
                    self.resize(self.preferredSize)
                    self.startVisibleQuestion()
                }
            }
        } else if entryAnimation == nil {
            startVisibleQuestion()
        }
        if announce {
            NSAccessibility.post(element: panel, notification: .announcementRequested, userInfo: [
                .announcement: question.panelTitle, .priority: NSAccessibilityPriorityLevel.high.rawValue
            ])
        }
    }

    private func startVisibleQuestion() {
        guard isRunning, panel.isVisible, panel.alphaValue == 1,
              let question = model.question, Presentation(question) == presentation else { return }
        focusAutomaticTouch()
        Task { await model.panelDidShow(for: question) }
    }

    private func frame(for size: CGSize) -> CGRect {
        guard let screen else { return CGRect(origin: panel.frame.origin, size: size) }
        let origin = RequestPanelPosition.origin(
            panel: size, pointer: NSEvent.mouseLocation,
            screens: [.init(frame: screen.frame, menuBarBottom: screen.visibleFrame.maxY)],
            fallback: .init(frame: screen.frame, menuBarBottom: screen.visibleFrame.maxY)
        )
        return CGRect(origin: origin, size: size)
    }

    private func resize(_ size: CGSize) {
        guard size.width > 0, size.height > 0 else { return }
        preferredSize = size
        guard presentation != nil, panel.frame.size != size else { return }
        panel.setFrame(frame(for: size), display: true)
    }

    private func submitAnswer(_ answer: QuestionAnswer, for question: Question) {
        Task { await model.answer(answer, for: question) }
    }

    private func keyEvent(_ event: NSEvent) -> Bool {
        guard event.window === panel, let question = model.question else { return false }
        if event.type == .leftMouseDown {
            focusedForTouchOnly = false
            return false
        }
        let modifiers = event.modifierFlags.intersection([.command, .shift, .control, .option])
        // A held shortcut must not answer the next request or reach its default button.
        if event.isARepeat {
            if event.keyCode == 36 || event.keyCode == 76 || event.keyCode == 53 { return true }
            if event.keyCode == 51, modifiers == .command, !(panel.firstResponder is NSText) { return true }
        }
        // A shortcut typed in the previous app must not answer or dismiss a request.
        // A click, keyboard navigation or an explicit summon gives the owner the shortcuts.
        if event.keyCode == 48, modifiers.isEmpty || modifiers == .shift { focusedForTouchOnly = false }
        if event.keyCode == 53, modifiers.isEmpty { // Escape
            if focusedForTouchOnly, model.tray.state == .answers { return true }
            switch model.tray.state {
            case .answers, .locked, .touch, .passphrase, .unlockPassphrase:
                Task { await model.escape(for: question) }
            default: return false
            }
            return true
        }
        guard model.tray.state == .answers, !model.isSending, question.kind != .unknown else { return false }
        if event.keyCode == 51, modifiers == .command { // Delete
            if focusedForTouchOnly { return true }
            if question.card?.readOnly == true { return false }
            if question.kind == .credential, panel.firstResponder is NSText { return false }
            submitAnswer(.deny, for: question)
            return true
        }
        if event.keyCode == 36 || event.keyCode == 76 { // Return or keypad Enter
            if focusedForTouchOnly, modifiers.isEmpty || modifiers == .command { return true }
            // A card without durations has no menu, and its Return belongs to the focused control.
            if modifiers == .command, question.kind == .run || question.kind == .card {
                return host.openDurationMenu()
            }
            if question.kind == .card { return false }
            if modifiers.isEmpty {
                // Return belongs to Allow Once, which the tray hides while the automatic Touch ID
                // waits. A Return then would only start Touch ID again.
                if question.allowsReturn, model.tray.automaticTouch == nil { submitAnswer(.once, for: question) }
                return true
            }
        }
        return false
    }
}
