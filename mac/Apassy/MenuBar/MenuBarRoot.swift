import AppKit
import ApassyMacKit
import Carbon
import SwiftUI

struct MenuBarRoot: View, AppDomain {
    private static var menu: MenuModel?
    private static var quickAccess: QuickAccessController?
    private static var quickHotKey: GlobalHotKey?
    private static var midnightObserver: NSObjectProtocol?
    private static var screen: ScreenLockObserver?
    private static var panelReader: Task<Void, Never>?

    static func start(_ context: DomainContext) {
        let model = MenuModel(core: context.core)
        menu = model
        context.router.currentScope = { [weak session = context.session] in session?.vaultScope }
        let quick = QuickAccessController(session: context.session, core: context.core, router: context.router) {
            MenuMainWindow.open?()
        }
        quickAccess = quick
        quick.start()
        quickHotKey = GlobalHotKey(keyCode: UInt32(kVK_Space), modifiers: UInt32(cmdKey | shiftKey), id: 2) {
            [weak quick] in quick?.toggle()
        }
        midnightObserver = NotificationCenter.default.addObserver(
            forName: .NSCalendarDayChanged, object: nil, queue: .main
        ) { [weak model] _ in
            Task { @MainActor in await model?.load() }
        }
        let observer = ScreenLockObserver(menu: model)
        screen = observer
        observer.send(.hidden)
        let events = context.panelPresence.subscribe()
        panelReader = Task {
            for await event in events {
                observer.send(MenuPanelState(event))
            }
        }
    }

    static func receive(_ event: CoreEvent) async {
        await quickAccess?.receive(event)
        menu?.receive(event)
    }

    static func stop() {
        quickHotKey?.stop()
        quickHotKey = nil
        quickAccess?.stop()
        quickAccess = nil
        MenuMainWindow.open = nil
        panelReader?.cancel()
        panelReader = nil
        screen?.stop()
        screen = nil
        if let midnightObserver { NotificationCenter.default.removeObserver(midnightObserver) }
        midnightObserver = nil
        menu?.hide()
        menu = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        MenuMainWindow()
    }

    let session: SessionModel
    let questions: QuestionsModel
    let summon: (UInt64?) -> Void
    @Environment(\.openWindow) private var openWindow
    @Environment(AppRouter.self) private var router: AppRouter?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        if let menu = Self.menu {
            window(menu)
        } else {
            EmptyView()
        }
    }

    private func window(_ menu: MenuModel) -> some View {
        MenuWindowView(
            session: session, questions: questions, menu: menu,
            openMain: openMainWindow, openSettings: showSettings, settingsAvailable: SettingsRoot.isAvailable,
            summon: summonQuestion, openDecision: { openDecision($0, in: $1) },
            showQuickAccess: showQuickAccess, quickAccessShortcut: Self.quickHotKey == nil ? nil : "⌘⇧Space",
            quit: { requestQuit() }
        )
        .task { await menu.show() }
        .onDisappear { menu.hide() }
    }

    private func summonQuestion(_ id: UInt64) {
        dismiss()
        summon(id)
    }

    private func openMainWindow() {
        dismiss()
        openWindow(id: "main")
        NSApplication.shared.activate()
    }

    private func showQuickAccess() {
        dismiss()
        Task { Self.quickAccess?.show() }
    }

    private func openDecision(_ id: UInt64, in scope: VaultScope) {
        dismiss()
        router?.openHistory("entry=\(id)", in: scope)
    }

    private func showSettings() {
        dismiss()
        router?.openSettings(section: "")
    }
}

private struct MenuMainWindow: ViewModifier {
    static var open: (() -> Void)?
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content.onAppear {
            let openWindow = openWindow
            Self.open = {
                openWindow(id: "main")
                NSApplication.shared.activate()
            }
        }
    }
}
