import AppKit
import ApassyMacKit
import SwiftUI

struct MenuBarRoot: View, AppDomain {
    private static var menu: MenuModel?
    private static var midnightObserver: NSObjectProtocol?
    private static var screen: ScreenLockObserver?
    private static var panelReader: Task<Void, Never>?

    static func start(_ context: DomainContext) {
        let model = MenuModel(core: context.core)
        menu = model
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
        await menu?.receive(event)
    }

    static func stop() {
        panelReader?.cancel()
        panelReader = nil
        screen?.stop()
        screen = nil
        if let midnightObserver { NotificationCenter.default.removeObserver(midnightObserver) }
        midnightObserver = nil
        menu = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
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
            summon: summonQuestion, quit: { NSApplication.shared.terminate(nil) }
        )
        .task { await menu.load() }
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

    private func showSettings() {
        dismiss()
        router?.openSettings(section: "")
    }
}
