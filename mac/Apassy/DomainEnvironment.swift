import AppKit
import ApassyMacKit
import SwiftUI

@MainActor
struct DomainContext {
    let core: MacCore
    let session: SessionModel
    let router: AppRouter
    let panelPresence: PanelPresenceEvents
}

@MainActor
protocol AppDomain {
    static func start(_ context: DomainContext)
    static func receive(_ event: CoreEvent) async
    static func stop()
}

extension AppDomain {
    static func start(_ context: DomainContext) {}
    static func receive(_ event: CoreEvent) async {}
    static func stop() {}
}

struct EmptyDomainModifier: ViewModifier {
    func body(content: Content) -> some View { content }
}

struct DomainEnvironment: ViewModifier {
    let context: DomainContext
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    func body(content: Content) -> some View {
        content
            .modifier(HistoryRoot.inject(context))
            .modifier(AgentsRoot.inject(context))
            .modifier(ItemActions.inject(context))
            .modifier(SettingsRoot.inject(context))
            .modifier(MenuBarRoot.inject(context))
            .modifier(SharingRoot.inject(context))
            .environment(context.router)
            .onAppear {
                let openWindow = openWindow
                let openSettings = openSettings
                context.router.present = { route in
                    switch route {
                    case .item, .history:
                        openWindow(id: "main")
                    case .settings:
                        guard SettingsRoot.isAvailable else { return }
                        openSettings()
                    }
                    NSApplication.shared.activate()
                }
            }
    }
}
