import AppKit
import ApassyMacKit
import SwiftUI

struct CardsRoot: AppDomain {
    static weak var panel: RequestPanelController?
    private static var context: DomainContext?
    private static var activeObserver: NSObjectProtocol?
    private static let reload = CoreEventReload()

    static func start(_ context: DomainContext) {
        Self.context = context
        let core = context.core
        activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { _ in
            Task { try? await core.notificationAppActivated() }
        }
    }

    static func receive(_ event: CoreEvent) async {
        guard let context, event.topics.contains("cards") || event.topics.contains("questions") else { return }
        reload.schedule(event) { event in
            if event.topics.contains("cards") { await panel?.reloadCards() }
            if event.topics.contains("questions") {
                while !Task.isCancelled, let route = try? await context.core.pollNotificationActivation() {
                    await navigate(route, router: context.router)
                }
            }
        }
    }

    static func stop() {
        reload.cancel()
        if let activeObserver { NotificationCenter.default.removeObserver(activeObserver) }
        activeObserver = nil
        context = nil
        panel = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }

    private static func navigate(_ activation: RequestActivation, router: AppRouter) async {
        switch activation.kind {
        case .run, .credential, .remote:
            if await panel?.summon(activation: activation) != true { router.showMain() }
        case .history, .historyActivity:
            router.openHistory(activation.historyFilter)
        case .updates:
            router.openSettings(section: "updates")
        case .unlock, .requests:
            router.showMain()
        }
    }
}
