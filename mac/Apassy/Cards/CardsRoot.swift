import AppKit
import ApassyMacKit
import SwiftUI

struct CardsRoot: AppDomain {
    static weak var panel: RequestPanelController?
    private static var context: DomainContext?
    private static var activeObserver: NSObjectProtocol?
    private static var reload: Task<Void, Never>?
    private static var readCards = false
    private static var readActivation = false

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
        readCards = readCards || event.topics.contains("cards")
        readActivation = readActivation || event.topics.contains("questions")
        guard reload == nil, readCards || readActivation, let context else { return }
        reload = Task {
            defer { reload = nil }
            while !Task.isCancelled, readCards || readActivation {
                let cards = readCards
                let activation = readActivation
                readCards = false
                readActivation = false
                if cards { await panel?.reloadCards() }
                if activation {
                    while !Task.isCancelled, let route = try? await context.core.pollNotificationActivation() {
                        await navigate(route, router: context.router)
                    }
                }
            }
        }
    }

    static func stop() {
        reload?.cancel()
        if let activeObserver { NotificationCenter.default.removeObserver(activeObserver) }
        activeObserver = nil
        context = nil
        panel = nil
        readCards = false
        readActivation = false
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }

    private static func navigate(_ activation: RequestActivation, router: AppRouter) async {
        switch activation.kind {
        case .run, .credential, .remote:
            if await panel?.summon(activation: activation) != true { router.showMain() }
        case .history:
            router.openHistory(activation.id.map { "entry=\($0)" })
        case .updates:
            router.openSettings(section: "updates")
        case .unlock, .requests:
            router.showMain()
        }
    }
}
