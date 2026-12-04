import ApassyMacKit
import Foundation

@MainActor
final class ScreenLockObserver {
    private let continuation: AsyncStream<MenuPanelState>.Continuation
    private let sender: Task<Void, Never>
    private var tokens: [NSObjectProtocol] = []

    init(menu: MenuModel) {
        let (states, continuation) = AsyncStream<MenuPanelState>.makeStream()
        self.continuation = continuation
        sender = Task {
            // Send panel and screen events in order, even while the core is busy.
            for await state in states {
                await menu.reportPanelPresence(state)
            }
        }
        let center = DistributedNotificationCenter.default()
        for (name, state) in [
            ("com.apple.screenIsLocked", MenuPanelState.screenLocked),
            ("com.apple.screenIsUnlocked", .screenUnlocked),
        ] {
            tokens.append(center.addObserver(
                forName: Notification.Name(name), object: nil, queue: .main
            ) { _ in
                continuation.yield(state)
            })
        }
    }

    func send(_ state: MenuPanelState) {
        continuation.yield(state)
    }

    func stop() {
        let center = DistributedNotificationCenter.default()
        tokens.forEach { center.removeObserver($0) }
        tokens.removeAll()
        continuation.finish()
        sender.cancel()
    }
}
