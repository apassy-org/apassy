import Foundation

public enum PanelPresence: Sendable, Equatable {
    case shown
    case hidden
    case later
}

@MainActor
public final class PanelPresenceEvents {
    private var subscribers: [UUID: AsyncStream<PanelPresence>.Continuation] = [:]

    public init() {}

    isolated deinit {
        for subscriber in subscribers.values { subscriber.finish() }
    }

    public func subscribe() -> AsyncStream<PanelPresence> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<PanelPresence>.makeStream()
        continuation.onTermination = { [weak self] _ in
            Task { @MainActor in
                self?.subscribers.removeValue(forKey: id)
            }
        }
        subscribers[id] = continuation
        return stream
    }

    public func post(_ event: PanelPresence) {
        for subscriber in subscribers.values { subscriber.yield(event) }
    }
}
