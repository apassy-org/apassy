import Foundation
import Synchronization

final class OwnerCheckBroadcast: Sendable {
    private struct State {
        var subscribers: [UUID: AsyncStream<String>.Continuation] = [:]
        var reader: Task<Void, Never>?
        var finished = false
    }

    private let state = Mutex(State())
    private let source: AsyncStream<String>

    init(source: AsyncStream<String>) {
        self.source = source
    }

    deinit {
        state.withLock { $0.reader }?.cancel()
        finish()
    }

    func subscribe() -> AsyncStream<String> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<String>.makeStream()
        continuation.onTermination = { [weak self] _ in
            self?.state.withLock { state in
                _ = state.subscribers.removeValue(forKey: id)
            }
        }
        let subscribed = state.withLock { state in
            guard !state.finished else { return false }
            state.subscribers[id] = continuation
            if state.reader == nil {
                state.reader = Task { [weak self, source] in
                    for await event in source {
                        self?.publish(event)
                    }
                    self?.finish()
                }
            }
            return true
        }
        if !subscribed { continuation.finish() }
        return stream
    }

    private func publish(_ event: String) {
        let subscribers = state.withLock { Array($0.subscribers.values) }
        for subscriber in subscribers { subscriber.yield(event) }
    }

    private func finish() {
        let subscribers = state.withLock { state in
            state.finished = true
            let subscribers = Array(state.subscribers.values)
            state.subscribers.removeAll()
            return subscribers
        }
        for subscriber in subscribers { subscriber.finish() }
    }
}
