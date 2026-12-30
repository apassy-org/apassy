#if os(iOS) || os(watchOS)
import Foundation
import Synchronization
import WatchConnectivity

/// The messages of `WatchRequestsMessage` over WatchConnectivity, for the iPhone and the watch. Only
/// `sendMessage`: it goes from memory to memory, and the system queues and stores nothing.
public enum WatchSessionMessages {
    public static let send: WatchMessageSend = { (message) async throws(WatchMessageFailure) in
        try await exchange(message).get()
    }

    /// Whether the other device can take a message now. It waits a moment for the activation at the
    /// start of the app, so call it off the main thread.
    public static let isReachable: @Sendable () -> Bool = {
        guard WCSession.isSupported() else { return false }
        for _ in 0..<20 where WCSession.default.activationState != .activated { Thread.sleep(forTimeInterval: 0.1) }
        return WCSession.default.activationState == .activated && WCSession.default.isReachable
    }

    /// The text values of a message.
    public static func strings(_ message: [String: Any]) -> [String: String] {
        message.compactMapValues { $0 as? String }
    }

    private static func exchange(_ message: [String: String]) async -> Result<[String: String], WatchMessageFailure> {
        guard WCSession.isSupported(), WCSession.default.activationState == .activated else { return .failure(.notSent) }
        return await withCheckedContinuation { continuation in
            let once = Once(continuation)
            WCSession.default.sendMessage(
                message,
                replyHandler: { @Sendable reply in once.resume(.success(strings(reply))) },
                errorHandler: { @Sendable error in once.resume(.failure(notSent(error) ? .notSent : .unknown)) })
        }
    }

    private static func notSent(_ error: any Error) -> Bool {
        switch (error as? WCError)?.code {
        case .notReachable?, .sessionNotSupported?, .sessionNotActivated?, .sessionMissingDelegate?, .deviceNotPaired?,
            .payloadTooLarge?, .payloadUnsupportedTypes?, .invalidParameter?:
            true
        default: false
        }
    }

    /// Resumes once, whichever handler of WatchConnectivity comes.
    private final class Once: Sendable {
        typealias Answer = Result<[String: String], WatchMessageFailure>
        private let waiting: Mutex<CheckedContinuation<Answer, Never>?>

        init(_ continuation: CheckedContinuation<Answer, Never>) { waiting = Mutex(continuation) }

        func resume(_ answer: Answer) {
            let pending = waiting.withLock { value in
                defer { value = nil }
                return value
            }
            pending?.resume(returning: answer)
        }
    }
}
#endif
