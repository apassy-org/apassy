import ApassyVaultKit
import Foundation
import Synchronization
import WatchConnectivity

/// The delegate of the WatchConnectivity session of the iPhone (`AppleWatchLink`). WatchConnectivity
/// calls it on a queue of its own, so it only reports the state.
final class WatchSessionDelegate: NSObject, WCSessionDelegate, Sendable {
    /// The state of the session, read on the queue of WatchConnectivity.
    struct State: Sendable {
        let activated: Bool
        let paired: Bool
        let installed: Bool
        let reachable: Bool
        /// The connection that Apassy on the watch reported last (its application context).
        let report: WatchConnectionReport?
        /// Which watch it is, from the same context.
        let identity: WatchIdentity

        init(_ session: WCSession, context: [String: Any]? = nil) {
            activated = session.activationState == .activated
            paired = activated && session.isPaired
            installed = activated && session.isWatchAppInstalled
            reachable = activated && session.isReachable
            let context = installed ? context ?? session.receivedApplicationContext : [:]
            report = WatchConnectionReport(context: context)
            identity = WatchIdentity(context: context)
        }
    }

    private let onChange: @Sendable (State) -> Void
    /// The reply for a message of the watch, or nil for one that this version does not know.
    private let onMessage: @Sendable ([String: String]) async -> [String: String]?

    init(
        onChange: @escaping @Sendable (State) -> Void,
        onMessage: @escaping @Sendable ([String: String]) async -> [String: String]?
    ) {
        self.onChange = onChange
        self.onMessage = onMessage
        super.init()
    }

    func session(
        _ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: (any Error)?
    ) {
        onChange(State(session))
    }

    func sessionDidBecomeInactive(_ session: WCSession) { onChange(State(session)) }

    func sessionDidDeactivate(_ session: WCSession) {
        // Another watch was selected: activate the session for it.
        session.activate()
    }

    func sessionWatchStateDidChange(_ session: WCSession) { onChange(State(session)) }

    func sessionReachabilityDidChange(_ session: WCSession) { onChange(State(session)) }

    func session(_ session: WCSession, didReceiveApplicationContext applicationContext: [String: Any]) {
        onChange(State(session, context: applicationContext))
    }

    /// The requests of the watch through Apassy Connect (`WatchRequestsMessage`). Never logged: a
    /// message can hold a short-lived token of the watch.
    func session(
        _ session: WCSession, didReceiveMessage message: [String: Any], replyHandler: @escaping ([String: Any]) -> Void
    ) {
        let reply = Reply(send: replyHandler)
        let texts = WatchSessionMessages.strings(message)
        let onMessage = onMessage
        Task { reply.send(await onMessage(texts) ?? WatchRequestsMessage.errorReply("Update Apassy on your iPhone.")) }
    }

    /// The reply block of WatchConnectivity, called once from the task that handled the message.
    private struct Reply: @unchecked Sendable {
        let send: ([String: Any]) -> Void
    }

    /// One message with the link (`WatchHandoff`); the reply says whether the watch took it.
    static func send(_ link: String) async -> AppleWatchLink.SendResult {
        await withCheckedContinuation { (continuation: CheckedContinuation<AppleWatchLink.SendResult, Never>) in
            let once = ResumeOnce(continuation)
            WCSession.default.sendMessage(
                [WatchHandoff.linkKey: link],
                replyHandler: { @Sendable reply in
                    if reply[WatchHandoff.okKey] as? Bool == true {
                        once.resume(.sent)
                    } else {
                        once.resume(.refused(reply[WatchHandoff.errorKey] as? String ?? ""))
                    }
                },
                errorHandler: { @Sendable _ in once.resume(.failed) })
        }
    }

    /// Resumes the continuation once, whichever handler of WatchConnectivity comes.
    private final class ResumeOnce: Sendable {
        private let continuation: Mutex<CheckedContinuation<AppleWatchLink.SendResult, Never>?>

        init(_ continuation: CheckedContinuation<AppleWatchLink.SendResult, Never>) {
            self.continuation = Mutex(continuation)
        }

        func resume(_ result: AppleWatchLink.SendResult) {
            let pending = continuation.withLock { (value: inout CheckedContinuation<AppleWatchLink.SendResult, Never>?) in
                defer { value = nil }
                return value
            }
            pending?.resume(returning: result)
        }
    }
}
