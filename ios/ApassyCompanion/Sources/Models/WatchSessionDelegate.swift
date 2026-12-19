import ApassyVaultKit
import Foundation
import Synchronization
import WatchConnectivity

/// The delegate of the WatchConnectivity session of the iPhone (`AppleWatchLink`). WatchConnectivity
/// calls it on a queue of its own, so it only reports the state, and passes on Open on iPhone of a
/// run question (`WatchRunLocator`, ADR 0051): a locator, never a command, a key, or an answer.
final class WatchSessionDelegate: NSObject, WCSessionDelegate, Sendable {
    /// The state of the session, read on the queue of WatchConnectivity.
    struct State: Sendable {
        let activated: Bool
        let paired: Bool
        let installed: Bool
        let reachable: Bool
        /// The connection that Apassy on the watch reported last (its application context).
        let report: WatchConnectionReport?

        init(_ session: WCSession, context: [String: Any]? = nil) {
            activated = session.activationState == .activated
            paired = activated && session.isPaired
            installed = activated && session.isWatchAppInstalled
            reachable = activated && session.isReachable
            report = installed ? WatchConnectionReport(context: context ?? session.receivedApplicationContext) : nil
        }
    }

    private let onChange: @Sendable (State) -> Void
    /// Open on iPhone from the watch: nil when Apassy took the locator, else a sentence for the watch.
    private let onOpenRun: @Sendable (WatchRunLocator) async -> String?

    init(
        onChange: @escaping @Sendable (State) -> Void,
        onOpenRun: @escaping @Sendable (WatchRunLocator) async -> String? = { _ in
            "Update Apassy on your iPhone."
        }
    ) {
        self.onChange = onChange
        self.onOpenRun = onOpenRun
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

    /// Open on iPhone: the watch sends the locator of a run (`WatchRunLocator.message`). The reply is
    /// `[okKey: true]` when Apassy took it, else `[errorKey: <a sentence>]`. Nothing else is read.
    func session(
        _ session: WCSession, didReceiveMessage message: [String: Any], replyHandler: @escaping ([String: Any]) -> Void
    ) {
        let reply = Reply(send: replyHandler)
        guard let locator = WatchRunLocator(message: message) else {
            reply.send([WatchHandoff.errorKey: "Update Apassy on your iPhone and on your watch."])
            return
        }
        let onOpenRun = onOpenRun
        Task {
            if let problem = await onOpenRun(locator) {
                reply.send([WatchHandoff.errorKey: problem])
            } else {
                reply.send([WatchHandoff.okKey: true])
            }
        }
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
