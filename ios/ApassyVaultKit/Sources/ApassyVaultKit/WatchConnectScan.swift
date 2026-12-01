import ApassyCompanionKit
import Foundation
import Observation

/// The iPhone's Add Apple Watch scanner, independent of the camera and WatchConnectivity so a
/// Simulator or a test can feed the exact scanned text through the same path as the view.
@MainActor @Observable
public final class WatchConnectScan {
    public enum Step: Equatable {
        case ready, scanning, sending, sent
        case failed(String)
    }

    public enum SendResult: Equatable, Sendable {
        case sent
        case refused(String)
        case failed
    }

    public struct Outgoing: Equatable {
        public let id = UUID()
        public let link: String
    }

    public private(set) var step = Step.ready
    /// In memory for one send only. Neither the iPhone nor this model stores the code.
    public private(set) var outgoing: Outgoing?

    public init() {}

    public func startScanning() { step = .scanning }
    public func cancelScanning() { step = .ready }

    public func receive(_ code: String, isReachable: Bool) {
        guard step == .scanning else { return }
        // The one classifier of every scanned code: the watch takes the device link of the Mac's
        // "Add a Device…" with its handoff; each other kind says why it cannot.
        let classified = ApassyCode.classify(code)
        let link = code.trimmingCharacters(in: .whitespacesAndNewlines)
        if let problem = WatchConnectLink.problem(classified) {
            step = .failed(problem)
        } else if !isReachable {
            step = .failed("The code wasn't sent. Open Apassy on your Apple Watch, keep it near this iPhone, then scan again.")
        } else {
            outgoing = Outgoing(link: link)
            step = .sending
        }
    }

    public func sent(_ result: SendResult) {
        outgoing = nil
        switch result {
        case .sent:
            step = .sent
        case .refused(let message) where !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty:
            step = .failed(message)
        case .refused, .failed:
            step = .failed("Couldn't send the code to your watch. Open Apassy on your Apple Watch, keep it near this iPhone, and try again.")
        }
    }
}
