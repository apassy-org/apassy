import ApassyVaultKit
import Foundation
import Observation
import WatchConnectivity

/// The paired Apple Watch, for Settings > Devices > Add Apple Watch (ADR 0039 section 6): whether a
/// watch with Apassy is paired and reachable, and the handoff of a Connect code to it.
///
/// The iPhone only passes the code on. It never uses the link and never keeps it.
///
/// It also takes Open on iPhone of a run question from the watch (ADR 0051): a `WatchRunLocator`
/// (team, asker, `qid`, digest) for Requests, which finds the vault and opens the question only
/// when the core of this iPhone verified the same card; a locked vault waits for the owner's
/// own unlock.
@MainActor @Observable
final class AppleWatchLink {
    /// What the watch said about a Connect code.
    typealias SendResult = WatchConnectScan.SendResult

    static let shared = AppleWatchLink()

    /// The session has activated: the other values are known.
    private(set) var isActivated = false
    private(set) var isPaired = false
    private(set) var isWatchAppInstalled = false
    private(set) var isReachable = false
    /// What Apassy on the watch said about its connection, nil before it said anything.
    private(set) var report: WatchConnectionReport?

    /// This iPhone can pair with an Apple Watch.
    var isSupported: Bool { WCSession.isSupported() }

    /// What the watch app needs, for a paired watch without Apassy (watchOS 27 runs only on
    /// arm64 watches, ADR 0039 decision 4).
    static let installHint =
        "Apassy for Apple Watch needs watchOS 27 on Apple Watch Series 9 or later, Ultra 2 or later, or SE 3. Install it in the Watch app on this iPhone › My Watch › Available Apps."

    /// An Apple Watch is paired with this iPhone: Add Apple Watch shows. Without Apassy on the
    /// watch, the page says how to install it and keeps the scan off.
    var canAddWatch: Bool { WCSession.isSupported() && isPaired }

    @ObservationIgnored private let delegate = WatchSessionDelegate(
        onChange: { state in
            Task { @MainActor in AppleWatchLink.shared.apply(state) }
        },
        onOpenRun: { locator in await AppleWatchLink.openRun(locator) })

    /// Requests takes Open on iPhone (`QuestionsModel.openFromWatch`); nil until the vault is made.
    @ObservationIgnored private var runHandler: (@MainActor (WatchRunLocator) -> Void)?
    /// A locator that came before Requests could take it.
    @ObservationIgnored private var pendingRun: WatchRunLocator?

    private init() {}

    /// Activate the session once; later calls read its state again.
    func activate() {
        guard WCSession.isSupported() else { return }
        let session = WCSession.default
        if session.delegate !== delegate {
            session.delegate = delegate
        }
        if session.activationState == .activated {
            apply(WatchSessionDelegate.State(session))
        } else {
            session.activate()
        }
    }

    private func apply(_ state: WatchSessionDelegate.State) {
        isActivated = state.activated
        report = state.report
        isPaired = state.paired
        isWatchAppInstalled = state.installed
        isReachable = state.reachable
    }

    /// Requests takes Open on iPhone from now on, and a locator that waited.
    func setRunHandler(_ handler: @escaping @MainActor (WatchRunLocator) -> Void) {
        runHandler = handler
        if let pendingRun {
            self.pendingRun = nil
            handler(pendingRun)
        }
    }

    /// Open on iPhone from the watch. Nil when Apassy took it (the owner opens Apassy on this
    /// iPhone), else a sentence for the watch.
    static func openRun(_ locator: WatchRunLocator) -> String? {
        guard locator.isWellFormed else { return "Update Apassy on your iPhone and on your watch." }
        if let handler = shared.runHandler {
            handler(locator)
        } else {
            shared.pendingRun = locator
        }
        return nil
    }

    /// Send the Connect code to Apassy on the watch, which must be open.
    func send(link: String) async -> SendResult {
        await WatchSessionDelegate.send(link)
    }
}
