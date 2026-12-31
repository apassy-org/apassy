import ApassyVaultKit
import Foundation
import Observation
import WatchConnectivity

/// The paired Apple Watch, for Settings > Devices > Add Apple Watch (ADR 0039 section 6): whether a
/// watch with Apassy is paired and reachable, and the handoff of a Connect code to it.
///
/// The iPhone only passes the code on. It never uses the link and never keeps it.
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
    private(set) var identity = WatchIdentity()

    /// This iPhone can pair with an Apple Watch.
    var isSupported: Bool { WCSession.isSupported() }

    /// What the watch app needs, for a paired watch without Apassy (watchOS 27 runs only on
    /// arm64 watches, ADR 0039 decision 4).
    static let installHint =
        "Apassy for Apple Watch needs watchOS 27 on Apple Watch Series 9 or later, Ultra 2 or later, or SE 3. Install it in the Watch app on this iPhone › My Watch › Available Apps."

    /// An Apple Watch is paired with this iPhone: Add Apple Watch shows. Without Apassy on the
    /// watch, the page says how to install it and keeps the scan off.
    var canAddWatch: Bool { WCSession.isSupported() && isPaired }

    /// The requests of the watch through Apassy Connect; nil before the vault core started.
    @ObservationIgnored weak var requests: WatchRequestsSetup?

    /// The state changed, also the report of the watch.
    @ObservationIgnored var onChange: @MainActor () -> Void = {}

    /// For the switch of the watch (`WatchSwitchModel`).
    var watch: WatchSwitchModel.Watch {
        .init(
            isSupported: isSupported, isActivated: isActivated, isPaired: isPaired, isInstalled: isWatchAppInstalled,
            isReachable: isReachable, report: report, identity: identity)
    }

    @ObservationIgnored private let delegate = WatchSessionDelegate(
        onChange: { state in Task { @MainActor in AppleWatchLink.shared.apply(state) } },
        onMessage: { message in
            guard let requests = await AppleWatchLink.shared.requests else {
                return WatchRequestsMessage.errorReply(WatchRequestsSetup.openText)
            }
            return await requests.reply(to: message)
        })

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
        identity = state.identity
        onChange()
    }

    /// Ask Apassy on the watch, which must be open, for its offer for the vault `vaultID`.
    /// `fresh`: with new keys, for the switch.
    func beginRequests(vaultID: String, fresh: Bool = false) async throws -> String {
        let message = WatchRequestsMessage.beginMessage(vaultID: vaultID, fresh: fresh)
        guard isReachable, let reply = try? await WatchSessionMessages.send(message)
        else { throw VaultError(.notReady, "Open Apassy on your Apple Watch, then try again.") }
        guard let offer = WatchRequestsMessage.offerText(in: reply) else {
            throw VaultError(.notReady, WatchRequestsMessage.errorText(in: reply) ?? "Update Apassy on your Apple Watch.")
        }
        return offer
    }

    /// Tell Apassy on the watch, when it is open, that the keys of `vaultID` changed. The message holds no
    /// key. True: the watch answered, also an earlier version, which asks when it opens.
    func refreshRequests(vaultID: String) async -> Bool {
        guard isReachable else { return false }
        return (try? await WatchSessionMessages.send(WatchRequestsMessage.refreshMessage(vaultID: vaultID))) != nil
    }

    /// Send the Connect code to Apassy on the watch, which must be open.
    func send(link: String) async -> SendResult {
        await WatchSessionDelegate.send(link)
    }
}
