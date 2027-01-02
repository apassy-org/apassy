import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// What the rows of Settings say about the state of their pages, the notifications as they work now,
/// the one fault above the list, and what a removal of the vault does. Synthetic values only.
@Suite("Settings texts")
struct SettingsTextTests {
    static let now = Date(timeIntervalSince1970: 1_800_000_000)
    static let hosted = DeviceRouteTests.entry(relay: "https://relay.example.test")
    static let node = DeviceRouteTests.entry(relay: DeviceRouteTests.origin, pin: DeviceRouteTests.pin, name: "Mac mini")
    static let iCloud = DeviceRouteTests.entry(relay: nil, source: "icloud")
    static let connect = DeviceRouteTests.entry(relay: "https://apassy-relay.wyderka.cc", source: "connect")
    static let onlyHere = DeviceRouteTests.entry(relay: nil)

    static func status(_ state: SyncStatus.State, secondsAgo: Int64? = nil) -> SyncStatus {
        SyncStatus(
            enabled: true, state: state, message: "m", version: 1,
            lastSyncAt: secondsAgo.map { Int64(now.timeIntervalSince1970) - $0 }, pushed: false, merged: nil)
    }

    // MARK: Sync

    @Test("the sync row says the service and the age of the last good sync, or the problem")
    func sync() {
        func text(_ vault: VaultEntry, _ status: SyncStatus?, syncing: Bool = false) -> String {
            SettingsStatus.sync(vault, status: status, isSyncing: syncing, now: Self.now)
        }
        #expect(text(Self.iCloud, Self.status(.ok, secondsAgo: 120)) == "iCloud Drive · 2 min ago")
        #expect(text(Self.node, Self.status(.ok, secondsAgo: 5)) == "via your Mac · just now")
        #expect(text(Self.hosted, Self.status(.ok)) == "via your own server", "no time that is not known")
        #expect(text(Self.onlyHere, nil) == "Only on this iPhone")
        #expect(text(Self.iCloud, nil) == "Checking")
        #expect(text(Self.iCloud, Self.status(.ok), syncing: true) == "Syncing")
        #expect(text(Self.hosted, Self.status(.offline, secondsAgo: 60)) == "Offline")
        for state in [SyncStatus.State.needsPassphrase, .removed, .damaged, .staleCopy, .forkedCopy, .error] {
            #expect(text(Self.hosted, Self.status(state, secondsAgo: 60)) == "Needs attention", "\(state)")
        }
        for state in [SyncStatus.State.never, .off, .pending, .busy, .waitsForDevice] {
            #expect(!text(Self.hosted, Self.status(state)).contains("ago"), "\(state)")
        }
    }

    @Test("an age counts whole minutes, hours, and days")
    func ago() {
        func text(_ seconds: TimeInterval) -> String {
            SettingsStatus.ago(Self.now.addingTimeInterval(-seconds), now: Self.now)
        }
        #expect(text(59) == "just now")
        #expect(text(-30) == "just now", "a clock that went back")
        #expect(text(60) == "1 min ago")
        #expect(text(3600) == "1 h ago")
        #expect(text(3 * 86_400) == "3 d ago")
    }

    // MARK: Requests, AutoFill, Apassy Connect

    @Test("the requests row says a route only when one is there, and a Mac that does not answer first")
    func requests() {
        typealias Now = SettingsStatus.Requests
        #expect(SettingsStatus.requests(Now()) == "Checking")
        #expect(SettingsStatus.requests(Now(phase: .off)) == "Off")
        #expect(SettingsStatus.requests(Now(phase: .off, wifiPaired: true)) == "Wi-Fi only")
        #expect(SettingsStatus.requests(Now(phase: .off, isAsking: true)) == "Waiting for Mac")
        #expect(SettingsStatus.requests(Now(phase: .ready, routes: [.viaYourMac(name: nil)])) == "via your Mac")
        #expect(
            SettingsStatus.requests(Now(phase: .ready, routes: [.viaYourMac(name: nil), .viaServer(hosted: false)])) == "On")
        #expect(
            SettingsStatus.requests(Now(phase: .ready, routes: [.viaYourMac(name: nil)], managed: true)) == "On",
            "a vault of the account names no route")
        #expect(
            SettingsStatus.requests(Now(phase: .ready, routes: [.viaYourMac(name: nil)], isUnreachable: true))
                == "Mac does not answer")
        #expect(SettingsStatus.requests(Now(phase: .off, relayEnded: true)) == RelayEndedNotice.value)
        #expect(SettingsStatus.requestsRoot(Now(phase: .off)) == "Requests off")
        #expect(SettingsStatus.requestsRoot(Now(phase: .off, relayEnded: true)) == "Requests ended")
    }

    @Test("a state that is not read yet says Checking, and a failed read is not a state")
    func unknownStates() {
        #expect(SettingsStatus.autoFill(nil) == "Checking")
        #expect(SettingsStatus.autoFill(true) == "On")
        #expect(SettingsStatus.autoFill(false) == "Off")
        #expect(SettingsStatus.connect(nil, failed: false) == "Checking")
        #expect(SettingsStatus.connect(nil, failed: true) == "Not available")
        #expect(SettingsStatus.connect(ConnectStatus(state: .none), failed: false) == "Not connected")
        #expect(SettingsStatus.connect(ConnectStatus(state: .account), failed: false) == "Connected")
        #expect(SettingsStatus.connect(ConnectStatus(state: .account, removed: true), failed: false) == "Action needed")
        #expect(SettingsStatus.connect(ConnectStatus(state: .account, joinAgain: true), failed: false) == "Action needed")
    }

    // MARK: Notifications

    @Test("notifications that iOS blocks never look on")
    func blockedNotifications() {
        let look = NotificationsLook.of(.denied)
        #expect(look.value == "Blocked by iOS")
        #expect(look.permission == "Blocked")
        #expect(look.isBlocked && look.isProblem)
        let others: [QuestionsModel.NotificationStatus] = [
            .off, .checking, .permissionRequired, .noRelayVault, .registering, .waitingForVault, .ready, .quiet,
            .failed("Apple did not answer."),
        ]
        for status in others { #expect(!NotificationsLook.of(status).isBlocked, "\(status)") }
    }

    @Test("only a finished registration says On")
    func notificationsOn() {
        #expect(NotificationsLook.of(.ready).value == "On")
        #expect(NotificationsLook.of(.quiet).value == "On, quiet")
        let unfinished: [QuestionsModel.NotificationStatus] = [
            .off, .checking, .permissionRequired, .denied, .noRelayVault, .registering, .waitingForVault, .failed("x"),
        ]
        for status in unfinished { #expect(!NotificationsLook.of(status).value.hasPrefix("On"), "\(status)") }
        #expect(NotificationsLook.of(.noRelayVault).needsConnection)
        #expect(NotificationsLook.of(.failed("Apple did not answer.")).line?.hasPrefix("Apple did not answer.") == true)
    }

    // MARK: The fault above the list

    @Test("the fault that can lose changes comes first, and no fault shows nothing")
    func fault() {
        let removed = ConnectStatus(state: .account, removed: true)
        #expect(SettingsFault.first(sync: .ok, connect: ConnectStatus(state: .none), notifications: .ready) == nil)
        #expect(SettingsFault.first(sync: nil, connect: nil, notifications: nil) == nil)
        #expect(SettingsFault.first(sync: .busy, connect: nil, notifications: .off) == nil)
        #expect(
            SettingsFault.first(sync: .needsPassphrase, connect: removed, notifications: .denied)
                == .sync("Sync needs the new passphrase"))
        #expect(
            SettingsFault.first(sync: .offline, connect: removed, notifications: .denied)
                == .connect("Apassy Connect needs you"))
        #expect(
            SettingsFault.first(sync: .offline, connect: nil, notifications: .denied) == .sync("Sync is offline"))
        #expect(
            SettingsFault.first(sync: .ok, connect: nil, notifications: .denied)
                == .notifications("Notifications are blocked by iOS"))
        for state in [SyncStatus.State.removed, .staleCopy, .forkedCopy, .damaged, .error] {
            let fault = SettingsFault.first(sync: state, connect: nil, notifications: nil)
            #expect(fault.map { if case .sync = $0 { true } else { false } } == true, "\(state)")
        }
    }

    // MARK: The removal

    @Test("the removal says what goes, what stays, and where, for each kind of vault")
    func removalEffect() {
        let goes = "This removes the vault from this iPhone and its saved passphrase."
        let lost = "Changes that did not sync are lost."
        #expect(
            RemovalLoss.nothing.effect(of: Self.iCloud, state: .ok) == "\(goes) The file in iCloud Drive stays.")
        #expect(
            RemovalLoss.newestChanges.effect(of: Self.iCloud, state: .error)
                == "\(goes) The file in iCloud Drive stays. The newest changes may be missing in iCloud. Nobody can restore them.")
        #expect(RemovalLoss.nothing.effect(of: Self.node, state: .ok) == "\(goes) The copy on your Mac stays. \(lost)")
        #expect(RemovalLoss.nothing.effect(of: Self.hosted, state: .ok) == "\(goes) The copy on the server stays. \(lost)")
        #expect(
            RemovalLoss.nothing.effect(of: Self.connect, state: .ok) == "\(goes) The copy on Apassy Connect stays. \(lost)")
        #expect(
            RemovalLoss.onlyCopy.effect(of: Self.onlyHere, state: nil)
                == RemovalLoss.onlyCopy.message(name: Self.onlyHere.name))
    }

    @Test("after this iPhone was removed, no text promises another copy")
    func removalWithoutAProof() {
        for vault in [Self.hosted, Self.node, Self.connect] {
            let text = RemovalLoss.nothing.effect(of: vault, state: .removed)
            #expect(!text.contains("stays"), "\(text)")
            #expect(text.contains("Apassy cannot check that another copy exists."))
        }
    }

    // MARK: The fixture of the sync states

    @Test("the preview service keeps a sync state, and a new passphrase or the copy ends it")
    func previewSyncStates() async throws {
        for state in [SyncStatus.State.offline, .needsPassphrase, .staleCopy, .forkedCopy, .removed, .damaged, .error] {
            let service = PreviewVaultService(empty: false, unlocked: true)
            await service.setSyncState(state)
            #expect(try await service.sync().state == state, "\(state)")
            #expect(try await service.syncStatus().state == state, "\(state)")
            let vault = try await service.info().selectedVault
            #expect(vault?.isRelay == (state != .error && state != .damaged), "\(state)")
        }
        let copy = PreviewVaultService(empty: false, unlocked: true)
        await copy.setSyncState(.staleCopy)
        #expect(try await copy.useRelayCopy().state == .ok)
    }
}
