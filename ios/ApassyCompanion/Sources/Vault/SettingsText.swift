import ApassyVaultKit
import Foundation

/// The state at the end of each row of Settings. Each value comes from the subsystem of its own page,
/// and a state that Apassy has not read yet says "Checking".
enum SettingsStatus {
    static func lock(_ after: LockAfter) -> String {
        after == .immediately ? "Lock immediately" : "Lock after \(after.label)"
    }

    /// `on`: nil until iOS answered.
    static func autoFill(_ on: Bool?) -> String {
        switch on {
        case true?: "On"
        case false?: "Off"
        case nil: "Checking"
        }
    }

    static func sync(_ vault: VaultEntry, status: SyncStatus?, isSyncing: Bool, now: Date = Date()) -> String {
        guard vault.syncs else { return "Only on this iPhone" }
        if isSyncing { return "Syncing" }
        guard let status else { return "Checking" }
        switch status.state {
        case .ok:
            let service = service(vault)
            return VaultText.date(status.lastSyncAt).map { "\(service) · \(ago($0, now: now))" } ?? service
        case .offline: return "Offline"
        case .busy, .waitsForDevice: return "Waiting"
        case .off, .never, .pending: return "Not synced"
        case .needsPassphrase, .removed, .damaged, .staleCopy, .forkedCopy, .error: return "Needs attention"
        }
    }

    /// The value of "Sync service": "iCloud Drive", or the route word of a relay vault.
    static func service(_ vault: VaultEntry) -> String {
        vault.isICloud ? "iCloud Drive" : DeviceRoute.of(vault)?.text ?? "Not synced"
    }

    static func ago(_ date: Date, now: Date) -> String {
        let minutes = Int(now.timeIntervalSince(date) / 60)
        if minutes < 1 { return "just now" }
        if minutes < 60 { return "\(minutes) min ago" }
        if minutes < 1440 { return "\(minutes / 60) h ago" }
        return "\(minutes / 1440) d ago"
    }

    /// What is known about the requests of the vaults on this iPhone.
    struct Requests {
        var phase: QuestionsModel.Phase?
        var routes: [DeviceRoute] = []
        var relayEnded = false
        /// A Mac did not answer at the last read.
        var isUnreachable = false
        /// This iPhone asked a Mac to allow its requests.
        var isAsking = false
        var wifiPaired = false
        /// The vault belongs to the Apassy Connect account: its screens name no route.
        var managed = false
    }

    /// The value of the row "Requests" on its page.
    static func requests(_ now: Requests) -> String {
        if now.isUnreachable { return "Mac does not answer" }
        if !now.routes.isEmpty {
            let words = Set(now.routes.map(\.text))
            guard !now.managed, words.count == 1, let word = words.first else { return "On" }
            return word
        }
        if now.relayEnded { return RelayEndedNotice.value }
        if now.isAsking { return "Waiting for Mac" }
        switch now.phase {
        case .ready?, .off?: return now.wifiPaired ? "Wi-Fi only" : "Off"
        case .locked?: return "Locked"
        case .failed?: return "Not available"
        case .loading?, nil: return "Checking"
        }
    }

    /// The same on the root, where the row also holds the devices.
    static func requestsRoot(_ now: Requests) -> String {
        switch requests(now) {
        case "Off": "Requests off"
        case "On": "Requests on"
        case RelayEndedNotice.value: "Requests ended"
        case let value: value
        }
    }

    static func connect(_ status: ConnectStatus?, failed: Bool) -> String {
        guard let status else { return failed ? "Not available" : "Checking" }
        if status.removed || status.joinAgain { return "Action needed" }
        return status.state == .account ? "Connected" : "Not connected"
    }
}

/// Request notifications as they work now: the choice of the owner, the permission of iOS, and the
/// registration. A switch that is on proves none of the others.
struct NotificationsLook: Equatable {
    let value: String
    /// What iOS said, nil while it is not known.
    var permission: String?
    let line: String?
    /// The owner wants alerts, and none can come now.
    var isProblem = false
    /// iOS blocks the alerts: no switch shows, because it would look on.
    var isBlocked = false
    /// No vault sends its requests here.
    var needsConnection = false

    static func of(_ status: QuestionsModel.NotificationStatus) -> NotificationsLook {
        switch status {
        case .off:
            NotificationsLook(value: "Off", line: "Requests show only while Apassy is open.")
        case .checking:
            NotificationsLook(value: "Checking", line: nil)
        case .permissionRequired:
            NotificationsLook(
                value: "Not allowed yet", permission: "Not asked yet", line: "Retry, then allow notifications.",
                isProblem: true)
        case .denied:
            NotificationsLook(
                value: "Blocked by iOS", permission: "Blocked", line: "Allow notifications for Apassy in iOS Settings.",
                isProblem: true, isBlocked: true)
        case .noRelayVault:
            NotificationsLook(
                value: "Not connected", permission: "Allowed",
                line: "No vault sends its requests to this iPhone, so nothing can notify you.", isProblem: true,
                needsConnection: true)
        case .registering:
            NotificationsLook(
                value: "Registering", permission: "Allowed",
                line: "Waiting for Apple. Until then, requests show only while Apassy is open.")
        case .waitingForVault:
            NotificationsLook(
                value: "Not connected", permission: "Allowed", line: "Unlock a connected vault to finish.",
                isProblem: true)
        case .ready:
            NotificationsLook(value: "On", permission: "Allowed", line: "Focus and scheduled delivery can delay alerts.")
        case .quiet:
            NotificationsLook(
                value: "On, quiet", permission: "Limited", line: "iOS limits or silences these alerts. Change it in iOS Settings.")
        case .failed(let message):
            NotificationsLook(
                value: "Registration failed", line: "\(message) Requests show only while Apassy is open.", isProblem: true)
        }
    }
}

/// The one fault that Settings names above its list, with the page that solves it.
enum SettingsFault: Equatable {
    case sync(String)
    case connect(String)
    case notifications(String)

    var text: String {
        switch self {
        case .sync(let text), .connect(let text), .notifications(let text): text
        }
    }

    /// The most important fault now. Sync first: it can lose changes.
    static func first(
        sync state: SyncStatus.State?, connect: ConnectStatus?, notifications: QuestionsModel.NotificationStatus?
    ) -> SettingsFault? {
        switch state {
        case .needsPassphrase?: return .sync("Sync needs the new passphrase")
        case .removed?: return .sync("This iPhone does not sync any more")
        case .staleCopy?, .forkedCopy?: return .sync("The synced copy differs")
        case .damaged?: return .sync("The synced copy failed a check")
        case .error?: return .sync("Sync failed")
        default: break
        }
        if let connect, connect.removed || connect.joinAgain { return .connect("Apassy Connect needs you") }
        if state == .offline { return .sync("Sync is offline") }
        switch notifications {
        case .denied?: return .notifications("Notifications are blocked by iOS")
        case .failed?: return .notifications("Notifications are not registered")
        default: return nil
        }
    }
}
