import ApassyCompanionKit
import ApassyVaultKit
import Foundation

/// Text rules of the vault screens that need no UI: how a value is grouped and colored, how a
/// label reads inside a sentence, and how a website opens.
enum VaultText {
    /// The kind of a character in a secret, for its color: digits and symbols stand out from
    /// letters, so the owner can tell `0` from `O` and `l` from `1`.
    enum CharacterClass: Equatable, Sendable {
        case letter
        case digit
        case symbol
        case space
    }

    static func characterClass(_ character: Character) -> CharacterClass {
        if character.isWhitespace { return .space }
        if character.isASCII, character.isNumber { return .digit }
        if character.isLetter { return .letter }
        return .symbol
    }

    /// A one-time code in groups of three: "123456" is "123 456", "12345678" is "12 345 678".
    static func groupedCode(_ code: String) -> String {
        var groups: [String] = []
        var rest = Substring(code)
        while !rest.isEmpty {
            let size = rest.count % 3 == 0 ? 3 : rest.count % 3
            groups.append(String(rest.prefix(size)))
            rest = rest.dropFirst(size)
        }
        return groups.joined(separator: " ")
    }

    /// The digits of a code one by one, so VoiceOver does not read it as one number.
    static func spokenCode(_ code: String) -> String {
        code.filter(\.isNumber).map(String.init).joined(separator: ", ")
    }

    /// A label inside a sentence: "Password" reads "password", "API key" stays as it is.
    static func phrase(_ label: String) -> String {
        let characters = Array(label)
        guard let first = characters.first, first.isUppercase else { return label }
        if characters.count > 1, characters[1].isUppercase { return label }
        return first.lowercased() + String(characters.dropFirst())
    }

    /// The URL to open for a website value; `https://` when it has no scheme. Only http and https.
    static func websiteURL(_ value: String) -> URL? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let text = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let url = URL(string: text), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
            url.host() != nil
        else { return nil }
        return url
    }

    /// The host of a website for a row: "github.com".
    static func host(_ value: String) -> String {
        guard let host = websiteURL(value)?.host() else { return value }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    /// Whether `text` is a device link of the relay: the link `<relay>/link#apassy_lnk_…`, or the
    /// bare token (`ApassyCode`, the one classifier of every scanned code). Returns the trimmed
    /// link, or nil.
    static func joinLink(from text: String) -> String? {
        guard case .deviceLink(let link) = ApassyCode.classify(text) else { return nil }
        return link.text
    }

    /// Whether `link` is a device link of a node: its fragment has the pin of the node
    /// (contract node-pairing-v1 section 5). The core parses and checks the whole link.
    static func isPinnedLink(_ link: String) -> Bool {
        guard let fragment = link.split(separator: "#", maxSplits: 1).dropFirst().first else { return false }
        return fragment.contains("&pin=")
    }

    /// Whether `link` carries the route through Apassy Connect (`wss://…/v1/tunnel/dial/<node>`,
    /// contract node-pairing-v1 section 7a). Without one the core never dials for it.
    static func hasConnectRoute(_ link: String) -> Bool {
        link.contains("/v1/tunnel/dial/")
    }

    /// Whether `text` is a node pairing link, `<origin>/pair#apassy_tcd_…`: a Mac makes a team
    /// with it on a Linux node (node-pairing-v1 section 6). An iPhone never uses one.
    static func isNodePairingLink(_ text: String) -> Bool {
        ApassyCode.classify(text) == .nodePairing
    }

    /// The team of a device link of the relay, `apassy_lnk_<team id>_<hex>`, alone or after
    /// `/link#`, or nil. It picks the answer key of the team; the core checks the whole link.
    static func linkTeam(_ text: String) -> String? {
        ApassyCode.linkTeam(text)
    }

    /// Whether `text` is a one-time password setup code: an `otpauth://totp/` URI.
    static func otpURI(from text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.lowercased().hasPrefix("otpauth://totp/") ? trimmed : nil
    }

    /// The date of a time of the core (Unix seconds).
    static func date(_ seconds: Int64?) -> Date? {
        seconds.map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    /// The start of a passkey ID in hex, in groups of four, to tell two passkeys apart.
    static func shortID(_ id: Data) -> String {
        let hex = id.prefix(6).map { String(format: "%02x", $0) }.joined()
        var groups: [String] = []
        var rest = Substring(hex)
        while !rest.isEmpty {
            groups.append(String(rest.prefix(4)))
            rest = rest.dropFirst(4)
        }
        return groups.joined(separator: " ") + (id.count > 6 ? "…" : "")
    }
}

/// What the report on passwords says before its lists.
enum WatchtowerLook: Equatable {
    /// No password was read, so nothing is said about passwords.
    case nothingChecked
    case clear
    case issues

    init(_ report: WatchtowerReport) {
        self = report.issueCount > 0 ? .issues : report.checked > 0 ? .clear : .nothingChecked
    }

    static func title(_ report: WatchtowerReport) -> String {
        switch WatchtowerLook(report) {
        case .nothingChecked: "No passwords checked"
        case .clear: "All clear"
        case .issues: report.issueCount == 1 ? "1 item needs a look" : "\(report.issueCount) items need a look"
        }
    }

    static func checked(_ report: WatchtowerReport) -> String {
        switch report.checked {
        case 0: "No passwords checked"
        case 1: "1 password checked"
        default: "\(report.checked) passwords checked"
        }
    }

    static func detail(_ report: WatchtowerReport) -> String {
        switch WatchtowerLook(report) {
        case .nothingChecked: "No item in this vault has a password to check. There are no conflict copies."
        case .clear: "No weak, reused, or old passwords, and no conflict copies. \(checked(report))."
        case .issues: checked(report)
        }
    }
}

/// The notice of ADR 0037 D14 (plan s7 unit N1) in Settings: the free approvals and the free relay
/// sync on the hosted relay ended with `endVersion`. Text only: App Review guideline 3.1 allows no
/// price, no button, and no link to a checkout or a pricing page, so the choice is made in Apassy on
/// the Mac.
enum FreeRelayNotice {
    /// The release that ended the free paths. The same as `FREE_RELAY_PATHS_END_VERSION` in
    /// `src/relay/membership.rs`; a Rust test reads this line.
    static let endVersion = "0.5.20"
    /// The hosted relay, `DEFAULT_RELAY_URL` of the core.
    static let hostedHost = "apassy-relay.wyderka.cc"

    /// Under "Requests" while a team of the hosted relay still brings them.
    static let questions =
        "Free approvals through apassy-relay.wyderka.cc ended with Apassy \(endVersion). Choose Tailscale or Apassy Connect in Apassy on your Mac."

    /// Under "Sync service" while the vault syncs through a free team of the hosted relay.
    static let relaySync =
        "Free sync on apassy-relay.wyderka.cc ended with Apassy \(endVersion). Choose Apassy Connect, or your own Mac or Linux node, in Apassy on your Mac."

    /// Whether `url` is the hosted relay. A relay that the owner runs is never the hosted one.
    static func isHosted(_ url: String?) -> Bool {
        guard let text = url?.trimmingCharacters(in: .whitespaces),
            let parts = URLComponents(string: text),
            parts.scheme?.lowercased() == "https",
            parts.host?.lowercased() == hostedHost,
            parts.port == nil || parts.port == 443,
            parts.path.isEmpty || parts.path == "/",
            parts.query == nil, parts.user == nil
        else { return false }
        return true
    }

    /// The line under "Sync service" for a vault, or nil. A vault of the Apassy Connect account is
    /// on the same host, but it is no free relay sync, so nothing ends for it.
    static func relaySyncLine(for vault: VaultEntry?) -> String? {
        guard let vault, vault.isRelay, !vault.isConnect, isHosted(vault.relayURL) else { return nil }
        return relaySync
    }
}

/// The texts of a synced copy that differs from this iPhone, by the place of the copy.
struct SyncCopyText {
    /// The vault belongs to the Apassy Connect account.
    let managed: Bool

    var place: String { managed ? "on Apassy Connect" : "on the server" }
    var title: String { managed ? "The copy on Apassy Connect differs" : "The server copy differs" }
    var use: String { managed ? "Use the copy on Apassy Connect" : "Use the server copy" }
    var stale: String {
        "The copy \(place) is older than the one this iPhone saw. A Mac may have restored a backup."
    }
    var forked: String {
        "The copy \(place) does not have the last change of this iPhone. Another device may have replaced it."
    }
    /// What the owner accepts with `use`: before the choice and in its question.
    var loss: String { "Changes on this iPhone that are not in that copy are lost." }
}

/// The route words of Settings > Devices (`docs/design/devices-settings-mockup.html`, plan S2–S3
/// D9): where the sync or the questions of a vault go. A pinned relay is a node on the tailnet: the
/// relay inside the Mac app (plan unit N6 shows "via your Mac" for it).
enum DeviceRoute: Equatable {
    /// A node on the tailnet, behind its pinned certificate. `name` is the node's name from its
    /// link, a label only.
    case viaYourMac(name: String?)
    /// A relay with system trust: the hosted one of Apassy Connect, or a server that the owner runs.
    case viaServer(hosted: Bool)
    /// The Mac on the same Wi-Fi (the companion, ADR 0028).
    case wifi

    /// The route word of the mockup.
    var text: String {
        switch self {
        case .viaYourMac: "via your Mac"
        case .viaServer(let hosted): hosted ? "via Apassy Connect" : "via your own server"
        case .wifi: "Wi-Fi"
        }
    }

    /// The line under the route, or nil: how a node is reached.
    var detail: String? {
        guard case .viaYourMac(let name) = self else { return nil }
        if let name { return "Through Tailscale to \(name)." }
        return "Through Tailscale to your Mac."
    }

    /// The line with the node words, or nil: "Node words to compare: noodle monkey dinner sled
    /// guitar garden". Safety words to compare with the words that the Mac shows for its node: a
    /// check for a person, never proof of the node or the trust (contract node-pairing-v1 section
    /// 4a, N8-7). The core checks the whole pin.
    static func nodeWordsLine(_ node: NodeInfo?) -> String? {
        node?.nodeWords.map { "Node words to compare: \($0)" }
    }

    /// The route of the sync of `vault`, or nil for a vault without relay sync (only on this
    /// iPhone, or in iCloud Drive).
    static func of(_ vault: VaultEntry) -> DeviceRoute? {
        guard vault.isRelay else { return nil }
        return vault.isNode
            ? .viaYourMac(name: vault.nodeName) : .viaServer(hosted: FreeRelayNotice.isHosted(vault.relayURL))
    }

    /// The route of a questions team: its node when the core names one, with the name of the
    /// vault entry of that origin. Without a node, the server of the vault `vaultID` when it syncs
    /// through one, else the hosted relay (the core names no node for it).
    static func of(_ status: QuestionsStatus, vaultID: String? = nil, entries: [VaultEntry]) -> DeviceRoute {
        guard status.node != nil else {
            if let entry = entries.first(where: { $0.id == vaultID }), entry.isRelay, !entry.isNode {
                return .viaServer(hosted: FreeRelayNotice.isHosted(entry.relayURL))
            }
            return .viaServer(hosted: true)
        }
        return .viaYourMac(name: nodeName(of: status, entries: entries))
    }

    /// The node's name of a questions team: from the status, else from a vault entry on this
    /// iPhone with the same origin and a pin.
    static func nodeName(of status: QuestionsStatus, entries: [VaultEntry]) -> String? {
        guard let node = status.node else { return nil }
        if let name = node.name { return name }
        return entries.first { $0.pin != nil && $0.relayURL == node.origin && $0.nodeName != nil }?.nodeName
    }

    /// The one quiet line while nodes do not answer: "Turn on Tailscale on this iPhone to reach
    /// <Mac>." Nil when every node answered.
    static func tailscaleOffLine(_ nodes: [UnreachableNode]) -> String? {
        guard !nodes.isEmpty else { return nil }
        return "Turn on Tailscale on this iPhone to reach \(list(macNames(nodes)) ?? "your Mac")."
    }

    /// The same line with the reason of the Connect dial (`connect`), when it has one.
    /// `managed`: the nodes are Macs of the Apassy Connect account, so the line names no other route.
    static func unreachableLine(_ nodes: [UnreachableNode], connect: ConnectStatus?, managed: Bool = false) -> String? {
        guard !nodes.isEmpty else { return nil }
        let names = macNames(nodes)
        // The dial has one state for all Macs: with several, it does not say which one is offline.
        let mac = names.count > 1 && connect?.dialState == .macOffline ? "One of your Macs" : list(names)
        if let line = MacReach.unreachableLine(mac: mac, connect: connect, managed: managed) { return line }
        guard managed else { return tailscaleOffLine(nodes) }
        return names.count > 1
            ? "Your Macs do not answer. Open Apassy there." : "\(names.first ?? "Your Mac") does not answer. Open Apassy there."
    }

    /// The names of the nodes, each once. A node without a name says nothing more.
    private static func macNames(_ nodes: [UnreachableNode]) -> [String] {
        var names: [String] = []
        for name in nodes.compactMap(\.nodeName) where !names.contains(name) { names.append(name) }
        return names
    }

    /// "a", "a and b", "a, b, and c", or nil without a name. English only, as every text of the
    /// app: no locale of the iPhone changes it.
    private static func list(_ names: [String]) -> String? {
        switch names.count {
        case 0: nil
        case 1: names[0]
        case 2: "\(names[0]) and \(names[1])"
        default: names.dropLast().joined(separator: ", ") + ", and " + names[names.count - 1]
        }
    }
}

/// How the sync status of the vault looks (contract ios-core-v1 section 5.5): its tint and whether it
/// asks for a look in Settings. A vault store of Apassy Connect that waits for another device of the
/// account (`waits_for_device`) is a plain line: no error style, no warning.
enum SyncStatusLook: Equatable {
    /// No tint, no warning: off, not synced yet, changes waiting, or waiting for another device.
    case plain
    case ok
    /// Orange, no warning: another device saves now, and the next sync tries again.
    case busy
    /// Orange: offline, or a new passphrase to type.
    case attention
    /// Red: a state that the owner solves in Settings.
    case critical

    static func of(_ state: SyncStatus.State?) -> SyncStatusLook {
        guard let state else { return .plain }
        return switch state {
        case .ok: .ok
        case .busy: .busy
        case .offline, .needsPassphrase: .attention
        case .removed, .damaged, .staleCopy, .forkedCopy, .error: .critical
        case .off, .never, .pending, .waitsForDevice: .plain
        }
    }

    /// Whether the status asks for a look in Settings ("Opens sync settings").
    var isProblem: Bool { self == .attention || self == .critical }
}

/// The plan in Settings > Apassy Connect (plan s7 unit I1, section 6): the plan of the
/// account of this iPhone, as text. App Store Review Guideline 3.1 allows the iPhone to show the
/// plan of the account it belongs to and where it is managed; it never shows a price, a currency,
/// a comparison, a trial, or a button or link that leads to a purchase. So this type has text only:
/// no action, no URL.
enum ConnectPlanRow: Equatable {
    /// The status is not known yet.
    case checking
    /// The core gave no status (no network and no earlier answer, or the Keychain is locked).
    case unavailable
    case notOnConnect
    /// Connect says this iPhone is no device of its account any more (a Mac removed it, or the
    /// account was deleted), or the Keychain lost the key. The key and the account file stay until
    /// "Forget This iPhone…" in Settings > Apassy Connect.
    case removed
    /// The account file of this iPhone is from an earlier version of Apassy: this iPhone must join
    /// its account again after "Forget This iPhone…" in Settings > Apassy Connect.
    case joinAgain
    /// "Connect Personal · renews 3 Dec 2026" (or Team).
    case active(plan: String?, renews: Date?)
    /// "Connect Family · 3 of 4 people".
    case family(active: Int, of: Int)
    case pastDue
    /// "Ends 12 Jan 2027".
    case ending(Date)
    /// On an account that has no plan, or whose plan is not active now.
    case noPlan
    case pending
    case suspended
    case readOnly
    /// A state of a newer Connect.
    case unknown

    static let title = "Apassy Connect"
    /// The only line about where the plan is managed: text, no link.
    static let managedLine = "Managed in Apassy on your Mac"
    /// The line of `.removed`: what happened, and where this iPhone forgets the account (text, no
    /// link).
    static let removedLine =
        "This iPhone is no longer a device of its Apassy Connect account. To join an account again, forget it in Settings > Apassy Connect."
    /// The line of `.joinAgain`: what happened, and where this iPhone forgets the account file
    /// (text, no link).
    static let joinAgainLine =
        "This iPhone must join its Apassy Connect account again: its account file is from an earlier version of Apassy. Forget it in Settings > Apassy Connect, then add this iPhone again from your Mac."

    /// What the row shows: its value and the lines under it, all of them text.
    struct Content: Equatable {
        var title: String
        var value: String
        var lines: [String]
    }

    /// The row of `status`. `failed`: the last `connect_status` failed.
    static func of(_ status: ConnectStatus?, failed: Bool = false) -> ConnectPlanRow {
        guard let status else { return failed ? .unavailable : .checking }
        // `removed` comes with an account; a core never sends it without one, but the row would say
        // the same.
        if status.joinAgain { return .joinAgain }
        if status.removed { return .removed }
        guard status.state == .account else { return .notOnConnect }
        guard let plan = status.plan else { return .unavailable }
        switch plan.status {
        case .active, .trialing:
            if let ends = VaultText.date(plan.endsAt) { return .ending(ends) }
            if plan.plan == "family", let people = plan.people { return .family(active: people.active, of: people.of) }
            return .active(plan: plan.plan, renews: VaultText.date(plan.renewsAt))
        case .pastDue:
            return .pastDue
        case .readOnly:
            return VaultText.date(plan.readOnlyUntil).map(ConnectPlanRow.ending) ?? .readOnly
        case .none: return .noPlan
        case .pending: return .pending
        case .suspended: return .suspended
        case .unknown: return .unknown
        }
    }

    /// The name of a plan: "Connect Personal", "Connect Family", "Connect Team".
    static func planName(_ plan: String?) -> String {
        switch plan {
        case "personal": "Connect Personal"
        case "family": "Connect Family"
        case "team": "Connect Team"
        default: title
        }
    }

    /// A day as the row shows it: "3 Dec 2026". English, as every text of the app.
    static func day(_ date: Date, timeZone: TimeZone = .current) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = timeZone
        formatter.dateFormat = "d MMM yyyy"
        return formatter.string(from: date)
    }

    func value(timeZone: TimeZone = .current) -> String {
        switch self {
        case .checking: "Checking"
        case .unavailable: "Not available"
        case .notOnConnect: "Not on Connect"
        case .removed: "Removed from the account"
        case .joinAgain: "Join the account again"
        case .active(let plan, let renews):
            renews.map { "\(Self.planName(plan)) · renews \(Self.day($0, timeZone: timeZone))" } ?? Self.planName(plan)
        case .family(let active, let of): "Connect Family · \(active) of \(of) people"
        case .pastDue: "Past due"
        case .ending(let date): "Ends \(Self.day(date, timeZone: timeZone))"
        case .noPlan: "No plan"
        case .pending: "Pending"
        case .suspended: "Suspended"
        case .readOnly: "Read only"
        case .unknown: "Unknown"
        }
    }

    /// Whether this iPhone is on an account in this state: only then does the row say where the
    /// plan is managed. Without an account the iPhone says nothing more (no call to action).
    var isOnAccount: Bool {
        switch self {
        case .active, .family, .pastDue, .ending, .noPlan, .pending, .suspended, .readOnly, .unknown: true
        case .checking, .unavailable, .notOnConnect, .removed, .joinAgain: false
        }
    }

    /// The whole row for `status`. The devices that are not verified have their own line
    /// (`ConnectDevicesText`), next to the account's control.
    static func content(_ status: ConnectStatus?, failed: Bool = false, timeZone: TimeZone = .current) -> Content {
        let row = of(status, failed: failed)
        var lines: [String] = []
        if row.isOnAccount { lines.append(managedLine) }
        if row == .removed { lines.append(removedLine) }
        if row == .joinAgain { lines.append(joinAgainLine) }
        return Content(title: title, value: row.value(timeZone: timeZone), lines: lines)
    }
}

/// The pages of the site that the app links (Settings > Help and about). App Review Guideline 5.1.1(i)
/// asks for the privacy policy inside the app, and 1.5 for an easy way to reach us. They lead to no
/// price and no purchase (3.1). `scripts/tests/test_app_store_links.py` checks that the site has them.
enum AppLinks {
    static let privacyPolicy = URL(string: "https://apassy.wyderka.cc/privacy")!
    static let support = URL(string: "https://apassy.wyderka.cc/support")!
}

/// "Leave the account" in Settings > Apassy Connect (plan s7 unit I3): one quiet line for the
/// devices of the account that this iPhone could not verify, and the one control "Forget This
/// iPhone…". Leaving an account is no purchase action (plan section 6); no text here names a plan, a
/// price, or a purchase.
enum ConnectDevicesText {
    static let header = "Apassy Connect"
    static let forgetButton = "Forget This iPhone…"
    static let confirmTitle = "Forget This iPhone?"
    static let confirmButton = "Forget This iPhone"
    /// The message of the confirmation while this iPhone is a device of the account.
    static let confirmOnAccount =
        "This iPhone forgets its Apassy Connect account and its account key. This does not delete the account. Your Mac lists this iPhone until you remove it there. To join again, use a new code from Apassy on your Mac."
    /// The message of the confirmation after the removal.
    static let confirmRemoved =
        "This iPhone forgets its Apassy Connect account and its account key. To join an account again, use a new code from Apassy on your Mac."
    /// The message of the confirmation for an account file of an earlier version.
    static let confirmJoinAgain =
        "This iPhone forgets the account file of an earlier version of Apassy and its account key. Nothing changes at Connect. To join again, use a new code from Apassy on your Mac."
    /// The footer while the section shows.
    static let footer = "Your vaults and your Self-hosted connections stay on this iPhone."
    /// Where the account is deleted: text, no link. `connect_forget` asks nothing of Connect.
    static let accountStaysLine =
        "Forgetting this iPhone does not delete the account. Delete it on your Mac, in Settings > Apassy Connect."
    /// After a forget that failed.
    static let forgetFailed = "This iPhone could not forget the account. Try again."
    /// When the signed device list of Connect did not verify (`list_verified: false`): no device is
    /// verified, and the core kept what it knew.
    static let listNotVerifiedLine = "Apassy could not verify the device list from Connect. Nothing was changed."

    /// Whether the section shows: only on an account (also a removed one, and an account file of an
    /// earlier version). Without an account the iPhone shows nothing here: no call to action.
    static func shows(_ status: ConnectStatus?) -> Bool { status?.state == .account }

    /// The line of a state that only "Forget This iPhone…" ends: an account file of an earlier
    /// version, or a removal. Nil otherwise.
    static func stateLine(_ status: ConnectStatus?) -> String? {
        guard let status else { return nil }
        if status.joinAgain { return ConnectPlanRow.joinAgainLine }
        if status.removed { return ConnectPlanRow.removedLine }
        return nil
    }

    /// `accountStaysLine`, or nil when the account may be gone already (this iPhone was removed).
    static func deletionLine(_ status: ConnectStatus?) -> String? {
        guard let status, status.state == .account, !status.removed else { return nil }
        return accountStaysLine
    }

    /// "1 device of the account is not verified. Check Apassy on your Mac.", or nil when every
    /// device is verified. When the device list itself did not verify, `listNotVerifiedLine` in its
    /// place. After a removal the list is not the iPhone's any more: nil.
    static func notVerifiedLine(_ status: ConnectStatus?) -> String? {
        guard let status, status.state == .account, !status.removed, !status.joinAgain else { return nil }
        if status.listVerified == false { return listNotVerifiedLine }
        let count = status.unverifiedDevices.count
        switch count {
        case 0: return nil
        case 1: return "1 device of the account is not verified. Check Apassy on your Mac."
        default: return "\(count) devices of the account are not verified. Check Apassy on your Mac."
        }
    }

    /// The message of the confirmation for `status`.
    static func confirmMessage(_ status: ConnectStatus?) -> String {
        if status?.joinAgain == true { return confirmJoinAgain }
        return status?.removed == true ? confirmRemoved : confirmOnAccount
    }
}

/// The end of the free approvals through the hosted relay (plan s7 section 5, R3): the hosted relay
/// answers the questions, the feed, and the push of the team with 410, and the core calls it no
/// more. One calm state in the place of "Requests": no price, no link, nothing to buy.
enum RelayEndedNotice {
    /// The value of the row "Requests".
    static let value = "Ended"
    static let line =
        "Approvals through apassy-relay.wyderka.cc have ended. Pair this iPhone again from Apassy on your Mac."
}

/// The row "Mac connection" of Settings > Devices and requests (plan s7 unit I1): how this
/// iPhone reaches its Mac now. Apassy Connect shows only when the core reports its dial (unit I2).
enum MacReach: Equatable, CaseIterable {
    case tailscale
    case connect
    case wifi

    var word: String {
        switch self {
        case .tailscale: "Tailscale"
        case .connect: "Apassy Connect"
        case .wifi: "Wi-Fi"
        }
    }

    /// The quiet line of the dial when no route is in use through it (section 5.15): "Mac is offline"
    /// (`mac_offline`) or no way through Connect (`not_on_connect`); nil for every other state: only
    /// `unreachableLine` names those. No hint, no plan, no purchase.
    static func dialLine(_ connect: ConnectStatus?) -> String? {
        guard let connect, !connect.dialRoute, !connect.removed else { return nil }
        switch connect.dialState {
        case .macOffline: return "Mac is offline"
        case .notOnConnect: return "Not through Apassy Connect"
        case .unused, .connected, .limit, .unreachable, .refused, .unknown: return nil
        }
    }

    /// Why `mac` (nil: "your Mac") does not answer, from the state of the dial. Nil when the dial
    /// gives no reason: the caller then asks for Tailscale. No plan, no price, no purchase.
    static func unreachableLine(mac: String?, connect: ConnectStatus?, managed: Bool = false) -> String? {
        guard let connect else { return nil }
        let name = mac ?? "your Mac"
        switch connect.dialState {
        case .unused, .connected, .unknown: return nil
        case .macOffline: return "\(mac ?? "Your Mac") is offline. Open Apassy there and unlock the vault."
        case .notOnConnect:
            // Tailscale is no route of the account.
            if managed { return nil }
            return connect.state == .none
                ? "Turn on Tailscale, or join the Connect account of \(name) in Settings."
                : "Apassy Connect does not reach \(name) now. Turn on Tailscale."
        case .limit: return "Apassy Connect is busy. Try again in a minute."
        case .unreachable: return "Apassy Connect does not answer. Check the internet connection."
        case .refused: return "Apassy Connect refused this iPhone. Check Apassy on your Mac."
        }
    }

    /// The text of a pairing whose node did not answer. `dials`: its link carries the Connect route,
    /// so the core tried the dial, and its state is read now. Without that route only Tailscale helps.
    static func unreachableNote(mac: String?, dials: Bool, service: any VaultService) async -> String {
        let connect = dials ? (try? await service.connectStatus()) : nil
        return unreachableLine(mac: mac, connect: connect)
            ?? "Turn on Tailscale on this iPhone to reach \(mac ?? "your Mac"), then try again."
    }

    /// The value of "Mac connection": "Tailscale, Wi-Fi", or nil when no route reaches a Mac.
    static func line(_ routes: [MacReach]) -> String? {
        let ordered = allCases.filter(routes.contains)
        return ordered.isEmpty ? nil : ordered.map(\.word).joined(separator: ", ")
    }

    /// The routes: Tailscale for a vault or a questions team on a node (the relay inside the Mac
    /// app, over the tailnet) while the tailnet reaches it, Apassy Connect in its place when the core
    /// dials through it (`dial_route`: the tailnet did not answer), Wi-Fi for a paired companion.
    static func routes(
        vaults: [VaultEntry], questionRoutes: [DeviceRoute], wifiPaired: Bool, connect: ConnectStatus?
    ) -> [MacReach] {
        var routes: [MacReach] = []
        let onNode =
            vaults.contains(where: \.isNode)
            || questionRoutes.contains { if case .viaYourMac = $0 { true } else { false } }
        let dialing = connect?.state == .account && connect?.removed != true && connect?.dialRoute == true
        if dialing {
            routes.append(.connect)
        } else if onNode {
            routes.append(.tailscale)
        }
        if wifiPaired { routes.append(.wifi) }
        return routes
    }
}

// MARK: - Removing a vault

/// What a removal of a vault from this iPhone can lose for good, and the texts that say it.
enum RemovalLoss: Equatable {
    /// The vault is on the relay or in iCloud Drive, as this iPhone has it.
    case nothing
    /// The iCloud file may miss the newest changes of this iPhone.
    case newestChanges
    /// No other copy that Apassy knows.
    case onlyCopy

    func message(name: String) -> String {
        switch self {
        case .nothing: ""
        case .newestChanges: "The newest changes may be missing in iCloud. Nobody can restore them."
        case .onlyCopy: "This deletes the only copy of “\(name)”. Nobody can restore it."
        }
    }

    /// What goes, what stays and where: one text for the row and for its question, so they never differ.
    /// A removal deletes nothing outside this iPhone; only a relay forgets this iPhone as a device.
    func effect(of vault: VaultEntry, state: SyncStatus.State?) -> String {
        guard self != .onlyCopy else { return message(name: vault.name) }
        var parts = ["This removes the vault from this iPhone and its saved passphrase."]
        if vault.isICloud {
            parts.append("The file in iCloud Drive stays.")
            if self == .newestChanges { parts.append(message(name: vault.name)) }
            return parts.joined(separator: " ")
        }
        if state == .removed {
            parts.append("Apassy cannot check that another copy exists.")
        } else if vault.isConnect {
            parts.append("The copy on Apassy Connect stays.")
        } else if vault.isNode {
            parts.append("The copy on your Mac stays.")
        } else {
            parts.append("The copy on the server stays.")
        }
        parts.append("Changes that did not sync are lost.")
        return parts.joined(separator: " ")
    }

    /// Under the error of a removal that the service did not answer.
    static func forcedEffect(of vault: VaultEntry) -> String {
        "Remove anyway deletes the vault on this iPhone."
            + (vault.isRelay && !vault.isConnect
                ? " The server lists this iPhone until a Mac removes it." : "")
    }

    /// The reason in the Face ID and passphrase prompt.
    func ownerReason(name: String) -> String {
        self == .onlyCopy ? "Delete the only copy of “\(name)”" : "Remove “\(name)” without its newest changes"
    }

    func title(name: String) -> String {
        self == .onlyCopy ? "Delete “\(name)”?" : "Remove “\(name)” from this iPhone?"
    }

    var button: String {
        switch self {
        case .nothing: "Remove"
        case .newestChanges: "Remove anyway"
        case .onlyCopy: "Delete the only copy"
        }
    }
}
