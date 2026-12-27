import Foundation

/// The switch Requests of one device.
public enum RequestsSwitch: String, Codable, Sendable {
    case on, off, unknown

    // A word of a newer core must not fail the whole snapshot.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

/// A device of the account that asks for the requests of the open vault. The name is a label of that
/// device; only the fingerprint of the account key that signed the ask identifies it.
public struct DeviceAsk: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let kind: DeviceKind
    /// The vault trusts the device already, with the same keys.
    public let existing: Bool
    /// Of the account key that sent the ask. For a watch that is the key of its iPhone.
    public let fingerprint: String
    /// Names exactly this ask with its name, kind, and all of its keys. The core gets it back as it is.
    public let revision: String
    /// The device of the account that asks. Nil: not known, or a watch.
    public var accountDevice: String? = nil

    enum CodingKeys: String, CodingKey {
        case id, name, kind, existing, fingerprint, revision
        case accountDevice = "account_device"
    }

    /// The ask that the owner saw. `accountDevice` can arrive later and changes nothing about it.
    func isSameAsk(as other: Self) -> Bool {
        id == other.id && fingerprint == other.fingerprint && revision == other.revision
    }
}

public extension DevicesSnapshot {
    /// The rows of the list. A device of the account that asks shows once, as its ask.
    var listed: [DeviceRow] {
        let asking = askingAccountDevices
        return devices.filter { row in
            !row.id.hasPrefix("account:") || !asking.contains(String(row.id.dropFirst("account:".count)))
        }
    }

    /// The account devices behind the asks. The ask of a watch comes from its iPhone and is none.
    internal var askingAccountDevices: Set<String> {
        Set((asks ?? []).filter { $0.kind != .watch }.compactMap(\.accountDevice))
    }
}

public struct DeviceMove: Codable, Equatable, Sendable {
    public let ready: Bool
    /// The names of the devices on which Apassy must open first.
    public let missing: [String]
}

/// How the requests of the open vault come to this Mac.
public struct RequestsHere: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable {
        case off, waiting, on, removed, unknown
        case thisMac = "this_mac"
        case noAccount = "no_account"

        public init(from decoder: any Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .unknown
        }
    }

    /// What a Mac with the state `waiting` waits for.
    public enum WaitsFor: String, Codable, Sendable {
        /// The owner must allow this Mac on the other one.
        case approval
        /// This Mac is allowed. The rest comes with a next sync.
        case sync
        case unknown

        public init(from decoder: any Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .unknown
        }
    }

    public let state: State
    public var waitingFor: WaitsFor? = nil

    enum CodingKeys: String, CodingKey {
        case state
        case waitingFor = "waiting_for"
    }

    /// An ask that is allowed already has nothing to take back. The core keeps the key of the ask, so an
    /// allowance that crosses the cancel wins and the requests come here.
    public var canStopAsking: Bool { state == .waiting && waitingFor != .sync }
}

/// The two ways to set up devices. Nothing is between them: Apassy Connect never names Tailscale, a
/// relay, or an address.
public enum DeviceSetup: String, CaseIterable, Identifiable, Sendable {
    case connect
    case selfHosted = "self_hosted"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .connect: "Apassy Connect"
        case .selfHosted: "Self-hosted"
        }
    }

    public var summary: String {
        switch self {
        case .connect: "Your account connects the devices. There is nothing else to set up."
        case .selfHosted: "You run the connection yourself, with Tailscale or a relay."
        }
    }

    /// The setup that the texts of the list use. An account that is closed or cannot be reached is
    /// still an account. Nil: the account is not read yet, so no text names the other setup.
    public static func current(account state: String?) -> Self {
        switch state {
        case "none", "unsupported": .selfHosted
        default: .connect
        }
    }

    /// What Add Device… shows first. Without an account it is Apassy Connect, except for an owner who
    /// has a paired device already or whose app has no accounts.
    public static func suggested(account state: String?, devices: DevicesSnapshot?) -> Self {
        if state == "none" {
            let paired = devices?.devices.contains { $0.requests != nil } == true || devices?.pair?.team != nil
            return paired ? .selfHosted : .connect
        }
        return current(account: state)
    }
}

/// The words for the requests of the devices. Swift decides by the code of an error.
public enum RequestsText {
    /// What a device can do when its requests are on.
    public static func scope(_ kind: DeviceKind) -> String {
        switch kind {
        case .iphone: "It can answer every request of this vault, production too."
        case .watch: "It can only allow a request once or deny it. It gets no vaults."
        case .mac, .linux: "It gets the requests of this vault."
        }
    }

    /// The help of the switch. Off is a preference that syncs, not a removal.
    public static func switchHelp(_ kind: DeviceKind) -> String {
        switch kind {
        case .iphone: "Off is not a removal. The iPhone can turn requests on again with Face ID. If it is lost, remove it."
        case .watch: "Off is not a removal. The watch can still show requests, but your Mac refuses its answers. If it is lost, remove it."
        case .mac, .linux: "Off is not a removal. The device stays paired. If it is lost, remove it."
        }
    }

    /// The line below the name of a paired device.
    public static func status(_ row: DeviceRow, now: Date = .now) -> String {
        switch row.state {
        case .removing: return "Removing…"
        case .notRemoved: return "Not removed yet"
        case .thisMac: return ""
        case .ready, .offline: break
        }
        // The core names a device by the account only when the vault does not trust it for requests.
        if row.id.hasPrefix("account:") { return "In your account" }
        if row.requests == .off { return "Requests off · Remove it if lost" }
        let what = row.kind == .watch ? "Requests only" : "Answers requests"
        guard row.state == .offline else { return what }
        guard let seen = row.lastSeen else { return "\(what) · Not seen yet" }
        let time = Date(timeIntervalSince1970: Double(seen))
        let style = Date.RelativeFormatStyle(presentation: .named)
        return "\(what) · Last seen \(style.format(min(time, now)))"
    }

    /// The line of this Mac while another Mac holds the requests. Nil: this Mac holds them, or the
    /// state is not known.
    public static func here(_ here: RequestsHere?) -> String? {
        switch here?.state {
        case nil, .thisMac, .unknown: nil
        case .noAccount, .off: "Another Mac holds the requests."
        case .waiting:
            switch here?.waitingFor {
            case .approval: "Allow this Mac in Settings › Devices on your other Mac."
            case .sync: "Allowed. The requests come after the next sync."
            case nil, .unknown: "Waiting for your other Mac"
            }
        case .on: "Gets requests from your other Mac"
        case .removed: "Your other Mac removed it from the requests."
        }
    }

    /// Why the paired devices cannot reach this Mac. The core's sentence can name Tailscale, so Apassy
    /// Connect gets its own words by the code.
    public static func problem(_ snapshot: DevicesSnapshot, setup: DeviceSetup) -> String? {
        guard let text = snapshot.problem else { return nil }
        guard setup == .connect else { return deviceDisplayText(text) }
        let general = "Your devices cannot reach this Mac now."
        guard let failure = snapshot.problemFailure, connectionCodes.contains(failure.code) else { return general }
        return "\(general) \(self.failure(failure))"
    }

    /// The failure of the list itself, for example of Try Again.
    public static func list(_ failure: DevicesFailure, setup: DeviceSetup) -> String {
        setup == .connect && connectionCodes.contains(failure.code) ? self.failure(failure) : failure.message
    }

    /// The codes of the connection of this Mac. Their messages can name Tailscale.
    private static let connectionCodes: Set<String> = ["connect_setup", "no_route", "start_failed", "start_timeout"]

    private static func noRoute(_ reason: RouteReason?) -> String {
        switch reason {
        case nil: "Apassy Connect cannot reach this Mac. Check your account."
        case .noPlan: "Your Apassy Connect plan has no remote access."
        case .signedOut: "This Mac is not signed in to Apassy Connect."
        case .offline: "Apassy Connect did not answer. Try again."
        case .tooManyMacs: "Your account has too many Macs."
        case .keyInOtherVault: "The Apassy Connect key of this Mac is in another vault."
        case .removed: "This Mac was removed from your account."
        case .failed: "Apassy Connect did not accept this Mac. Try again."
        }
    }

    /// Why the paired devices cannot move yet. Nil: they can.
    public static func missing(_ move: DeviceMove) -> String? {
        guard !move.ready else { return nil }
        let names = move.missing.map { "“\(deviceDisplayText($0))”" }
        guard let last = names.last else { return "\(openFirst), or remove any you no longer use." }
        let list = names.count == 1 ? last : "\(names.dropLast().joined(separator: ", ")) and \(last)"
        let unused = names.count == 1 ? "it if you no longer use it" : "any you no longer use"
        return "Open the latest Apassy on \(list) first, or remove \(unused)."
    }

    private static let openFirst = "Open the latest Apassy on your paired devices first"

    public static func failure(_ failure: DevicesFailure) -> String {
        switch failure.code {
        case "connect_setup": "Apassy Connect is not ready on this Mac."
        case "signed_out": "This Mac is not signed in to Apassy Connect."
        case "connect_removed": "This Mac was removed from your account."
        case "network": "Apassy Connect did not answer. Try again."
        case "no_route": noRoute(failure.reason)
        case "start_failed", "start_timeout": "This Mac did not get ready. Try again."
        case "changed": "The device or the vault changed. Look at the list again."
        case "move_first": "Move your paired devices to Apassy Connect first."
        case "not_ready": "\(openFirst), or remove any you no longer use."
        case "devices_unread": "Apassy could not read the list of your paired devices. Nothing moved. Try again."
        case "other_mac": "Another Mac holds the requests. Allow the device there."
        case "removed_here": "This Mac was removed from the requests."
        case "removing": "A device is still being removed. Try again soon."
        case "busy": "Apassy is still busy with another device. Try again soon."
        case "locked": "The vault was locked. Unlock it, then try again."
        default: deviceDisplayText(failure.message)
        }
    }
}

public extension DevicesSnapshot {
    /// The problem of this Mac as the failure that it is. Nil: there is none, or a core without codes.
    var problemFailure: DevicesFailure? {
        guard let problem, let problemCode else { return nil }
        return .init(code: problemCode, message: problem, reason: problemReason)
    }
}

public extension DevicesFailure {
    enum RequestsRecovery: Equatable, Sendable {
        case retry, account, close
    }

    /// The way out of a failed step of the requests.
    var requestsRecovery: RequestsRecovery {
        switch code {
        case "no_route" where reason == .offline || reason == .failed: .retry
        case "connect_setup", "signed_out", "connect_removed", "no_route": .account
        case "changed", "move_first", "not_ready", "other_mac", "removed_here", "locked", "no_vault": .close
        default: .retry
        }
    }
}

public extension VaultSyncRow {
    /// What this sync place means for backups. Only a sync through Apassy Connect makes a version there.
    /// A vault that left it, or that another Mac syncs through it, can still have versions: only the
    /// list of backups knows that.
    var backupNote: String? {
        switch kind {
        case .connect: "Look for its backups in Settings › Apassy Connect."
        case .folder, .relay, .off:
            "This Mac sends no new backups of this vault. Apassy Connect can still have earlier ones."
        case .unknown: nil
        }
    }
}
