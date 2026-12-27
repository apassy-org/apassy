public enum RemoteDomain {
    public static let readOperations: Set<String> = ["remote", "remote_visibility"]
    public static let startForInstalledApp = true
}

public struct RemoteSnapshot: Codable, Equatable, Sendable {
    public let available: Bool
    public let unlocked: Bool
    public let routeOn: Bool
    public let starting: Bool
    public let running: Bool
    public let loaded: Bool
    public let address: String?
    public let problem: Problem?
    public let agents: [Agent]
    /// The route of remote access. Nil: the owner chose none, and remote access is off.
    public var route: Route? = nil
    public var connect: Connect? = nil

    public enum Route: String, Codable, CaseIterable, Identifiable, Sendable {
        case connect, funnel

        public var id: String { rawValue }
    }

    /// The Apassy Connect route: the account of this Mac and the tunnel.
    public struct Connect: Codable, Equatable, Sendable {
        /// This Mac has an account.
        public let available: Bool
        public let state: State
        public var why: String? = nil
        /// Why Connect does not work now. Nil while the account still opens.
        public var reason: Reason? = nil
        /// Why agents cannot use the address yet.
        public var certificate: String? = nil
        /// The text of the core while an order for the certificate runs.
        public static let certificateOnItsWay = "the certificate is on its way"

        public enum Reason: String, Codable, CaseIterable, Sendable {
            case noAccount = "no_account"
            case noPlan = "no_plan"
            case signedOut = "signed_out"
            case offline
            case tooManyMacs = "too_many_macs"
            case keyInOtherVault = "key_in_other_vault"
            case removed, failed, unknown

            // A reason of a newer core must not fail the whole snapshot.
            public init(from decoder: any Decoder) throws {
                let raw = try decoder.singleValueContainer().decode(String.self)
                self = Self(rawValue: raw) ?? .unknown
            }
        }

        public enum State: String, Codable, Sendable {
            case off, connecting, on, reconnecting
            case notOnConnect = "not_on_connect"
        }
    }

    public struct Agent: Codable, Equatable, Identifiable, Sendable {
        public let id: UInt64
        public let name: String
        public var lastUsedAt: UInt64? = nil

        enum CodingKeys: String, CodingKey {
            case id, name
            case lastUsedAt = "last_used_at"
        }
    }

    public struct Problem: Codable, Equatable, Sendable {
        public let kind: Kind
        public var message: String? = nil
        public var link: String? = nil
        public var port: UInt16? = nil
        public var alternative: UInt16? = nil

        public enum Kind: String, Codable, Sendable {
            case notInstalled = "not_installed"
            case notConnected = "not_connected"
            case policy
            case portTaken = "port_taken"
            case httpsPublic = "https_public"
            case failed
        }

        public var preventsEnable: Bool {
            kind == .notInstalled || kind == .notConnected || kind == .policy || kind == .portTaken
        }
    }

    enum CodingKeys: String, CodingKey {
        case available, unlocked, starting, running, loaded, address, problem, agents, route, connect
        case routeOn = "route_on"
    }

    /// The route that the page shows: the owner's choice, else Funnel. Connect has no public
    /// addresses for cloud agents yet, so the page never preselects it.
    public var shownRoute: Route { route ?? .funnel }

    /// The address that a cloud agent can use now.
    public var shownAddress: String? {
        guard !starting, problem(on: shownRoute) == nil else { return nil }
        if shownRoute == .connect {
            guard let connect, connect.state == .on, connect.reason == nil, connect.certificate == nil else { return nil }
        }
        return address
    }

    /// The Connect row of the page: one short line, with details in the tooltip.
    public struct ConnectNote: Equatable, Sendable {
        public enum Action: Equatable, Sendable {
            case openSettings, checkAgain, useFunnel
        }

        public let line: String
        public var help: String? = nil
        public var action: Action? = nil
        public var isProblem = false
    }

    /// Nil: Connect is not the agents' route, or it works and the address says the rest.
    public var connectNote: ConnectNote? {
        guard route == .connect, let connect else { return nil }
        if let reason = connect.reason { return reason.note(why: connect.why) }
        if !connect.available { return Connect.Reason.noAccount.note(why: nil) }
        if connect.state == .notOnConnect { return Connect.Reason.noPlan.note(why: nil) }
        guard routeOn else { return nil }
        switch connect.state {
        case .connecting: return ConnectNote(line: "Connecting…")
        case .reconnecting: return ConnectNote(line: "Reconnecting…", help: connect.why)
        case .on where shownAddress == nil:
            if connect.certificate == Connect.certificateOnItsWay {
                return ConnectNote(line: "Getting a certificate…", help: "The address appears when it arrives.")
            }
            // The order failed, or there is no name. Offer the route that works for cloud agents.
            let why = connect.certificate.map { "\(Self.funnelNeeded) Connect says: \($0)." }
            return ConnectNote(line: "No public address yet.", help: why ?? Self.funnelNeeded, action: .useFunnel)
        default: return nil
        }
    }

    public static let funnelNeeded = "Cloud agents need Tailscale Funnel for now."

    /// The problem of `route`. Connect does not use Tailscale, so Tailscale's problems are not its own.
    public func problem(on route: Route) -> Problem? {
        problem.flatMap { route == .funnel || $0.kind == .failed ? $0 : nil }
    }

    /// Remote access can go on through `route`.
    public func canEnable(on route: Route) -> Bool {
        switch route {
        case .funnel: loaded && problem?.preventsEnable != true
        case .connect: loaded && connect?.available == true && connect?.state != .notOnConnect
        }
    }
}

private extension RemoteSnapshot.Connect.Reason {
    func note(why: String?) -> RemoteSnapshot.ConnectNote {
        switch self {
        case .noAccount:
            .init(line: "No Apassy Connect account.", action: .openSettings, isProblem: true)
        case .noPlan:
            .init(line: "Your plan has no remote access.", action: .openSettings, isProblem: true)
        case .signedOut:
            .init(line: "Apassy Connect is signed out.", action: .openSettings, isProblem: true)
        case .offline:
            .init(line: "Apassy Connect does not answer.", help: why, action: .checkAgain, isProblem: true)
        case .tooManyMacs:
            .init(line: "Too many Macs on this account.", help: "Remove a computer in Settings › Connect.",
                  action: .openSettings, isProblem: true)
        case .keyInOtherVault:
            .init(line: "The Connect key is in another vault.",
                  help: "Unlock the vault that you used with Apassy Connect, then switch back.", isProblem: true)
        case .removed:
            .init(line: "This Mac was removed from the account.", action: .openSettings, isProblem: true)
        case .failed, .unknown:
            .init(line: "Apassy Connect did not accept this Mac.", help: why, action: .checkAgain, isProblem: true)
        }
    }
}

struct RemoteRequest: Codable, Sendable {
    let op: String
    var id: UInt64? = nil
    var port: UInt16? = nil
    var visible: Bool? = nil
    var route: RemoteSnapshot.Route? = nil
    var seen: String? = nil
    var wanted: [UInt64]? = nil
}

public struct RemoteCredential: Identifiable, Codable, Equatable, Sendable {
    public let id: UInt64
    public let name: String
    public let kind: CredentialKind
    public let chosen: Bool
    public let fixed: Bool
}

struct RemoteCredentials: Codable, Sendable {
    let seen: String
    let restricted: Bool
    let items: [RemoteCredential]
}

struct RemoteMutation: Decodable, Sendable {
    let restart: Bool?
}
