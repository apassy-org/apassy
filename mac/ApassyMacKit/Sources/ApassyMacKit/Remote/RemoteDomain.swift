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
        /// Why agents cannot use the address yet.
        public var certificate: String? = nil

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

    /// The route that the page shows: the owner's choice, else Connect when a plan pays for it.
    /// Agents of an earlier use know only the address of Funnel, so they keep it.
    public func shownRoute(planActive: Bool) -> Route {
        route ?? (planActive && connect?.available == true && agents.isEmpty ? .connect : .funnel)
    }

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

extension AccountPlan {
    /// Apassy Connect carries remote access for this plan now.
    public var carriesRemoteAccess: Bool {
        ["active", "trialing", "past_due"].contains(status)
    }
}

struct RemoteRequest: Codable, Sendable {
    let op: String
    var id: UInt64? = nil
    var port: UInt16? = nil
    var visible: Bool? = nil
    var route: RemoteSnapshot.Route? = nil
}

struct RemoteMutation: Decodable, Sendable {
    let restart: Bool?
}
