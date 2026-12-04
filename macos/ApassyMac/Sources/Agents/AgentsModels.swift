import Foundation

/// `state.areas.agents`: the counts of the sidebar, and a new token that waits for its
/// sheet (never its value).
struct AgentsSummary: Codable, Sendable, Equatable {
    struct Fresh: Codable, Sendable, Equatable {
        var agentName: String
        var rotated: Bool
    }

    var active: Int
    var expired: Int
    var fresh: Fresh?
}

/// `agents`: the agents of every Mac of the vault and the remote access of this Mac.
struct AgentsListing: Codable, Sendable {
    var environments: [AgentEnvironment]
    var agents: [AgentRow]
    var remoteAccess: RemoteAccess?
}

struct AgentEnvironment: Codable, Sendable, Identifiable {
    var key: String
    var name: String
    var thisMac: Bool
    /// "Remote access off · 1 min ago", "Last report 1 Nov", "Never reported".
    var detail: String
    /// Why its agents do not show: "Update Apassy to see …".
    var note: String?
    var neverReported: Bool

    var id: String { key }
}

struct AgentRow: Codable, Sendable, Identifiable, Hashable {
    var key: String
    /// The agent of this Mac; nil for an agent of another Mac.
    var id: UInt64?
    var env: String
    var name: String
    /// "claude", "codex", "t3", or "other".
    var client: String
    var remote: Bool
    /// "Waits for you", "Active now", "25 min ago", or "—".
    var status: String
    var tone: String
    var projects: [String]
    var runsToday: String
    var asks: String
    var asksOften: Bool
    var lastActive: UInt64?
    var disconnected: Bool
}

struct RemoteAccess: Codable, Sendable {
    struct Problem: Codable, Sendable {
        var line: String
        var tone: String
        var button: Fix?
    }

    /// The way out of a problem: a page of Tailscale (`link`), or a backend `action`.
    struct Fix: Codable, Sendable {
        var label: String
        var link: String?
        var action: String?
        var port: UInt64?
    }

    struct ConnectRoute: Codable, Sendable {
        var on: Bool
        var enabled: Bool
        var line: String
        var tone: String
        var address: String?
        var certificate: String?
    }

    var on: Bool
    var enabled: Bool
    var reading: Bool
    var address: String?
    var problem: Problem?
    var noRemoteAgents: Bool
    var connect: ConnectRoute?
    var help: [String]
    var connectHelp: [String]
}

/// `agent`: the page of one agent.
struct AgentDetail: Codable, Sendable {
    struct Tile: Codable, Sendable, Hashable {
        var label: String
        var value: String
        var share: String?
    }

    struct Run: Codable, Sendable, Hashable {
        var at: UInt64
        var first: String
        var mono: Bool
        var second: String
        var mark: String
    }

    struct CanSee: Codable, Sendable {
        var all: Bool
        var nothing: Bool
        var rows: [SeeRow]
    }

    struct SeeRow: Codable, Sendable, Hashable {
        var item: UInt64
        var name: String
        /// "only", "never", or "always_ask".
        var kind: String
    }

    struct Program: Codable, Sendable, Hashable {
        var id: UInt64
        var path: String
        var command: String
        var project: String
    }

    var key: String
    var id: UInt64?
    var name: String
    var client: String
    var remote: Bool
    var envName: String
    var thisMac: Bool
    var line: String
    var help: [String]
    var tiles: [Tile]
    var runs: [Run]
    var canSee: CanSee?
    var programs: [Program]
    var projects: [String]
    var connectedAt: UInt64?
    var lastActive: UInt64?
    var disconnected: Bool
    var tokenExpired: Bool
    var tokenEnd: UInt64?
    var tokenLifetimeDays: UInt32?
    var note: String
    var editable: Bool
    var canRotate: Bool
}

/// `agent_token`: the new token, shown one time. Only the token sheet keeps it.
struct FreshToken: Codable, Sendable {
    var agentName: String
    var rotated: Bool
    var host: String
    var token: String
    var config: String
    var launchCommand: String?
}

/// `agent_token_status`: the save of the host settings and the first use.
struct TokenStatus: Codable, Sendable, Equatable {
    var host: String
    var setupHost: String
    var busy: Bool
    var saved: Bool
    var error: String?
    var firstUse: Bool
}

/// `agent_choices`: the active credentials and which ones the agent sees.
struct AgentChoices: Codable, Sendable {
    struct Item: Codable, Sendable, Identifiable, Hashable {
        var id: UInt64
        var name: String
        var kind: String
        var service: String
        var chosen: Bool
    }

    var items: [Item]
}

/// `agents_activity`: runs, connections, and changes of remote access, newest first.
struct ActivityListing: Codable, Sendable {
    var events: [ActivityEvent]
    var more: Bool
}

struct ActivityEvent: Codable, Sendable, Identifiable, Hashable {
    var key: String
    var at: UInt64
    var envName: String
    var thisMac: Bool
    var agent: String?
    var remoteAgent: Bool
    var kind: String
    var connection: Bool
    var run: Bool
    var credential: String?
    var production: Bool
    var project: String
    var outcome: String
    /// "waits", "denied", "allowed_bouncer", "allowed", or "neutral".
    var mark: String
    var denied: Bool
    var relayRun: UInt64?
    var command: String

    var id: String { key }
    var date: Date { AgentsTime.date(at) }
}

/// `agents_activity_requests`: the proxied requests of one cloud run.
struct ProxyRequests: Codable, Sendable {
    struct Request: Codable, Sendable, Hashable {
        var at: UInt64
        var method: String
        var host: String
        var result: String
        var refused: Bool
    }

    var requests: [Request]
}

/// The clients of "Connect an Agent", as `ConnectHost` of the backend.
enum AgentClient: String, CaseIterable, Identifiable, Sendable {
    case claude, codex, t3, other

    var id: String { rawValue }

    init(id: String) { self = AgentClient(rawValue: id) ?? .other }

    var name: String {
        switch self {
        case .claude: "Claude Code"
        case .codex: "Codex"
        case .t3: "T3 Code"
        case .other: "Other MCP Client"
        }
    }

    /// The name of a new agent of this client.
    var agentName: String {
        switch self {
        case .other: "Other agent"
        default: name
        }
    }

    var detail: String {
        switch self {
        case .claude, .codex: "MCP server and prompt hook"
        case .t3: "Through Claude Code or Codex"
        case .other: "Token and MCP configuration, also remote"
        }
    }
}

/// Unix seconds of the backend as dates.
enum AgentsTime {
    static func date(_ seconds: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(seconds)) }
}
