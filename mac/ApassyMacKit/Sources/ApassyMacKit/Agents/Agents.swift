import Foundation
import Synchronization

func decodeAgentValue<T: RawRepresentable>(
    _ decoder: any Decoder, fallback: T
) throws -> T where T.RawValue == String {
    T(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? fallback
}

public enum AgentHost: String, Codable, CaseIterable, Sendable {
    case claudeCode = "claude_code"
    case codex
    case t3Code = "t3_code"
    case other
    case unknown

    public init(from decoder: any Decoder) throws {
        self = try decodeAgentValue(decoder, fallback: .unknown)
    }

    public var title: String {
        switch self {
        case .claudeCode: "Claude Code"
        case .codex: "Codex"
        case .t3Code: "T3 Code"
        case .other, .unknown: "Other"
        }
    }
}

/// Where an agent runs. A token of a local agent does not work for a remote one.
public enum AgentPlace: String, CaseIterable, Identifiable, Sendable {
    case local, remote

    public var id: Self { self }
    public var title: String { self == .local ? "This Mac" : "Remote" }
}

public enum AgentState: String, Codable, Sendable {
    case settingUp = "setting_up"
    case ready
    case needsAttention = "needs_attention"
    case tokenExpired = "token_expired"
    case unknown

    public init(from decoder: any Decoder) throws {
        self = try decodeAgentValue(decoder, fallback: .unknown)
    }
}

public struct AgentSummary: Codable, Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let name: String
    public let host: AgentHost
    public let state: AgentState
    public let lastRequestAt: TimeInterval?

    enum CodingKeys: String, CodingKey {
        case id, name, host, state
        case lastRequestAt = "last_request_at"
    }
}

public struct AgentHostOption: Codable, Equatable, Identifiable, Sendable {
    public var id: AgentHost { host }
    public let host: AgentHost
    public let available: Bool
    public let reason: String?
}

public struct AgentList: Codable, Sendable {
    public let agents: [AgentSummary]
    public let hosts: [AgentHostOption]
}

public struct ChecklistStep: Codable, Equatable, Identifiable, Sendable {
    public enum Name: String, Codable, Sendable {
        case mcpServer = "mcp_server"
        case promptHook = "prompt_hook"
        case firstRequest = "first_request"
        case token
        case unknown

        public init(from decoder: any Decoder) throws {
            self = try decodeAgentValue(decoder, fallback: .unknown)
        }
    }

    public enum State: String, Codable, Sendable {
        case done, waiting, seen, failed, unknown

        public init(from decoder: any Decoder) throws {
            self = try decodeAgentValue(decoder, fallback: .unknown)
        }
    }

    public enum Reason: String, Codable, Sendable {
        case mcpMissing = "mcp_missing"
        case hookMissing = "hook_missing"
        case hookUntrusted = "hook_untrusted"
        case hooksDisabled = "hooks_disabled"
        case unknown

        public init(from decoder: any Decoder) throws {
            self = try decodeAgentValue(decoder, fallback: .unknown)
        }
    }

    public var id: Name { step }
    public let step: Name
    public let state: State
    public let reason: Reason?
    public let at: TimeInterval?
}

public struct AgentDetails: Codable, Equatable, Identifiable, Sendable {
    public struct FirstRequest: Codable, Equatable, Sendable {
        public enum Outcome: String, Codable, Sendable {
            case allowed, denied, expired, unknown

            public init(from decoder: any Decoder) throws {
                self = try decodeAgentValue(decoder, fallback: .unknown)
            }
        }

        public let at: TimeInterval
        public let credential: String
        public let outcome: Outcome
        public let logAt: TimeInterval?

        enum CodingKeys: String, CodingKey {
            case at, credential, outcome
            case logAt = "log_at"
        }
    }

    public struct Project: Codable, Equatable, Identifiable, Sendable {
        public var id: String { label }
        public let label: String
        public let requestsToday: Int
        public let lastAt: TimeInterval

        enum CodingKeys: String, CodingKey {
            case label
            case requestsToday = "requests_today"
            case lastAt = "last_at"
        }
    }

    public struct Exception: Codable, Equatable, Identifiable, Sendable {
        public enum Rule: String, Codable, Sendable {
            case never, alwaysAsk = "always_ask", only, unknown

            public init(from decoder: any Decoder) throws {
                self = try decodeAgentValue(decoder, fallback: .unknown)
            }
        }

        public let credential: String
        public let rule: Rule
        public let itemID: UInt64
        public let revision: UInt64

        public var id: String { "\(itemID):\(rule.rawValue)" }

        enum CodingKeys: String, CodingKey {
            case credential, rule, revision
            case itemID = "item_id"
        }
    }

    public let id: UInt64
    public let name: String
    public let host: AgentHost
    public let state: AgentState
    public let addedAt: TimeInterval
    public let tokenExpiresAt: TimeInterval
    public let configPath: String?
    public let checklist: [ChecklistStep]
    public let firstRequest: FirstRequest?
    public let prompt: String
    public let projects: [Project]
    public internal(set) var exceptions: [Exception]

    enum CodingKeys: String, CodingKey {
        case id, name, host, state, checklist, prompt, projects, exceptions
        case addedAt = "added_at"
        case tokenExpiresAt = "token_expires_at"
        case configPath = "config_path"
        case firstRequest = "first_request"
    }
}

public struct AgentSetupStarted: Codable, Sendable {
    public let setup: String
    public let state: SetupStatus.State
}

public struct SetupStatus: Decodable, Sendable {
    public enum State: String, Codable, Sendable {
        case checking, writing, done, failed, cancelled, unknown

        public init(from decoder: any Decoder) throws {
            self = try decodeAgentValue(decoder, fallback: .unknown)
        }
    }

    public struct Failure: Codable, Equatable, Sendable {
        public let code: String
        public let message: String
        public let reason: String?
    }

    public let state: State
    public let agentID: UInt64?
    public let error: Failure?
    public let token: AgentSetupToken?
    public let mcpCommand: String?

    enum CodingKeys: String, CodingKey {
        case state, error, token
        case agentID = "agent_id"
        case mcpCommand = "mcp_command"
    }
}

/// The setup sheet owns these bytes. Clear the bytes when the sheet closes.
public final class AgentSetupToken: Decodable, Sendable {
    private let bytes: Mutex<[UInt8]>

    public init(_ value: String) {
        bytes = Mutex(Array(value.utf8))
    }

    public var text: String {
        bytes.withLock { String(decoding: $0, as: UTF8.self) }
    }

    public func clear() {
        bytes.withLock { bytes in
            _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
            bytes.removeAll()
        }
    }

    deinit { clear() }

    public convenience init(from decoder: any Decoder) throws {
        self.init(try decoder.singleValueContainer().decode(String.self))
    }
}

public struct AgentRemoval: Codable, Sendable {
    public let removed: UInt64
    public let denied: Int
}
