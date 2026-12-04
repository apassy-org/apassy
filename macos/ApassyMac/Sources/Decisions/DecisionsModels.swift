import Foundation

// The answers of `src/desktop/headless/decisions.rs`. Keys are snake_case in JSON.

/// What Decisions adds to `state.areas`.
struct DecisionsSummary: Codable, Equatable, Sendable {
    struct WindowQuestion: Codable, Equatable, Sendable {
        var id: String
        var count: Int
        /// The answer of the owner check that runs for it: "Allow once".
        var check: String?
    }

    struct Route: Codable, Equatable, Sendable {
        var seq: UInt64
        var id: String?
    }

    var badge: Int
    var missed: Int
    var stamp: String
    var question: WindowQuestion?
    var route: Route
}

struct DecisionFact: Codable, Hashable, Sendable {
    var label: String
    var value: String
}

/// `decisions`: what waits, DecisionHistory, and the week.
struct DecisionsList: Codable, Equatable, Sendable {
    var subtitle: String
    var receiveProblem: String?
    var answered: [String]
    var notificationsOff: String?
    var waiting: [Decision]
    var access: [Decision]
    var legacy: [Decision]
    var requests: [Decision]
    var suggestions: [Decision]
    var week: DecisionWeek
    var history: DecisionHistory
    var scope: DecisionScope
}

/// One decision that waits. `kind` says which part holds its detail.
struct Decision: Codable, Hashable, Identifiable, Sendable {
    var id: String
    /// "question", "connect", "access", "legacy", "request", "suggestion", "mail_task".
    var kind: String
    var agent: String
    var remoteAgent: Bool?
    var title: String
    var subtitle: String
    var production: Bool?
    var leftMs: UInt64?
    var question: DecisionQuestion?
    var connect: DecisionConnect?
    var access: DecisionAccess?
    var legacy: DecisionLegacy?
    var request: DecisionRequest?
    var suggestion: DecisionSuggestion?
    var mail: DecisionMailTask?

    var isProduction: Bool { production ?? false }
    var isRemoteAgent: Bool { remoteAgent ?? false }
}

struct DecisionQuestion: Codable, Hashable, Sendable {
    struct Item: Codable, Hashable, Sendable {
        var name: String
        var production: Bool
        var unconfirmed: Bool
        var alwaysAsk: Bool
    }

    struct Note: Codable, Hashable, Sendable {
        var text: String
        /// "accent", "warning", "good", or "plain".
        var tone: String
    }

    struct Answers: Codable, Hashable, Sendable {
        struct Primary: Codable, Hashable, Sendable {
            var label: String
            /// "in_project" or "production".
            var answer: String
            var production: Bool
        }

        struct Classify: Codable, Hashable, Sendable {
            var name: String
            var others: Int
            var note: String?
        }

        var program: Bool
        var primary: Primary?
        var classify: Classify?
        var never: Bool
        var alwaysAsk: Bool
        var disconnect: Bool

        var hasStricter: Bool { never || alwaysAsk || disconnect }
    }

    var headline: String
    var wants: String
    var project: String
    var cloud: Bool
    var items: [Item]
    var variables: [String]
    var action: String
    var sendsTo: [String]
    var command: String
    var userRequest: String?
    var requestSource: String
    var agentRequest: String?
    var purpose: String
    var why: String?
    var everyTime: String?
    var notes: [Note]
    var answers: Answers
    var sent: String?
}

struct DecisionConnect: Codable, Hashable, Sendable {
    var code: String
    var returnsTo: String
    var local: Bool
    var warning: String
    var mac: String
}

struct DecisionAccess: Codable, Hashable, Sendable {
    var headline: String
    var line: String
    var notes: [String]
    var facts: [DecisionFact]
    var reason: String
    var localReview: String?
    var receipt: String?
    var live: Bool
    var allowOnce: Bool
}

struct DecisionLegacy: Codable, Hashable, Sendable {
    var headline: String
    var created: String
    var reason: String
}

struct DecisionRequest: Codable, Hashable, Sendable {
    struct Field: Codable, Hashable, Sendable {
        var name: String
        var envName: String?
        var secret: Bool
    }

    var headline: String
    var project: String
    /// The Mac that asks, for a request of another Mac.
    var asker: String?
    var purpose: String
    var whereToGet: String
    var domains: [String]
    var folder: String?
    var remote: Bool
    /// The fields that the agent named (ADR 0049); nil: one paste.
    var fields: [Field]?
    var note: String?
    var sent: Bool
}

struct DecisionSuggestion: Codable, Hashable, Sendable {
    struct Choice: Codable, Hashable, Sendable {
        var label: String
        var answer: String
        var needsCheck: Bool
    }

    var headline: String
    var itemKind: String
    var facts: [DecisionFact]
    var note: String
    var choices: [Choice]
    var ignoreNeedsCheck: Bool
}

struct DecisionMailTask: Codable, Hashable, Sendable {
    var pending: Bool
    var details: [DecisionFact]
}

struct DecisionWeek: Codable, Equatable, Sendable {
    struct Environment: Codable, Hashable, Sendable {
        var name: String
        var counts: String
        var note: String?
    }

    struct Agent: Codable, Hashable, Sendable {
        var name: String
        var uses: UInt64
        var source: String
    }

    var byYou: UInt64
    var automatic: UInt64
    var environments: [Environment]
    var topAgents: [Agent]
    var firstRun: Bool
    var notes: [String]
}

struct DecisionHistory: Codable, Equatable, Sendable {
    struct Group: Codable, Hashable, Sendable {
        var title: String
        var rows: [Row]
    }

    struct Row: Codable, Hashable, Identifiable, Sendable {
        var id: String
        var agent: String
        var remoteAgent: Bool
        var title: String
        var envName: String
        var outcome: String
        var denied: Bool
        var meta: String
        var reason: String
    }

    /// "all", "asked_you", "automatic", "denied".
    var filter: String
    var agent: String?
    var agents: [String]
    var noneYet: Bool
    var groups: [Group]
}

struct DecisionScope: Codable, Equatable, Sendable {
    struct Environment: Codable, Hashable, Sendable {
        var id: String
        var name: String
        var note: String?
    }

    /// "all", "this_mac", or "other:ID".
    var device: String
    var project: String?
    var environments: [Environment]
    var projects: [String]
}

/// `decision_past`: a decision of History.
struct PastDecision: Codable, Equatable, Sendable {
    struct Past: Codable, Equatable, Sendable {
        struct Row: Codable, Hashable, Sendable {
            struct Button: Codable, Hashable, Sendable {
                var label: String
                var spoken: String
            }

            var text: String
            var detail: String?
            var buttons: [Button]
        }

        var reason: String
        var note: String
        var next: [Row]
        var details: [DecisionFact]
        var command: String
    }

    var id: String
    var agent: String
    var remoteAgent: Bool
    var title: String
    var line: String
    var denied: Bool
    var facts: [DecisionFact]
    var command: String
    var request: Bool
    var feedNote: String?
    var past: Past?
}

/// `decision_request_detect`: what Apassy found in a paste, without its value.
struct DetectedCredential: Codable, Equatable, Sendable {
    var count: Int
    var line: String?
    var provider: String?
    var production: Bool?
}
