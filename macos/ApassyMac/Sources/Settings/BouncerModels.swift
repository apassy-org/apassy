import Foundation

/// `bouncer`: everything Settings › Bouncer shows (`src/desktop/headless/bouncer.rs`).
/// A part the backend cannot show is nil: `runsOn` and `learning` while locked, `brain`
/// without a model server, `reasons` before the first question.
struct BouncerData: Codable, Equatable, Sendable {
    struct Tagged: Codable, Equatable, Sendable, Hashable {
        var text: String
        var tone: String
    }

    struct Option: Codable, Equatable, Sendable, Hashable {
        var code: String
        var label: String
    }

    /// Where the bouncer brain runs (ADR 0035).
    struct RunsOn: Codable, Equatable, Sendable {
        struct Problem: Codable, Equatable, Sendable {
            var headline: String
            var reason: String?
        }

        /// The hosting row did not load.
        var error: String?
        /// `this_mac`, `own_server`, or `connect`.
        var kind: String?
        var title: String?
        /// The host name of a server and that the gate stays here; never the token.
        var note: String?
        /// The chosen host cannot be used: the brain runs on this Mac.
        var problem: Problem?
        var thisMac: String?
    }

    /// The model server on this Mac, or the state of the owner's server.
    struct Brain: Codable, Equatable, Sendable {
        struct Progress: Codable, Equatable, Sendable {
            var step: Int
            var of: Int
            var label: String
        }

        struct Start: Codable, Equatable, Sendable {
            var value: String
            var options: [Option]
        }

        struct Idle: Codable, Equatable, Sendable {
            var value: Int
            var options: [Int]
        }

        struct Commands: Codable, Equatable, Sendable {
            var label: String
            var text: String
        }

        struct LaunchAgent: Codable, Equatable, Sendable, Hashable {
            var text: String
            var commands: String
        }

        var state: String
        var tone: String
        var note: String?
        /// It starts or installs: the view reads it again each second.
        var busy: Bool
        /// `start`, `stop`, `install`, or `cancel_install`.
        var action: String?
        var installHelp: String?
        var progress: Progress?
        var warnings: [Tagged]
        var envNote: String?
        /// Nil while the owner's server runs the brain.
        var start: Start?
        var idle: Idle?
        /// Terminal commands of the install (no secret).
        var commands: Commands?
        var launchAgents: [LaunchAgent]
        var log: String
        var installLog: String
    }

    struct Reasons: Codable, Equatable, Sendable {
        struct Row: Codable, Equatable, Sendable, Hashable {
            var reason: String
            var count: Int
        }

        var summary: String
        var rows: [Row]
    }

    struct Today: Codable, Equatable, Sendable {
        var allowed: Int?
        var asked: Int?
        var failed: Int?
        var help: String?
        var error: String?
    }

    struct Learning: Codable, Equatable, Sendable {
        struct Week: Codable, Equatable, Sendable {
            var total: Int
            var bouncer: Int
            var pattern: Int
            var answer: Int
        }

        struct Pattern: Codable, Equatable, Sendable, Identifiable, Hashable {
            var id: UInt64
            var display: String
            var state: String
            var tone: String
            var meta: String
        }

        struct Proposal: Codable, Equatable, Sendable {
            var text: String
            var detail: String
            var valid: Bool
            var apply: String
        }

        struct Calibration: Codable, Equatable, Sendable {
            var level: String
            var since: String
            var custom: Bool
            var proposal: Proposal?
        }

        struct Models: Codable, Equatable, Sendable {
            var candidateLines: [String]
            var candidate: String?
            var canPromote: Bool
            var warning: String?
            var placing: String?
            var upload: Bool
            var canUpload: Bool
            var trainingLines: [String]
            var training: Bool
            var canTrain: Bool
            var activeLines: [String]
            var activeWarning: String?
            var rollBack: String?
        }

        var error: String?
        var empty: Bool?
        var week: Week?
        var activePatterns: Int?
        var learningPatterns: Int?
        var patterns: [Pattern]?
        var calibration: Calibration?
        var models: Models?
    }

    var runsOn: RunsOn?
    var brain: Brain?
    /// The broker takes no agent requests, or has no address of the brain.
    var broker: Tagged?
    var reasons: Reasons?
    var today: Today?
    var learning: Learning?
}

/// `bouncer_hosting_continue`: the consent screen of "Use My Server".
struct BouncerConsent: Codable, Equatable, Sendable {
    var title: String
    var lead: String
    var sent: [String]
    var neverSent: [String]
    var warning: String
    var note: String
}

/// `bouncer_hosting_open`: the start commands of the server (they hold no token).
struct BouncerHostingStart: Codable, Equatable, Sendable {
    var commands: String
}
