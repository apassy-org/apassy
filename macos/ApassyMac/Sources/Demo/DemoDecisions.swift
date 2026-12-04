import Foundation

/// The decisions of the demo: two questions, a connect request, two credential requests,
/// a suggestion, and History. `-ApassyDemoEmpty` starts with nothing waiting and no
/// History; `-ApassyDemoQuestion` lets the floating question window show.
actor DemoDecisions: DemoArea {
    private static let arguments = ProcessInfo.processInfo.arguments
    private let started = Date()
    private var waiting: [Decision]
    private var requests: [Decision]
    private var suggestions: [Decision]
    private var groups: [DecisionHistory.Group]
    private var windowCheck: String?
    /// History's filter and agent, as the backend keeps them.
    private var filter = "all"
    private var agent: String?

    init() {
        let empty = Self.arguments.contains("-ApassyDemoEmpty")
        waiting = empty ? [] : [Self.stripe, Self.github, Self.connect]
        requests = empty ? [] : [Self.resend, Self.aws]
        suggestions = empty ? [] : [Self.openAI]
        groups = empty ? [] : Self.history
    }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        let id = request["id"].string ?? ""
        switch method {
        case "decisions":
            if let new = request["filter"].string { filter = new }
            if request["all_agents"].bool == true { agent = nil } else if let new = request["agent"].string { agent = new }
            return .encode(list())
        case "decision_answer":
            guard let decision = waiting.first(where: { $0.id == id }) else {
                return .fail("not_found", "This decision no longer waits.")
            }
            let answer = request["answer"].string ?? ""
            let guarded = ["once", "in_project", "production", "program", "development", "mark_production"]
            guard guarded.contains(answer) else {
                remove(id)
                return .ok(.null)
            }
            let action = answer == "once"
                ? "Allow once: \(decision.agent) runs \(decision.question?.command ?? "")"
                : "\(decision.question?.answers.primary?.label ?? "Allow") for \(decision.agent)"
            let then: @Sendable () async -> Void = { await self.remove(id) }
            if request["window"].bool == true {
                windowCheck = answer == "once" ? "Allow once" : decision.question?.answers.primary?.label
                return .questionCheck(action: action, then: then)
            }
            return .ownerCheck(action: action, then: then)
        case "decision_connect":
            if request["allow"].bool == true {
                return .ownerCheck(action: "Connect ChatGPT to this Mac (code 4F7-KQ2)") { await self.remove(id) }
            }
            remove(id)
            return .ok(.null)
        case "decision_request":
            remove(id)
            return .ok(.null)
        case "decision_request_detect":
            let paste = request["paste"].string ?? ""
            if paste.trimmingCharacters(in: .whitespaces).count < 8 {
                return .encode(DetectedCredential(count: 0, line: nil, provider: nil, production: nil))
            }
            return .encode(DetectedCredential(count: 1, line: "Resend API key · RESEND_API_KEY · development",
                                              provider: "Resend", production: false))
        case "decision_suggestion":
            if request["answer"].string == "development" {
                return .ownerCheck(action: "Mark OpenAI API as a development key") { await self.remove(id) }
            }
            remove(id)
            return .ok(.null)
        case "decision_access", "decision_mail_task":
            remove(id)
            return .ok(.null)
        case "decision_legacy":
            // The backend answers the new access request it made, if any.
            remove(id)
            return .ok(["id": nil])
        case "decision_past":
            guard let row = groups.flatMap(\.rows).first(where: { $0.id == id }) else {
                return .fail("not_found", "History no longer has this decision.")
            }
            return .encode(Self.past(row))
        case "decision_past_act":
            return .ownerCheck(action: "Turn on Always ask me for Stripe live") {}
        default:
            return nil
        }
    }

    func summary() async -> JSONValue {
        let questions = waiting.filter { $0.kind == "question" }
        let question: JSONValue = Self.arguments.contains("-ApassyDemoQuestion") ? questions.first.map { first in
            ["id": .string(first.id), "count": .number(Double(questions.count)), "check": JSONValue(windowCheck)]
        } ?? .null : .null
        return [
            "badge": .number(Double(waiting.count + requests.count)),
            "missed": 0,
            "stamp": .string("\(waiting.count)-\(requests.count)-\(suggestions.count)"),
            "question": question,
            "route": ["seq": 0, "id": nil],
        ]
    }

    private func remove(_ id: String) {
        waiting.removeAll { $0.id == id }
        requests.removeAll { $0.id == id }
        suggestions.removeAll { $0.id == id }
        windowCheck = nil
    }

    /// History after its filter and agent.
    private var shownGroups: [DecisionHistory.Group] {
        groups.compactMap { group in
            let rows = group.rows.filter { row in
                let kept = switch filter {
                case "denied": row.denied
                case "asked_you": row.outcome.hasSuffix("by you")
                case "automatic": row.outcome.hasSuffix("by bouncer")
                default: true
                }
                return kept && (agent == nil || row.agent == agent)
            }
            return rows.isEmpty ? nil : DecisionHistory.Group(title: group.title, rows: rows)
        }
    }

    private func list() -> DecisionsList {
        // Each wait ends five minutes (and some seconds) after the demo started.
        let left = { (seconds: Double) -> UInt64 in
            UInt64(max(0, seconds - Date().timeIntervalSince(self.started)) * 1000)
        }
        let timed = { (decision: Decision, seconds: Double) -> Decision in
            var decision = decision
            decision.leftMs = left(seconds)
            return decision
        }
        let empty = groups.isEmpty
        return DecisionsList(
            subtitle: empty ? "0 by you · 0 automatic this week" : "12 by you · 148 automatic this week",
            receiveProblem: nil,
            answered: [],
            notificationsOff: nil,
            waiting: waiting.map { timed($0, $0.id == "run:1" ? 272 : $0.id == "run:2" ? 236 : 191) },
            access: [],
            legacy: [],
            requests: requests,
            suggestions: suggestions,
            week: DecisionWeek(
                byYou: empty ? 0 : 12, automatic: empty ? 0 : 148,
                environments: empty ? [] : [
                    .init(name: "This Mac", counts: "9 by you · 120 automatic", note: nil),
                    .init(name: "Mac mini", counts: "3 by you · 28 automatic", note: nil),
                ],
                topAgents: empty ? [] : [
                    .init(name: "Claude Code", uses: 96, source: "This Mac"),
                    .init(name: "Codex", uses: 41, source: "This Mac"),
                    .init(name: "Cursor", uses: 23, source: "Mac mini"),
                ],
                firstRun: empty,
                notes: []
            ),
            history: DecisionHistory(filter: filter, agent: agent, agents: empty ? [] : ["Claude Code", "Codex", "Cursor"],
                                     noneYet: empty, groups: shownGroups),
            scope: DecisionScope(
                device: "all", project: nil,
                environments: [.init(id: "this_mac", name: "This Mac", note: nil),
                               .init(id: "other:mini", name: "Mac mini", note: nil)],
                projects: ["acme-billing", "shop", "web-shop"]
            )
        )
    }

    // MARK: Synthetic data. No value is a real credential.

    private static let stripe = Decision(
        id: "run:1", kind: "question", agent: "Claude Code", remoteAgent: false, title: "Stripe live",
        subtitle: "Claude Code · acme-billing", production: true, leftMs: nil,
        question: DecisionQuestion(
            headline: "A production key without a production rule",
            wants: "Claude Code wants to use Stripe live",
            project: "acme-billing", cloud: false,
            items: [.init(name: "Stripe live", production: true, unconfirmed: false, alwaysAsk: false)],
            variables: [], action: "Read", sendsTo: ["api.stripe.com"],
            command: "stripe payouts list --limit 20",
            userRequest: "Check why the last payout failed", requestSource: "from the prompt hook",
            agentRequest: nil, purpose: "List the recent payouts.",
            why: "There is no production rule for reading in acme-billing yet.",
            everyTime: "Each run with a production key asks you until you allow production for this project.",
            notes: [.init(text: "Also on: iPhone, Apple Watch", tone: "plain")],
            answers: .init(program: false,
                           primary: .init(label: "Allow production: Read in acme-billing", answer: "production", production: true),
                           classify: nil, never: true, alwaysAsk: true, disconnect: true),
            sent: nil
        ),
        connect: nil, access: nil, legacy: nil, request: nil, suggestion: nil, mail: nil
    )

    private static let github = Decision(
        id: "run:2", kind: "question", agent: "Cursor", remoteAgent: false, title: "GitHub deploy bot",
        subtitle: "Cursor · web-shop", production: false, leftMs: nil,
        question: DecisionQuestion(
            headline: "The first change with this key in web-shop",
            wants: "Cursor wants to use GitHub deploy bot",
            project: "web-shop", cloud: false,
            items: [.init(name: "GitHub deploy bot", production: false, unconfirmed: false, alwaysAsk: false)],
            variables: [], action: "Change", sendsTo: ["api.github.com"],
            command: "gh pr create --fill --base main",
            userRequest: nil, requestSource: "from the agent", agentRequest: nil, purpose: "Open the pull request.",
            why: nil, everyTime: nil, notes: [],
            answers: .init(program: false,
                           primary: .init(label: "Allow Change in web-shop", answer: "in_project", production: false),
                           classify: nil, never: true, alwaysAsk: true, disconnect: false),
            sent: nil
        ),
        connect: nil, access: nil, legacy: nil, request: nil, suggestion: nil, mail: nil
    )

    private static let connect = Decision(
        id: "connect:demo-1", kind: "connect", agent: "ChatGPT", remoteAgent: true, title: "ChatGPT wants to connect",
        subtitle: "This Mac", production: false, leftMs: nil, question: nil,
        connect: DecisionConnect(code: "4F7-KQ2", returnsTo: "Returns to chatgpt.com", local: false,
                                 warning: "A program on this Mac can start this request.", mac: "This Mac"),
        access: nil, legacy: nil, request: nil, suggestion: nil, mail: nil
    )

    private static let resend = Decision(
        id: "request:4", kind: "request", agent: "Codex", remoteAgent: false, title: "Resend key",
        subtitle: "Codex · shop", production: false, leftMs: nil, question: nil, connect: nil, access: nil, legacy: nil,
        request: DecisionRequest(
            headline: "Codex asks for a Resend key", project: "shop", asker: nil,
            purpose: "Send the order receipts from the staging shop.",
            whereToGet: "resend.com/api-keys", domains: ["resend.com"], folder: nil, remote: false,
            fields: nil, note: "Also waits on your other devices.", sent: false
        ),
        suggestion: nil, mail: nil
    )

    private static let aws = Decision(
        id: "request:6", kind: "request", agent: "Claude Code", remoteAgent: false, title: "AWS deploy user",
        subtitle: "Claude Code · acme-billing", production: false, leftMs: nil, question: nil, connect: nil,
        access: nil, legacy: nil,
        request: DecisionRequest(
            headline: "Claude Code asks for an AWS deploy user", project: "acme-billing", asker: nil,
            purpose: "Upload the invoice PDFs to the staging bucket.",
            whereToGet: "the IAM page of console.aws.amazon.com", domains: ["console.aws.amazon.com"],
            folder: nil, remote: false,
            fields: [.init(name: "Access key ID", envName: "AWS_ACCESS_KEY_ID", secret: false),
                     .init(name: "Secret access key", envName: "AWS_SECRET_ACCESS_KEY", secret: true)],
            note: nil, sent: false
        ),
        suggestion: nil, mail: nil
    )

    private static let openAI = Decision(
        id: "suggestion:7", kind: "suggestion", agent: "OpenAI API", remoteAgent: false, title: "OpenAI API",
        subtitle: "Development or production?", production: false, leftMs: nil, question: nil, connect: nil,
        access: nil, legacy: nil, request: nil,
        suggestion: DecisionSuggestion(
            headline: "Is OpenAI API a development key?", itemKind: "api_key",
            facts: [.init(label: "Uses", value: "14 this week"), .init(label: "Project", value: "playground"),
                    .init(label: "Sends to", value: "only api.openai.com"), .init(label: "Provider", value: "OpenAI"),
                    .init(label: "Agents", value: "Claude Code, Codex")],
            note: "Until you answer, the bouncer treats it as production and asks more often.",
            choices: [.init(label: "Development", answer: "development", needsCheck: true),
                      .init(label: "Production", answer: "production", needsCheck: false)],
            ignoreNeedsCheck: false
        ),
        mail: nil
    )

    private static let history: [DecisionHistory.Group] = [
        .init(title: "Today", rows: [
            .init(id: "101", agent: "Claude Code", remoteAgent: false, title: "Claude Code · Stripe test",
                  envName: "This Mac", outcome: "Allowed by bouncer", denied: false, meta: "14:02",
                  reason: "A test key in its own project"),
            .init(id: "102", agent: "Cursor", remoteAgent: false, title: "Cursor · Billing database",
                  envName: "Mac mini", outcome: "Denied by you", denied: true, meta: "13:47", reason: ""),
            .init(id: "103", agent: "Claude Code", remoteAgent: false, title: "Claude Code · Stripe live",
                  envName: "This Mac", outcome: "Allowed by you", denied: false, meta: "11:20",
                  reason: "A production key without a production rule"),
        ]),
        .init(title: "Yesterday", rows: [
            .init(id: "104", agent: "Codex", remoteAgent: false, title: "Codex · GitHub deploy bot",
                  envName: "This Mac", outcome: "Allowed by bouncer", denied: false, meta: "18:31",
                  reason: "The remembered answer: Change in web-shop"),
            .init(id: "105", agent: "ChatGPT", remoteAgent: true, title: "ChatGPT · Anthropic API",
                  envName: "This Mac", outcome: "No answer", denied: true, meta: "09:12",
                  reason: "A remote agent asks each time"),
        ]),
        .init(title: "Earlier", rows: [
            .init(id: "106", agent: "Claude Code", remoteAgent: false, title: "Claude Code · Cloudflare Workers",
                  envName: "This Mac", outcome: "Allowed by bouncer", denied: false, meta: "Mon",
                  reason: "The task matches the command"),
        ]),
    ]

    private static func past(_ row: DecisionHistory.Row) -> PastDecision {
        let credential = row.title.components(separatedBy: " · ").last ?? ""
        return PastDecision(
            id: row.id, agent: row.agent, remoteAgent: row.remoteAgent, title: row.title,
            line: "\(row.outcome) · acme-billing · \(row.meta.contains(":") ? "today at \(row.meta)" : row.meta)",
            denied: row.denied,
            facts: [.init(label: "Environment", value: row.envName), .init(label: "Agent", value: row.agent),
                    .init(label: "Credential", value: credential), .init(label: "Project", value: "acme-billing"),
                    .init(label: "Outcome", value: row.outcome), .init(label: "Time", value: "4 Dec 2026, \(row.meta)")],
            command: "stripe balance retrieve", request: false, feedNote: nil,
            past: row.reason.isEmpty ? nil : PastDecision.Past(
                reason: row.reason + ".", note: "",
                next: [
                    .init(text: "Remembered: Read in acme-billing", detail: nil,
                          buttons: [.init(label: "Remove", spoken: "Remove the answer Read in acme-billing")]),
                    .init(text: "Always ask me", detail: "Every use of \(credential) asks you.",
                          buttons: [.init(label: "Turn On…", spoken: "Turn on Always ask me")]),
                ],
                details: [.init(label: "Task", value: "From the prompt hook: “Check the test balance”"),
                          .init(label: "Brain", value: "fits the task 91% · changes state 3%")],
                command: "stripe balance retrieve"
            )
        )
    }
}
