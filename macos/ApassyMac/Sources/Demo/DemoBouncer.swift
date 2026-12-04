import Foundation

/// Settings › Bouncer of the demo, in the shape of `bouncer`
/// (`src/desktop/headless/bouncer.rs`): a model that is not installed, installs, starts
/// and runs; where it runs; and synthetic learning. `-ApassyDemoBouncer
/// missing|installing|starting|ready|server|fallback|empty|proposal|training` picks the
/// first state.
actor DemoBouncer: DemoArea {
    private enum Phase: Equatable {
        case missing
        case installing(step: Int)
        case stopped
        case starting(left: Int)
        case running
    }

    private static let steps = ["the environment", "Laya", "the tools", "the model weights"]
    private static let server = "brain.example-tailnet.ts.net"

    private var phase: Phase = .running
    private var startMode = "when_needed"
    private var idle = 30
    private var ownServer = false
    private var fallback = false
    private var empty = false
    private var patterns: [BouncerData.Learning.Pattern] = [
        .init(id: 1, display: "npm run deploy -- --env staging", state: "Runs without a prompt", tone: "good",
              meta: "Claude Code · ~/work/shop · Staging deploy key · 14 runs"),
        .init(id: 2, display: "psql -c <query>", state: "Learning: 2 of 3 approvals", tone: "warning",
              meta: "Codex · ~/work/shop (db) · Staging database · 2 runs"),
        .init(id: 3, display: "gh release create <tag>", state: "Blocked by your denial", tone: "critical",
              meta: "Claude Code · ~/work/cli · GitHub token · 1 run"),
    ]
    private var level = 75
    private var proposal = false
    private var training = false
    private var draft = false
    /// A state picked for a screenshot stays as it is.
    private var frozen = false

    init() {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyDemoBouncer"), index + 1 < arguments.count else { return }
        frozen = true
        switch arguments[index + 1] {
        case "missing": phase = .missing
        case "installing": phase = .installing(step: 2)
        case "starting": phase = .starting(left: 1)
        case "server": ownServer = true
        case "fallback": ownServer = true; fallback = true
        case "empty": empty = true; phase = .stopped
        case "proposal": proposal = true
        case "training": training = true
        default: break
        }
    }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        switch method {
        case "bouncer":
            advance()
            return .encode(data())
        case "bouncer_brain":
            frozen = false
            switch request["action"].string {
            case "install": phase = .installing(step: 1)
            case "cancel_install": phase = .missing
            case "start": phase = .starting(left: 3)
            case "stop": phase = .stopped
            default: break
            }
        case "bouncer_start_mode":
            startMode = request["mode"].string ?? startMode
            if startMode == "off" { phase = .stopped }
        case "bouncer_idle":
            idle = request["minutes"].uint64.map { Int($0) } ?? idle
        case "bouncer_this_mac":
            guard ownServer else { break }
            return .ownerCheck(action: "Run the bouncer brain on this Mac again? The token of your server leaves the vault.") { [self] in
                await self.useServer(false)
            }
        case "bouncer_hosting_open":
            draft = true
            return .encode(BouncerHostingStart(commands: """
                mkdir -p ~/.config/laya && chmod 700 ~/.config/laya
                cat > ~/.config/laya/token && chmod 600 ~/.config/laya/token
                docker run -d --name laya -p 127.0.0.1:8770:8770 \\
                  -v ~/.config/laya/token:/run/token:ro -e LAYA_API_KEY_FILE=/run/token \\
                  ghcr.io/example/laya-serve:0.3.20
                """))
        case "bouncer_hosting_copy_token", "bouncer_hosting_close":
            if method == "bouncer_hosting_close" { draft = false }
        case "bouncer_hosting_continue":
            let address = (request["address"].string ?? "").trimmingCharacters(in: .whitespaces)
            guard address.hasPrefix("https://"), address.count > 8, !address.dropFirst(8).contains("/") else {
                return .fail("invalid_input", "Use https:// and a host name.")
            }
            let token = request["token"].string ?? ""
            guard token.isEmpty || (16...512).contains(token.count) && !token.contains(" ") else {
                return .fail("invalid_input", "The token needs 16 to 512 characters, without spaces.")
            }
            return .encode(BouncerConsent(
                title: "What Leaves This Mac",
                lead: "Each bouncer request goes to \(address.dropFirst(8)).",
                sent: [
                    "The user request and purpose, with item values masked and project and home paths shortened",
                    "The shell command, with item values masked and project and home paths shortened",
                    "The bouncer heads trained on your decisions (numbers, no text)",
                ],
                neverSent: ["Secret values", "The vault and the full paths of your project and home folder"],
                warning: "A server that someone else controls can make the bouncer run development and staging commands without asking you. It can never allow production, a hard check, secret output or another host.",
                note: "Consent version 1. Each change needs Touch ID or your passphrase."))
        case "bouncer_hosting_submit":
            guard draft else { return .fail("invalid_input", "Choose My Server again.") }
            draft = false
            return .ownerCheck(action: "Run the bouncer brain on your server at https://\(Self.server)? Requests with masked values go there. The bouncer gate still decides on this Mac.") { [self] in
                await self.useServer(true)
            }
        case "bouncer_compute":
            proposal = true
        case "bouncer_proposal_dismiss":
            proposal = false
        case "bouncer_apply":
            return .ownerCheck(action: "Lower the task_match level of the bouncer to 70%? A replay of your 212 past decisions allows no request that you denied.") { [self] in
                await self.calibrate(70)
            }
        case "bouncer_reset":
            level = 75
            proposal = false
        case "bouncer_pattern_remove":
            let id = request["id"].uint64 ?? 0
            patterns.removeAll { $0.id == id }
        case "bouncer_train":
            training = true
        case "bouncer_train_stop":
            training = false
        case "bouncer_promote", "bouncer_roll_back", "bouncer_upload":
            return .fail("invalid_input", "No candidate brain can be promoted now.")
        default:
            return nil
        }
        return .ok(.null)
    }

    func summary() async -> JSONValue {
        ["training": .bool(training), "placing": false]
    }

    private func useServer(_ on: Bool) {
        ownServer = on
        fallback = false
    }

    private func calibrate(_ value: Int) {
        level = value
        proposal = false
    }

    /// Each read moves a running install or start one step on, as time does.
    private func advance() {
        guard !frozen else { return }
        switch phase {
        case .installing(let step) where step < Self.steps.count: phase = .installing(step: step + 1)
        case .installing: phase = .stopped
        case .starting(let left) where left > 1: phase = .starting(left: left - 1)
        case .starting: phase = .running
        default: break
        }
    }

    private func data() -> BouncerData {
        BouncerData(
            runsOn: .init(
                kind: ownServer ? "own_server" : "this_mac",
                title: ownServer ? "My Server" : "This Mac",
                note: ownServer ? "\(Self.server) · The bouncer gate still decides on this Mac." : nil,
                problem: fallback ? .init(
                    headline: "The chosen host cannot be used, so the bouncer brain runs on this Mac.",
                    reason: "Your server does not answer over https. Check its certificate and that it runs.") : nil,
                thisMac: "This Mac"),
            brain: brain(),
            broker: startMode == "off"
                ? .init(text: "Apassy has no address for the bouncer brain. Every run waits for you.", tone: "warning") : nil,
            reasons: empty ? nil : .init(
                summary: "Since Apassy started: 41 runs, 6 asked you.",
                rows: [.init(reason: "Production credential", count: 3), .init(reason: "New project", count: 2),
                       .init(reason: "The brain was unsure", count: 1)]),
            today: empty ? .init(allowed: 0, asked: 0, failed: 0, help: Self.failedHelp)
                : .init(allowed: 17, asked: 3, failed: 1, help: Self.failedHelp),
            learning: empty ? .init(empty: true) : learning())
    }

    private static let failedHelp = "Failed: bouncer brain or readiness errors, or questions left unanswered. These can also count as asked."

    private func brain() -> BouncerData.Brain {
        var brain = BouncerData.Brain(
            state: "Ready", tone: "good", note: "Brain: laya-base-v1.", busy: false, action: nil,
            warnings: [], start: .init(value: startMode, options: [
                .init(code: "with_apassy", label: "With Apassy"),
                .init(code: "when_needed", label: "When a run needs it"),
                .init(code: "external", label: "Managed outside Apassy"),
                .init(code: "off", label: "Off"),
            ]),
            idle: startMode == "when_needed" ? .init(value: idle, options: [10, 30, 60]) : nil,
            launchAgents: [],
            log: "~/Library/Logs/Apassy/bouncer.log", installLog: "~/Library/Logs/Apassy/bouncer-install.log")
        if ownServer && !fallback {
            brain.state = "Ready"
            brain.note = "Brain: laya-base-v1 on your server."
            brain.start = nil
            brain.idle = nil
            return brain
        }
        if startMode == "off" {
            brain.state = "Off"
            brain.tone = "warning"
            brain.note = "Apassy asks no bouncer brain. Every run waits for you."
            return brain
        }
        switch phase {
        case .missing:
            brain.state = "Cannot start"
            brain.tone = "warning"
            brain.note = "The Laya environment is missing. Until then, every run waits for you."
            brain.action = "install"
            brain.installHelp = "Install the Laya environment in ~/Library/Application Support/Apassy/laya with uv. It downloads Python packages and can take several minutes."
            brain.commands = .init(label: "Copy the install commands", text: "D=~/Library/Application\\ Support/Apassy/laya\nmkdir -p \"$D\" && cd \"$D\"\nuv venv\nuv pip install --python .venv/bin/python \"laya[serve]==0.3.20\"")
        case .installing(let step):
            let label = Self.steps[step - 1]
            brain.state = "Installing"
            brain.tone = "neutral"
            brain.busy = true
            brain.action = "cancel_install"
            brain.progress = .init(step: step, of: Self.steps.count, label: label)
            brain.note = step == Self.steps.count
                ? "It downloads the Laya base weights (about 800 MB). This can take several minutes."
                : "uv downloads Python packages. This can take several minutes."
        case .stopped:
            brain.state = "Not running"
            brain.tone = "neutral"
            brain.note = startMode == "when_needed" ? "The next run that needs the bouncer brain starts it." : "Until it runs, every run waits for you."
            brain.action = "start"
        case .starting:
            brain.state = "Starting (downloading the model weights, first start only)"
            brain.tone = "neutral"
            brain.busy = true
            brain.note = "The bouncer brain downloads the Laya base weights from Hugging Face. This can take several minutes. Until it answers, every run waits for you."
            brain.action = "stop"
        case .running:
            brain.action = "stop"
        }
        return brain
    }

    private func learning() -> BouncerData.Learning {
        let active = patterns.filter { $0.tone == "good" }.count
        let learning = patterns.filter { $0.tone == "warning" }.count
        return BouncerData.Learning(
            empty: false,
            week: .init(total: 58, bouncer: 41, pattern: 14, answer: 3),
            activePatterns: active,
            learningPatterns: learning,
            patterns: patterns,
            calibration: .init(
                level: "\(level)%",
                since: level == 75 ? "Default" : "Applied 2026-12-04 10:12 UTC",
                custom: level != 75,
                proposal: proposal ? .init(
                    text: "Proposal: 70% (now \(level)%). The replay allows no request that you denied.",
                    detail: "Decisions 212, your decisions 64, your denials 9. Newer part of the log: ask rate 18% now, 11% with the proposal, denials allowed 0.",
                    valid: true, apply: "Apply 70%") : nil),
            models: .init(
                candidateLines: [
                    "Candidate heads-2026-12-01: 64 shadow decisions, agreement 97%.",
                    "Denials that the candidate would allow: 0. It cannot be promoted yet. It needs 100 shadow decisions.",
                    "Requests in shadow mode: 71. No answer from the candidate: 2. Same outcome as the active brain: 66.",
                ],
                candidate: "heads-2026-12-01", canPromote: false, upload: false, canUpload: true,
                trainingLines: [
                    "Training gate: 64 of 50 owner decisions, 9 of 5 owner denials, power source: AC power. The gate is open.",
                    training
                        ? "Training runs: 3 min 12 s of 60 min. Apassy stops it at the limit or on battery power."
                        : "A training runs only when you start it, only on AC power, and for at most 60 minutes. The result is a candidate in shadow mode, with no effect.",
                ],
                training: training, canTrain: true,
                activeLines: ["Active brain: the default model. You did not promote a brain."]))
    }
}
