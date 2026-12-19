import Foundation

/// A state of the watch for a screenshot or a preview (`-ApassyWatchPreview <state>`, ios/README.md).
public enum WatchPreviewState: String, CaseIterable, Sendable {
    case unpaired, failed, removed, words, connected, empty, requests, detail, denyonly, sent, notconfirmed,
        allowed, denied, expired, settings, runs, run, runconfirm
}

/// Synthetic data of the watch: no real vault, Mac, agent, or key. The answer keys are in memory only.
public enum WatchPreview {
    public static let vault = WatchVault(id: "d070dc14-a3ac-42c2-95aa-cc85d6d58900", name: "Personal")
    public static let mac = "Studio Mac"
    public static let team = "t_7k2m5q4x3c"
    public static let deviceName = "Synthetic Apple Watch"
    /// A synthetic Connect code: it has the form of one, and opens nothing.
    public static let link = "https://relay.example.test/join#apassy_lnk_t_7k2m5q4x3c_0123456789abcdef&handoff=2.c3ludGhldGlj.c3ludGhldGlj.c3ludGhldGlj"

    /// The model of the watch in `state`, over `PreviewWatchService`.
    @MainActor
    public static func model(_ state: WatchPreviewState) -> WatchAppModel {
        let keys = MemoryWatchAnswerKeys(checkTime: .seconds(1))
        let key = (try? keys.create(team: team)) ?? Data()
        let replica = MemoryWatchReplicaStore(WatchReplicaSecret(passphrase: "synthetic-preview-passphrase", team: team))
        let now = UInt64(Date.now.timeIntervalSince1970)
        let complete = request(answerKey: key, created: now - 30, expires: now + 270)
        var service = PreviewWatchService(state: .ready, requests: [complete])
        var launchLink: String?
        var progress: [String: WatchAnswerProgress] = [:]
        var runProgress: [String: WatchRunProgress] = [:]
        var path: [WatchRoute] = []
        var settings = false
        switch state {
        case .unpaired:
            replica.delete()
            service = PreviewWatchService(state: .unpaired)
        case .failed:
            replica.delete()
            service = PreviewWatchService(
                state: .unpaired, connection: .fails(VaultError(.joinRefused, "The Mac refused this watch.")))
            launchLink = link
        case .removed:
            service = PreviewWatchService(state: .removed)
        case .words:
            replica.delete()
            service = PreviewWatchService(state: .unpaired, connection: .waits)
            launchLink = link
        case .connected:
            replica.delete()
            service = PreviewWatchService(state: .unpaired, connection: .attaches)
            launchLink = link
        case .empty:
            service = PreviewWatchService(state: .ready)
        case .requests:
            service = PreviewWatchService(state: .ready, requests: [
                complete,
                request(
                    agent: "Codex", credential: "Stripe key", environment: "development", delivery: "placeholder",
                    action: "read", hosts: ["api.stripe.com"], reason: "Check the status of a synthetic payment.",
                    requestID: "82", answerKey: key, created: now - 60, expires: now + 240),
                settled(
                    request(credential: "Synthetic API key", requestID: "79", answerKey: key, created: now - 200,
                        expires: now + 100), choice: .allow_once, byWatch: false),
                request(
                    agent: "Codex", credential: "Synthetic database URL", requestID: "77", state: "expired",
                    answerKey: key, created: now - 500, expires: now - 200),
            ])
        case .detail:
            path = [.request(complete.id)]
        case .denyonly:
            let incomplete = request(
                action: nil, hosts: [], validAnswers: [.deny],
                localReviewReason: "The agent did not name an action or hosts.", requestID: "83", answerKey: key,
                created: now - 20, expires: now + 280)
            service = PreviewWatchService(state: .ready, requests: [incomplete])
            path = [.request(incomplete.id)]
        case .sent:
            service = PreviewWatchService(state: .ready, requests: [complete], settles: false)
            progress = [complete.id: .sent(.allow_once, at: .now)]
            path = [.request(complete.id)]
        case .notconfirmed:
            service = PreviewWatchService(state: .ready, requests: [complete], settles: false)
            progress = [complete.id: .sent(.allow_once, at: .now.addingTimeInterval(-61))]
            path = [.request(complete.id)]
        case .allowed, .denied:
            let choice: AccessChoice = state == .allowed ? .allow_once : .deny
            let answered = settled(complete, choice: choice, byWatch: true)
            service = PreviewWatchService(state: .ready, requests: [answered])
            progress = [answered.id: .sent(choice, at: .now)]
            path = [.request(answered.id)]
        case .expired:
            let expired = request(requestID: "80", state: "expired", answerKey: key, created: now - 400, expires: now - 100)
            service = PreviewWatchService(state: .ready, requests: [expired])
            path = [.request(expired.id)]
        case .settings:
            settings = true
        case .runs, .run, .runconfirm:
            let production = run(
                number: 1, agent: "Claude Code", command: ["kubectl", "rollout", "restart", "deployment/shop"],
                production: true, policy: policy(flags: ["production"], production: true),
                created: now - 20, expires: now + 280)
            let plain = run(
                number: 2, agent: "Codex", command: ["npm", "test"], production: false,
                policy: policy(flags: [], actionKnown: false), created: now - 40, expires: now + 260)
            let denyOnly = run(
                number: 3, agent: "Claude Code", command: ["rm", "-rf", "build"], production: false,
                policy: policy(allowOnce: false, flags: ["data_loss"]), action: .delete, created: now - 60,
                expires: now + 240)
            let noPolicy = run(
                number: 4, agent: "Codex", command: ["git", "push"], production: false, policy: nil, created: now - 80,
                expires: now + 220)
            let all = [production, plain, denyOnly, noPolicy]
            service = PreviewWatchService(
                state: .ready, requests: [complete], runs: all.map { $0.run },
                runCards: Dictionary(uniqueKeysWithValues: all.map { ($0.run.id, $0.card) }))
            if state != .runs { path = [.run(production.run.id)] }
            if state == .runconfirm { runProgress = [production.run.id: .confirming] }
        }
        return WatchAppModel(
            service: service, keys: keys, replica: replica, deviceName: deviceName, launchLink: launchLink,
            progress: progress, runProgress: runProgress, path: path, showsSettings: settings,
            pollInterval: .milliseconds(600))
    }

    /// A synthetic access request of `mac`.
    public static func request(
        agent: String = "Claude Code", credential: String = "GitHub token", environment: String = "production",
        delivery: String = "real_value", action: String? = "deploy",
        hosts: [String] = ["api.github.com", "uploads.github.com"],
        project: String? = "shop", cwd: String = "/Users/owner/Dev/shop",
        reason: String = "Need to push the release tag.", validAnswers: [AccessChoice] = [.deny, .allow_once],
        localReviewReason: String? = nil, requestID: String = "81", state: String = "open", answerKey: Data?,
        created: UInt64, expires: UInt64
    ) -> RelayAccessRequest {
        let card = RelayAccessCard(
            vault_id: vault.id, team_id: team, qid: "oKGio6SlpqeoqaqrrK2u\(requestID)", key_id: "630dcd2966c43366",
            to: "member", request_id: requestID,
            asker: .init(device: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", relay_device_id: 1, name: mac),
            vault_name: vault.name,
            agent: .init(id: "7", name: agent, host: "claude-code", host_source: "agent_claimed"),
            item: .init(
                local_id: "12", uuid: "3c9e1f7a2b4d4c6e8f0a1b3d5e7f9a2c", revision: "4", name: credential,
                environment: environment, delivery: delivery, binding_name: "GITHUB_TOKEN"),
            project: project.map { RelayAccessCard.Project(key: "\(cwd)/.git", label: $0) }, cwd: cwd, action: action, hosts: hosts,
            scope_source: "agent_requested_mac_checked", reason: reason,
            policy_digest: String(repeating: "b", count: 64), created_at: created, expires_at: expires,
            valid_answers: validAnswers, local_review_reason: localReviewReason)
        return RelayAccessRequest(
            vault_id: vault.id, card: card, digest: String(repeating: "a", count: 64), state: state, receipt: nil,
            answer_key: answerKey.map(Base64URL.encode))
    }

    /// A synthetic signed policy of the asking Mac. The core gives the real warnings and second
    /// tap (ADR 0051 decision 5); these follow the same table for the flags that they use.
    public static func policy(
        allowOnce: Bool = true, flags: [String] = [], actionKnown: Bool = true, production: Bool = false
    ) -> WatchRunPolicy {
        let sentences = [
            "secret_output": "The command could print the secret.",
            "production": "The command targets production.",
            "data_loss": "The command could delete data.",
            "hook_unverified": "Apassy could not confirm your prompt.",
        ]
        let oneTap: Set<String> = [
            "db_host_from_command", "ask_owner", "rule_pack_error", "hook_unverified", "hook_ambiguous",
            "injection_phrase", "data_loss", "irreversible",
        ]
        var warnings = flags.map { sentences[$0] ?? "Another warning: \($0)" }
        if !actionKnown { warnings.append("Apassy can't tell what this command does.") }
        return WatchRunPolicy(
            watchPolicy: allowOnce ? "allow_once" : "deny_only", policyHash: String(repeating: "f", count: 64),
            actionKnown: actionKnown, flags: flags, secondTap: production || flags.contains { !oneTap.contains($0) },
            warnings: warnings)
    }

    /// A synthetic run question of `mac` and its display card.
    public static func run(
        number: Int = 1, agent: String = "Claude Code", command: [String] = ["git", "push", "origin", "main"],
        cwd: String = "/Users/owner/Dev/shop", production: Bool = false, policy: WatchRunPolicy?,
        action: QuestionAction = .change, state: String = "open", problem: String? = nil,
        created: UInt64, expires: UInt64
    ) -> (run: WatchRun, card: QuestionCard) {
        let qid = Base64URL.encode(Data(String(format: "run-question-%03d", number % 1000).utf8))
        let digest = String(repeating: String(format: "%x", number % 16), count: 64)
        let run = WatchRun(
            vaultID: vault.id, qid: qid, state: state, askerName: mac, expiresAt: expires,
            digest: problem == nil ? digest : nil, agent: problem == nil ? agent : nil,
            action: problem == nil ? action.rawValue : nil, production: problem == nil ? production : nil,
            problem: problem, policy: problem == nil ? policy : nil)
        let card = QuestionCard(
            askerDevice: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", createdAt: Int64(created),
            run: QuestionRun(
                id: "run-\(number)", agent: agent, command: command, cwd: cwd, envNames: ["GITHUB_TOKEN"],
                purpose: "Ship the synthetic release.", risk: production ? "Production deploy" : "Changes the repository",
                userRequest: "Release the shop.", requestSource: "the agent's prompt", agentRequest: ""),
            question: QuestionInfo(
                items: [.init(itemID: "12", name: "GitHub token", production: production, unconfirmed: false, alwaysAsk: false)],
                project: .init(key: "\(cwd)/.git", label: "shop"), action: action, production: production,
                why: "The command uses the GitHub token.", validAnswers: ["once"]),
            digest: digest)
        return (run, card)
    }

    /// `run` with the verified receipt of `kind`, answered by a watch or by an iPhone.
    public static func settled(_ run: WatchRun, kind: WatchRunAnswer, byWatch: Bool) -> WatchRun {
        let receipt = WatchRunReceipt(
            outcome: kind == .deny ? "denied" : "approved", deviceName: byWatch ? deviceName : "Synthetic iPhone",
            deviceKind: byWatch ? "watch" : "iphone", kind: byWatch ? kind.rawValue : (kind == .deny ? "deny" : "approve_once"),
            at: UInt64(Date.now.timeIntervalSince1970), byThisDevice: byWatch)
        return WatchRun(
            vaultID: run.vaultID, qid: run.qid, state: "settled", askerName: run.askerName, expiresAt: run.expiresAt,
            digest: run.digest, agent: run.agent, action: run.action, production: run.production, problem: run.problem,
            policy: run.policy, receipt: receipt)
    }

    /// `request` with the receipt of `choice`, answered by a watch or by an iPhone.
    public static func settled(_ request: RelayAccessRequest, choice: AccessChoice, byWatch: Bool) -> RelayAccessRequest {
        let card = request.card
        let receipt = AccessReceipt(
            vault_id: card.vault_id, team_id: card.team_id, qid: card.qid, request_id: card.request_id,
            asker: card.asker.device, digest: request.digest, outcome: choice == .deny ? "denied" : "allowed_once",
            answered_by: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
            device_name: byWatch ? deviceName : "Synthetic iPhone", device_kind: byWatch ? "watch" : "iphone",
            kind: choice.rawValue, at: UInt64(Date.now.timeIntervalSince1970), expires_at: card.expires_at)
        return RelayAccessRequest(
            vault_id: request.vault_id, card: card, digest: request.digest, state: "settled", receipt: receipt,
            answer_key: request.answer_key)
    }
}
