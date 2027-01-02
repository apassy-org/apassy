import ApassyVaultKit
import SwiftUI

#if DEBUG

    /// Synthetic questions for the previews and the Simulator, as in the mockup (screen 5). No
    /// value is real, and nothing leaves the process.
    enum DecisionsPreview {
        static func questions(now: Date = Date()) -> [RemoteQuestion] {
            [
                question(
                    qid: "c3RyaXBlLWxpdmUtcXVlc3Rpb24", agent: "claude-code", item: "Stripe live", production: true,
                    project: "acme-billing", command: ["stripe", "payouts", "list", "--limit", "10"],
                    env: ["STRIPE_SECRET_KEY"], purpose: "List the last payouts.", hosts: ["api.stripe.com"],
                    why: "This is a production key, and there is no rule for reading in acme-billing yet.",
                    answers: ["once", "production:read", "never_for_agent", "always_ask_for_agent", "disconnect"],
                    waited: 8, now: now),
                question(
                    qid: "b3BlbmFpLWFwaS1xdWVzdGlvbi0", agent: "codex", item: "OpenAI API", production: false,
                    project: "newsletter", command: ["git", "status", "--short"], env: ["OPENAI_API_KEY"],
                    why: "Codex has not used OpenAI API in newsletter before.",
                    answers: ["once", "in_project:read", "never_for_agent", "always_ask_for_agent", "disconnect"],
                    waited: 61, now: now),
            ]
        }

        /// The history of the vault: today and three earlier days. As the core does, it has a row for
        /// each question that waits, which the list leaves out while the card shows.
        static func history(vaultID: String, waiting: Bool, now date: Date = Date()) -> [RequestHistoryEntry] {
            let now = Int64(date.timeIntervalSince1970)
            var entries = [
                RequestHistoryEntry(
                    id: "relay:\(vaultID):history-approved", vaultID: vaultID,
                    qid: "history-approved", title: "GitHub read token", agent: "codex",
                    project: "website", action: "read", production: false, deviceName: "Mac mini",
                    firstSeenAt: now - 3600, lastSeenAt: now - 3540, expiresAt: now - 3480,
                    selectedKind: "approve_once", attemptedAt: now - 3590, sentAt: now - 3589,
                    outcome: "approved", confirmedKind: "approve_once", confirmedAt: now - 3588,
                    confirmedBy: "Mac mini"),
                RequestHistoryEntry(
                    id: "relay:\(vaultID):history-unconfirmed", vaultID: vaultID,
                    qid: "history-unconfirmed", title: "Deploy token", agent: "claude-code",
                    project: "website", action: "deploy", production: true, deviceName: "MacBook Pro",
                    firstSeenAt: now - 7200, lastSeenAt: now - 7140, expiresAt: now - 7080,
                    selectedKind: "deny", attemptedAt: now - 7190),
            ]
            let earlier: [(day: Int64, title: String, agent: String, project: String, allowed: Bool)] = [
                (1, "Sentry API", "claude-code", "newsletter", true), (1, "Mailgun key", "codex", "newsletter", false),
                (1, "Figma token", "codex", "website", true), (2, "Linear API", "claude-code", "website", true),
                (2, "Vercel token", "codex", "website", true), (2, "Postgres staging", "claude-code", "acme-billing", false),
                (5, "npm publish token", "codex", "website", false), (5, "Algolia admin", "claude-code", "newsletter", true),
                (5, "Resend key", "codex", "newsletter", true),
            ]
            for (at, row) in earlier.enumerated() {
                let seen = now - row.day * 86400 - Int64(at) * 60
                let kind = row.allowed ? "approve_once" : "deny"
                entries.append(RequestHistoryEntry(
                    id: "relay:\(vaultID):history-earlier-\(at)", vaultID: vaultID,
                    qid: "history-earlier-\(at)", title: row.title, agent: row.agent, project: row.project,
                    action: "read", production: false, deviceName: "Mac mini", firstSeenAt: seen, lastSeenAt: seen + 60,
                    expiresAt: seen + 300, selectedKind: kind, attemptedAt: seen + 10, sentAt: seen + 11,
                    outcome: row.allowed ? "approved" : "denied", confirmedKind: kind, confirmedAt: seen + 12,
                    confirmedBy: "Mac mini"))
            }
            for question in waiting ? questions(now: date) : [] {
                entries.append(RequestHistoryEntry(
                    id: "relay:\(vaultID):\(question.qid)", vaultID: vaultID, qid: question.qid,
                    title: question.credentialTitle, agent: question.card?.run.agent ?? "", project: nil,
                    action: "read", production: false, deviceName: question.askerName,
                    firstSeenAt: question.createdAt, lastSeenAt: now, expiresAt: question.expiresAt))
            }
            return entries
        }

        /// The questions of a second vault, "Work", asked by another Mac.
        static func workQuestions(now: Date = Date()) -> [RemoteQuestion] {
            [
                question(
                    qid: "Y2xvdWRmbGFyZS13b3JrLXF1ZXN0", agent: "claude-code", item: "Cloudflare API", production: true,
                    project: "edge-worker", command: ["wrangler", "deploy"], env: ["CLOUDFLARE_API_TOKEN"],
                    why: "This is a production key, and there is no rule for reading in edge-worker yet.",
                    answers: ["once", "production:read", "never_for_agent", "always_ask_for_agent", "disconnect"],
                    waited: 25, asker: "MacBook Pro", now: now)
            ]
        }

        /// The question of a third vault, "Family", whose questions are locked until it opens.
        static func familyQuestions(now: Date = Date()) -> [RemoteQuestion] {
            [
                question(
                    qid: "ZmFtaWx5LWhvbWUtcXVlc3Rpb24", agent: "codex", item: "Home router", production: false,
                    project: "home-lab", command: ["ansible-playbook", "router.yml"], env: ["ROUTER_PASSWORD"],
                    why: "Codex has not used Home router in home-lab before.",
                    answers: ["once", "in_project:read", "never_for_agent", "always_ask_for_agent", "disconnect"],
                    waited: 4, asker: "iMac", now: now)
            ]
        }

        /// `request` as a delete with a production key that the process gets.
        static func riskAccess(_ request: RelayAccessRequest) -> RelayAccessRequest {
            let c = request.card
            let card = RelayAccessCard(
                vault_id: c.vault_id, team_id: c.team_id, qid: c.qid, key_id: c.key_id, to: c.to,
                request_id: c.request_id, asker: c.asker, vault_name: c.vault_name, agent: c.agent,
                item: .init(
                    local_id: c.item.local_id, uuid: c.item.uuid, revision: c.item.revision, name: c.item.name,
                    environment: "production", delivery: "real_value", binding_name: c.item.binding_name),
                project: c.project, cwd: c.cwd, action: "delete", hosts: c.hosts, scope_source: c.scope_source,
                reason: "Delete the synthetic test orders.", policy_digest: c.policy_digest,
                created_at: c.created_at, expires_at: c.expires_at, valid_answers: c.valid_answers,
                local_review_reason: nil)
            return RelayAccessRequest(
                vault_id: request.vault_id, card: card, digest: request.digest, state: request.state,
                receipt: request.receipt, answer_key: request.answer_key)
        }

        /// The second vault of `-ApassyPreviewDecisions vaults`.
        static let workVault = (id: "8e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b", name: "Work", team: "t_wq3k7m2p5x")
        /// The locked vault of `-ApassyPreviewDecisions locked`.
        static let familyVault = (id: "0a1b2c3d4e5f60718293a4b5c6d7e8f9", name: "Family", team: "t_fffffffff2")

        private static func question(
            qid: String, agent: String, item: String, production: Bool, project: String, command: [String],
            env: [String], purpose: String = "", hosts: [String] = [], why: String, answers: [String], waited: Int64,
            asker: String = "Mac mini", now: Date
        ) -> RemoteQuestion {
            let at = Int64(now.timeIntervalSince1970) - waited
            let card = QuestionCard(
                askerDevice: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", createdAt: at,
                run: QuestionRun(
                    id: "90000\(waited)", agent: agent, command: command, cwd: "/Users/me/Dev/\(project)",
                    envNames: env, purpose: purpose, risk: "", userRequest: "", requestSource: "",
                    agentRequest: "", hosts: hosts),
                question: QuestionInfo(
                    items: [.init(itemID: qid, name: item, production: production, unconfirmed: false, alwaysAsk: false)],
                    project: .init(key: "/Users/me/Dev/\(project)/.git", label: project), action: .read,
                    production: production, why: why, validAnswers: answers),
                digest: String(repeating: "0", count: 64))
            return RemoteQuestion(
                qid: qid, state: .open, askerName: asker, createdAt: at,
                expiresAt: at + Int64(Decisions.questionLifetime), card: card)
        }
    }

    #if targetEnvironment(simulator)
        extension View {
            /// A development aid of the Simulator: with `-ApassyPreviewVault -ApassyPreviewDecisions
            /// list|history|detail|vaults|locked`, the preview vault gets the synthetic questions and a
            /// history of some days; with `history` nothing waits; `detail`
            /// opens the newest as a notification would; `vaults` adds a second vault, "Work", with
            /// its own questions team, as a core that keeps every unlocked vault lists it; `locked`
            /// adds a third vault on this iPhone too, "Family", whose questions are not open: its row
            /// has Unlock, and the passphrase of the preview opens it. `access` and `access-expiry`,
            /// `access-risk` (production, a delete, and the process gets the real value),
            /// `declaration`, `declaration-new` (no declaration before), `credential`, and `connect`
            /// add one request of that kind; `access-only` has nothing but one access request. The vault itself opens beside
            /// "Personal" from the vault picker, with items of its own under the same IDs.
            func decisionsPreviewSeed(_ model: QuestionsModel?) -> some View {
                modifier(DecisionsPreviewSeed(model: model))
            }
        }

        private struct DecisionsPreviewSeed: ViewModifier {
            let model: QuestionsModel?
            @Environment(VaultModel.self) private var vault: VaultModel?
            @Environment(RootModel.self) private var root: RootModel?

            func body(content: Content) -> some View {
                content.task {
                    if DesignScenes.isOn, root?.isDemo != true, let model,
                        let service = vault?.service as? PreviewVaultService
                    {
                        await service.setQuestionsReportVaultScope(true)
                        await service.setQuestions(
                            enabled: true, questions: DesignScenes.questions(),
                            answerKey: try? root?.answerSigners.joinKey(team: "t_7k2m5q4x3c"))
                        await model.refresh()
                        // The second vault opens as the owner opens it: the model reads its rows then.
                        for _ in 0..<50 where vault?.isUnlocked != true {
                            try? await Task.sleep(for: .milliseconds(100))
                        }
                        _ = await vault?.openVault(
                            PreviewVaultService.DesignScenes.personal, passphrase: PreviewVaultService.passphrase)
                        return
                    }
                    // The demo has its own content (`DemoVault`): no fixture replaces it.
                    guard root?.isDemo != true,
                        let mode = UserDefaults.standard.string(forKey: "ApassyPreviewDecisions"),
                        let model, let service = vault?.service as? PreviewVaultService
                    else { return }
                    // The rows of this iPhone hold the answer key of each team (software keys in
                    // the Simulator), as after a confirmed connection.
                    let signers = root?.answerSigners
                    if mode == "access" || mode == "access-expiry" {
                        await service.setAccessRequests([PreviewVaultService.sampleAccessRequest(
                            answerKey:try? signers?.joinKey(team:"t_7k2m5q4x3c"),expiresIn:mode == "access-expiry" ? 5 : 300)])
                    }
                    if mode == "access-only" || mode == "access-risk" {
                        let sample = PreviewVaultService.sampleAccessRequest(
                            answerKey: try? signers?.joinKey(team: "t_7k2m5q4x3c"))
                        await service.setAccessRequests([
                            mode == "access-risk" ? DecisionsPreview.riskAccess(sample) : sample
                        ])
                    }
                    if mode == "credential" {
                        await service.setCredentialRequests([PreviewVaultService.sampleCredentialRequest(
                            answerKey: try? signers?.joinKey(team: "t_7k2m5q4x3c"))])
                    }
                    if mode == "declaration" || mode == "declaration-new" {
                        await service.setDeclarationRequests([PreviewVaultService.sampleDeclarationRequest(
                            answerKey: try? signers?.joinKey(team: "t_7k2m5q4x3c"),
                            declared: mode == "declaration")])
                    }
                    let isQuiet = mode == "history" || mode == "access-only"
                    await service.setQuestionsReportVaultScope(true)
                    await service.setQuestions(
                        enabled: true,
                        questions: isQuiet
                            ? []
                            : DecisionsPreview.questions()
                                + (mode == "connect" ? [PreviewVaultService.sampleConnectQuestion()] : []),
                        answerKey: try? signers?.joinKey(team: "t_7k2m5q4x3c"))
                    if mode == "vaults" || mode == "locked" {
                        let work = DecisionsPreview.workVault
                        await service.addQuestionsVault(
                            id: work.id, name: work.name, team: work.team, questions: DecisionsPreview.workQuestions(),
                            answerKey: try? signers?.joinKey(team: work.team))
                    }
                    if mode == "locked" {
                        let family = DecisionsPreview.familyVault
                        await service.addQuestionsVault(
                            id: family.id, name: family.name, team: family.team,
                            questions: DecisionsPreview.familyQuestions(),
                            answerKey: try? signers?.joinKey(team: family.team), onPhone: true, open: false)
                        await service.seedFamilyItems(vaultID: family.id)
                        await vault?.refreshInfo()
                    }
                    if let info = try? await service.info(), let id = info.selected {
                        let fixtures = DecisionsPreview.history(vaultID: id, waiting: !isQuiet)
                        await service.setRequestHistory([RequestHistoryVault(
                            vaultID: id, vaultName: "Personal", availability: .available, entries: fixtures)])
                    }
                    await model.refresh()
                    if mode == "detail" { model.notificationOpened() }
                }
            }
        }
    #endif

#endif
