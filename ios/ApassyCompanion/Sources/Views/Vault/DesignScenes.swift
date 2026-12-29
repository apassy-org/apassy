#if DEBUG && targetEnvironment(simulator)
    import ApassyVaultKit
    import UIKit

    /// The look of the running app for the pictures of the UI tests: they post a Darwin notification
    /// with its name (`setAppearance`). `XCUIDevice.appearance` changes nothing on a GitHub runner.
    enum PreviewAppearance {
        static func follow() {
            for name in ["dark", "light"] {
                CFNotificationCenterAddObserver(
                    CFNotificationCenterGetDarwinNotifyCenter(), nil,
                    { _, _, name, _, _ in
                        let dark = name.map { ($0.rawValue as String).hasSuffix("dark") } ?? false
                        Task { @MainActor in PreviewAppearance.apply(dark: dark) }
                    }, "com.wydrox.apassy.preview.\(name)" as CFString, nil, .deliverImmediately)
            }
        }

        @MainActor private static func apply(dark: Bool) {
            for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
                for window in scene.windows { window.overrideUserInterfaceStyle = dark ? .dark : .light }
            }
        }
    }

    /// `-ApassyPreviewScenes design`: the data of the agreed design (R9), for the pictures of the UI
    /// tests. A Simulator build only; every value is synthetic, and nothing leaves the process.
    enum DesignScenes {
        static var isOn: Bool { UserDefaults.standard.string(forKey: "ApassyPreviewScenes") == "design" }

        static func service() -> PreviewVaultService { PreviewVaultService(designScenesAt: Date()) }

        /// Two requests of Codex on the Mac mini: one that changes live data, and one that deletes
        /// it with a key of another project.
        static func questions(now: Date = Date()) -> [RemoteQuestion] {
            [
                question(
                    qid: "ZGVzaWduLWF0bGFzLXF1ZXN0aW9u", project: "Atlas", folder: "~/Dev/atlas", action: .change,
                    why: "First time in this project.", now: now, waited: 1),
                question(
                    qid: "ZGVzaWduLW1lcmN1cnktcXVlc3Q", project: "Mercury", folder: "~/Dev/mercury", action: .delete,
                    why: "This key belongs to another project.", now: now, waited: 0),
            ]
        }

        private static func question(
            qid: String, project: String, folder: String, action: QuestionAction, why: String, now: Date,
            waited: Int64
        ) -> RemoteQuestion {
            let at = Int64(now.timeIntervalSince1970) - waited
            let card = QuestionCard(
                askerDevice: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", createdAt: at,
                run: QuestionRun(
                    id: "design-\(project)", agent: "codex", command: ["pnpm", "run", "verify-integration"], cwd: folder,
                    envNames: ["STRIPE_SECRET_KEY"], purpose: "Verify that payments work in \(project).", risk: action == .delete ? why : "",
                    userRequest: "", requestSource: "", agentRequest: "", hosts: ["api.stripe.com"]),
                question: QuestionInfo(
                    items: [
                        .init(
                            itemID: qid, name: "Stripe · Payments API key", production: true, unconfirmed: false,
                            alwaysAsk: false)
                    ], project: .init(key: "\(folder)/.git", label: project), action: action, production: true, why: why,
                    validAnswers: ["once"]),
                digest: String(repeating: "0", count: 64))
            return RemoteQuestion(
                qid: qid, state: .open, askerName: "Mac mini", createdAt: at,
                expiresAt: at + Int64(Decisions.questionLifetime), card: card)
        }
    }

    /// The review of a move between the two vaults of the scenes. It changes nothing: a commit fails.
    extension PreviewVaultService: VaultTransferCore {
        func vaultTransferPreview<Answer: Decodable & Sendable>(
            source: String, destination: String, itemID: UInt64, revision: UInt64, folder: String?
        ) async throws -> Answer {
            let item = try await bound(to: source).item(id: itemID)
            let folders = try await bound(to: destination).folders()
            let people = ["Ola Nowak", "Jan Lis", "Ewa Park"].enumerated().map { index, name in
                VaultTransferPreview.Party(
                    kind: .person, id: "acct-design-\(index + 1)", name: name, access: .readsVault)
            }
            let preview = VaultTransferPreview(
                digest: String(repeating: "d", count: 64), itemID: itemID, title: item.row.title,
                kind: VaultTransferPreview.Kind(rawValue: item.row.kind.rawValue) ?? .custom, revision: revision,
                fields: item.fields.map { .init(name: $0.label, secret: $0.secret) }, hasPasskey: false,
                archived: false, alwaysAsk: item.alwaysAsk == true, folder: folder,
                folderPath: folders.path(to: folder), access: .init(gains: [], keeps: [], loses: people),
                warnings: [], finishesEarlier: false)
            return try Self.answer(PreviewReply(preview: preview, expires_in: 120))
        }

        func vaultTransferCommit<Answer: Decodable & Sendable>(digest: String) async throws -> Answer {
            throw VaultError(.notAllowed, "The preview moves nothing.")
        }

        func vaultTransferCancel(digest: String?) async throws {}

        private struct PreviewReply: Encodable {
            let preview: VaultTransferPreview
            let expires_in: Int
        }

        private static func answer<Answer: Decodable>(_ reply: PreviewReply) throws -> Answer {
            try JSONDecoder().decode(Answer.self, from: JSONEncoder().encode(reply))
        }
    }
#endif
