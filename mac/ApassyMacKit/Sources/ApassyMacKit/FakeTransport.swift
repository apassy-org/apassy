import CryptoKit
import Foundation

/// A synthetic vault for the app, previews, and tests. It has no file or Keychain access.
public actor FakeTransport: CoreTransport {
    public static let fixturePassphrase = "correct horse battery"

    public enum TouchIDOutcome: Sendable {
        case success, cancelled, unavailable
    }

    public nonisolated let events: AsyncStream<String>
    private let eventContinuation: AsyncStream<String>.Continuation
    private let touchIDOutcome: TouchIDOutcome

    private struct Vault {
        let ref: Session.Vault
        let passphraseHash: SHA256.Digest
        let touchID: Bool
        let items: [ItemDetails]
    }

    private var vaults: [Vault]
    private var active: Vault?
    private var state: Session.State

    public init(state: Session.State = .noVault, touchIDOutcome: TouchIDOutcome = .success) {
        (events, eventContinuation) = AsyncStream.makeStream(bufferingPolicy: .unbounded)
        self.touchIDOutcome = touchIDOutcome
        self.state = state
        if state == .noVault {
            vaults = []
            active = nil
        } else {
            let personal = Vault(
                ref: Session.Vault(name: "Personal", path: "/fake/Personal.apassy"),
                passphraseHash: Self.hash(Self.fixturePassphrase), touchID: true, items: Self.fixtures
            )
            let family = Vault(
                ref: Session.Vault(name: "Family", path: "/fake/Family.apassy"),
                passphraseHash: Self.hash(Self.fixturePassphrase), touchID: false, items: []
            )
            vaults = [personal, family]
            active = personal
        }
    }

    deinit {
        eventContinuation.finish()
    }

    public func simulateAutoLock() {
        if state == .unlocked { setState(.locked) }
    }

    public func call(_ bytes: CoreRequestBytes) async throws -> String {
        let request = try bytes.consume { buffer in
            try? JSONDecoder().decode(CoreRequest.self, from: Data(buffer.dropLast()))
        }
        guard let request else {
            return try failure("invalid_input", "Invalid request.")
        }
        switch request.op {
        case "info":
            return try success(CoreInfo(version: "0.5.23", commit: ""))
        case "vaults":
            return try success(VaultList(vaults: vaults.map { vault in
                VaultRef(name: vault.ref.name, path: vault.ref.path, current: vault.ref.path == active?.ref.path)
            }, touchID: touchIDOutcome != .unavailable))
        case "session":
            return try success(session)
        case "vault_open":
            guard let vault = vaults.first(where: { $0.ref.path == request.path }) else {
                return try failure("not_found", "Vault not found.")
            }
            if active?.ref.path != vault.ref.path {
                active = vault
                setState(.locked)
            }
            return try success(session)
        case "vault_create":
            guard let name = request.name, !name.isEmpty, let passphrase = request.passphrase, !passphrase.isEmpty else {
                return try failure("invalid_input", "Enter a name and a passphrase.")
            }
            let path = "/fake/\(name).apassy"
            guard !vaults.contains(where: { $0.ref.path == path }) else {
                return try failure("exists", "That vault already exists.")
            }
            let vault = Vault(
                ref: Session.Vault(name: name, path: path),
                passphraseHash: Self.hash(passphrase),
                touchID: request.touchID == true && touchIDOutcome != .unavailable, items: []
            )
            vaults.append(vault)
            active = vault
            setState(.unlocked)
            return try success(session)
        case "unlock":
            guard let active else { return try failure("no_vault", "Open a vault first.") }
            guard let passphrase = request.passphrase, Self.hash(passphrase) == active.passphraseHash else {
                return try failure("wrong_passphrase", "The passphrase is incorrect.")
            }
            setState(.unlocked)
            return try success(session)
        case "unlock_touch_id":
            guard let active else { return try failure("no_vault", "Open a vault first.") }
            guard active.touchID else { return try failure("needs_passphrase", "Enter your passphrase.") }
            switch touchIDOutcome {
            case .success: setState(.unlocked)
            case .cancelled: return try failure("cancelled", "The operation stopped.")
            case .unavailable: return try failure("unavailable", "Touch ID is not available.")
            }
            return try success(session)
        case "lock":
            if active != nil { setState(.locked) }
            return try success(session)
        case "activity":
            return try success(EmptyResult())
        case "items", "item":
            guard let active else { return try failure("no_vault", "Open a vault first.") }
            guard state == .unlocked else { return try failure("locked", "Unlock the vault.") }
            if request.op == "item" {
                guard let item = active.items.first(where: { $0.id == request.id }) else {
                    return try failure("not_found", "Credential not found.")
                }
                return try success(item)
            }

            let query = request.query ?? ""
            let matches = active.items.filter { item in
                (request.kind == nil || request.kind == item.kind)
                    && (query.isEmpty || [item.name, item.service, item.project, item.username].contains {
                        $0.localizedCaseInsensitiveContains(query)
                    })
            }
            return try success(ItemList(items: matches.map(\.summary)))
        default:
            return try failure("invalid_input", "Unknown operation.")
        }
    }

    private static func hash(_ text: String) -> SHA256.Digest {
        SHA256.hash(data: Data(text.utf8))
    }

    private var session: Session {
        Session(state: state, vault: active?.ref, touchIDUnlock: active?.touchID ?? false)
    }

    private func setState(_ state: Session.State) {
        self.state = state
        eventContinuation.yield(#"{"topics":["session"]}"#)
    }

    private func success<Result: Codable>(_ result: Result) throws -> String {
        let envelope = CoreEnvelope(ok: true, result: result, error: nil)
        return String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
    }

    private func failure(_ code: String, _ message: String) throws -> String {
        let envelope = CoreEnvelope<EmptyResult>(
            ok: false, result: nil, error: CoreFailure(code: code, message: message)
        )
        return String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
    }

    private static let fixtures: [ItemDetails] = [
        fixture(12, "Stripe test", .apiKey, service: "api.stripe.com", host: "api.stripe.com",
                secret: "Secret", details: [Detail(name: "var", label: "Variable", value: "STRIPE_SECRET_KEY")]),
        fixture(13, "Stripe live", .apiKey, service: "api.stripe.com", host: "api.stripe.com", secret: "Secret"),
        fixture(14, "GitHub", .login, service: "github.com", username: "owner@example.com",
                website: "https://github.com", secret: "Password"),
        fixture(15, "Postgres staging", .database, host: "db.example.com", secret: "Password"),
        fixture(16, "Resend", .apiKey, service: "api.resend.com", host: "api.resend.com", secret: "Secret"),
        fixture(17, "Recovery codes", .custom, details: [Detail(name: "codes", label: "Codes", hidden: true)])
    ]

    private static func fixture(
        _ id: Int64, _ name: String, _ kind: CredentialKind, service: String = "",
        host: String = "", username: String = "", website: String = "",
        secret: String? = nil, details: [Detail] = []
    ) -> ItemDetails {
        ItemDetails(
            id: id, name: name, kind: kind, service: service, project: "", notes: "",
            username: username, website: website, host: host, revision: 3, archived: false,
            secretFields: secret.map { [SecretField(name: "secret", label: $0)] } ?? [], details: details
        )
    }
}
