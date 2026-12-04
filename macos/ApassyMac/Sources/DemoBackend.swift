import Foundation

/// Synthetic data in memory: the window without the Rust backend (`-ApassyDemo`, or a build
/// without `APASSY_FFI`). It answers the calls of `src/desktop/headless.rs` in their shape.
/// No value here is a real credential.
actor DemoBackend: Backend {
    private static let passphrase = "demo-passphrase"

    private var locked: Bool
    private var folders: [Folder] = [
        Folder(uuid: "work", parent: nil, name: "Work", position: 0),
        Folder(uuid: "acme", parent: "work", name: "Acme", position: 0),
        Folder(uuid: "apassy", parent: "work", name: "Apassy", position: 1),
        Folder(uuid: "side", parent: nil, name: "Side Projects", position: 1),
        Folder(uuid: "infra", parent: nil, name: "Infra", position: 2),
        Folder(uuid: "home", parent: nil, name: "Home", position: 3),
    ]
    private var items: [ItemDetail] = [
        demo(1, "Home Wi-Fi", "custom", "Custom"),
        demo(2, "Netflix", "login", "Login", username: "family@example.com", website: "netflix.com"),
        demo(3, "Build server", "ssh_key", "SSH key", host: "build.internal"),
        demo(4, "Cloudflare Workers", "api_key", "API key", service: "Cloudflare"),
        demo(5, "Fly.io", "login", "Login", username: "rafal@example.com", website: "fly.io"),
        demo(6, "OpenAI API", "api_key", "API key", service: "OpenAI"),
        demo(7, "Billing database", "database", "Database", username: "billing_rw", host: "db.acme.internal"),
        demo(8, "Stripe live", "api_key", "API key", service: "Stripe"),
        demo(9, "Stripe test", "api_key", "API key", service: "Stripe"),
        demo(10, "Anthropic API", "api_key", "API key", service: "Anthropic"),
        demo(11, "GitHub deploy bot", "api_key", "API key", service: "GitHub"),
    ]
    private var itemFolders: [UInt64: String] = [
        1: "home", 2: "home", 3: "infra", 4: "infra", 5: "infra", 6: "side",
        7: "acme", 8: "acme", 9: "acme", 10: "apassy", 11: "apassy",
    ]
    private var seq: UInt64 = 0

    /// `-ApassyDemoUnlocked` starts on the list, for screenshots.
    init(locked: Bool = true) {
        self.locked = locked
    }

    private static func demo(
        _ id: UInt64, _ name: String, _ kind: String, _ label: String,
        service: String = "", username: String = "", website: String = "", host: String = ""
    ) -> ItemDetail {
        let secret = kind == "login" ? "password" : kind == "ssh_key" ? "private" : "token"
        return ItemDetail(
            id: id, name: name, kind: kind, kindLabel: label, service: service, project: "",
            username: username, website: website, host: host, databaseName: "", notes: "",
            archived: false,
            secrets: [.init(name: secret, label: secret == "password" ? "Password" : secret == "private" ? "Private key" : "Token")],
            details: []
        )
    }

    func send(_ request: Data) async -> Data {
        guard let request = try? JSONDecoder().decode(Request.self, from: request) else {
            return Self.failure("invalid_input", "The call is not JSON.")
        }
        switch request.method {
        case "state":
            return Self.success(state)
        case "unlock":
            guard request.passphrase == Self.passphrase else {
                return Self.failure("wrong_passphrase", "The passphrase does not open this vault. The demo passphrase is “\(Self.passphrase)”.")
            }
            locked = false
            return Self.success(state)
        case "lock":
            locked = true
            return Self.success(state)
        case "items" where !locked:
            let rows = items.map { item in
                ItemRow(
                    id: item.id, name: item.name, kind: item.kind, kindLabel: item.kindLabel, service: item.service,
                    project: item.project, folders: itemFolders[item.id].map { [$0] } ?? [], archived: false
                )
            }
            return Self.success(Listing(folders: folders, items: rows))
        case "item" where !locked:
            guard let item = items.first(where: { $0.id == request.id }) else {
                return Self.failure("not_found", "The credential is gone.")
            }
            return Self.success(item)
        case "add" where !locked:
            let id = (items.map(\.id).max() ?? 0) + 1
            let login = request.kind == "login"
            items.append(Self.demo(
                id, request.name ?? "", login ? "login" : "api_key", login ? "Login" : "API key",
                username: request.username ?? "", website: request.website ?? ""
            ))
            itemFolders[id] = request.folder
            return Self.success(Added(id: id))
        case "items", "item", "add":
            return Self.failure("locked", "The vault is locked.")
        default:
            return Self.failure("invalid_input", "Apassy does not know this call.")
        }
    }

    nonisolated func stop() {}

    private var state: BackendState {
        BackendState(hasVault: true, locked: locked, vaultName: "Personal (demo)", status: .init(seq: seq, text: "", kind: "neutral"))
    }

    private struct Answer<T: Encodable>: Encodable {
        var ok: Bool
        var result: T?
        var error: BackendError?
    }

    private static func encode<T: Encodable>(_ answer: Answer<T>) -> Data {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return (try? encoder.encode(answer)) ?? Data()
    }

    private static func success<T: Encodable>(_ result: T) -> Data {
        encode(Answer(ok: true, result: result, error: nil))
    }

    private static func failure(_ code: String, _ message: String) -> Data {
        encode(Answer<Added>(ok: false, result: nil, error: BackendError(code: code, message: message)))
    }
}
