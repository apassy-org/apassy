import Foundation

/// The credentials of the demo.
actor DemoVault: DemoArea {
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

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        switch method {
        case "items":
            let rows = items.map { item in
                ItemRow(
                    id: item.id, name: item.name, kind: item.kind, kindLabel: item.kindLabel, service: item.service,
                    project: item.project, folders: itemFolders[item.id].map { [$0] } ?? [], archived: item.archived
                )
            }
            return .encode(Listing(folders: folders, items: rows))
        case "item":
            guard let item = items.first(where: { $0.id == request["id"].uint64 }) else {
                return .fail("not_found", "The credential is gone.")
            }
            return .encode(item)
        case "add":
            let id = (items.map(\.id).max() ?? 0) + 1
            let login = request["kind"].string == "login"
            items.append(Self.demo(
                id, request["name"].string ?? "", login ? "login" : "api_key", login ? "Login" : "API key",
                username: request["username"].string ?? "", website: request["website"].string ?? ""
            ))
            itemFolders[id] = request["folder"].string
            return .encode(Added(id: id))
        default:
            return nil
        }
    }

    func summary() async -> JSONValue { .null }
}
