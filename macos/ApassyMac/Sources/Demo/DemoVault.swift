import Foundation

/// The credentials of the demo: the calls of `src/desktop/headless/vault.rs` on synthetic
/// data in memory. No value is a real credential; a revealed value says it is a demo.
actor DemoVault: DemoArea {
    struct Detail {
        var label: String
        var value: String
        var hidden: Bool
    }

    struct Item {
        var id: UInt64
        var name: String
        var kind: String
        var service = ""
        var project = ""
        var username = ""
        var website = ""
        var host = ""
        var databaseName = ""
        var publicLabel = ""
        var variable: String?
        var notes = ""
        var folders: [String] = []
        var archived = false
        var daysAgo: UInt64
        var revision: UInt64 = 3
        /// "production", "staging", "development", "local", or nil (no declaration).
        var environment: String?
        /// Only a default found the environment: the page asks "Is this a development key?".
        var confirmed = true
        var otp = false
        var details: [Detail] = []
        var alwaysAsk = false
        var uses: [ItemDetail.Use] = []
        var rules: [ItemDetail.Rule] = []
        var hosts: [String] = []
        var revealed = false
        var codeShown = false

        var kindLabel: String {
            switch kind {
            case "login": "Login"
            case "api_key": variable?.hasSuffix("_SECRET_KEY") == true ? "Secret key" : "API key"
            case "ssh_key": "SSH key"
            case "database": "Database"
            default: "Custom"
            }
        }

        var secretField: (name: String, label: String) {
            switch kind {
            case "login", "database": ("password", "Password")
            case "ssh_key": ("private", "Private key")
            case "api_key": ("token", "Secret")
            default: ("custom", "Secret")
            }
        }
    }

    private var folders: [Folder] = [
        Folder(uuid: "work", parent: nil, name: "Work", position: 0),
        Folder(uuid: "acme", parent: "work", name: "Acme", position: 0),
        Folder(uuid: "apassy", parent: "work", name: "Apassy", position: 1),
        Folder(uuid: "side", parent: nil, name: "Side Projects", position: 1),
        Folder(uuid: "infra", parent: nil, name: "Infra", position: 2),
        Folder(uuid: "home", parent: nil, name: "Home", position: 3),
        Folder(uuid: "taxes", parent: "home", name: "Taxes", position: 0),
    ]
    private var items: [Item]
    private var order = "newest"
    private var changes: UInt64 = 0
    private var undo: (label: String, folders: [UInt64: [String]])?
    /// The import of `organize.rs`: the step and the switches of the preview.
    private var importStep: (read: Bool, report: ImportAnswer.Report?) = (false, nil)
    private var declarations: Set<UInt64> = []

    /// The name of the credential `id` or of the folder `folder` of a call.
    func name(of request: JSONValue) -> String? {
        if let uuid = request["folder"].string { return folders.first { $0.uuid == uuid }?.name }
        return request["id"].uint64.flatMap { id in items.first { $0.id == id }?.name }
    }

    init() {
        let uses: [ItemDetail.Use] = [
            .init(id: 1, who: "Claude Code in shop", command: "stripe charges list --limit 5", outcome: "Allowed automatically", mark: "allowed", when: "12 min ago"),
            .init(id: 2, who: "Cursor in shop", command: "curl api.stripe.com/v1/refunds", outcome: "You allowed once, on this Mac", mark: "owner", when: "2 h ago"),
            .init(id: 3, who: "Codex in billing", command: "stripe customers delete cus_…", outcome: "You denied it, on iPhone", mark: "refused", when: "Yesterday"),
            .init(id: 4, who: "Claude Code in shop", command: "stripe balance retrieve", outcome: "Allowed by your answer", mark: "allowed", when: "2 days ago"),
        ]
        items = [
            Item(id: 1, name: "GitHub", kind: "login", username: "octo@example.com", website: "https://github.com/login",
                 notes: "Recovery codes are in the safe.", folders: ["apassy"], daysAgo: 1, environment: "development",
                 otp: true, details: [Detail(label: "Recovery code", value: "demo-recovery-code", hidden: true)],
                 uses: [uses[0]]),
            Item(id: 2, name: "Stripe live", kind: "api_key", service: "Stripe", project: "shop", variable: "STRIPE_SECRET_KEY",
                 folders: ["acme"], daysAgo: 3, environment: "production", uses: uses,
                 rules: [
                    .init(title: "Allow read in shop", line: "All agents · production · your answer on this Mac, 3 days ago", checked: false),
                    .init(title: "Never for Cursor", line: nil, checked: true),
                 ],
                 hosts: ["api.stripe.com"]),
            Item(id: 3, name: "Stripe test", kind: "api_key", service: "Stripe", project: "shop", variable: "STRIPE_SECRET_KEY",
                 folders: ["acme"], daysAgo: 4, environment: "development", hosts: ["api.stripe.com"]),
            Item(id: 4, name: "Netflix", kind: "login", username: "family@example.com", website: "netflix.com",
                 folders: ["home"], daysAgo: 30),
            Item(id: 5, name: "Home Wi-Fi", kind: "custom", notes: "Guest network: Apassy-Guest.", folders: ["home"], daysAgo: 60,
                 details: [Detail(label: "Network", value: "Apassy-Home", hidden: false)]),
            Item(id: 6, name: "Build server", kind: "ssh_key", host: "build.internal", publicLabel: "ed25519 build@ci",
                 folders: ["infra"], daysAgo: 12, environment: "staging", hosts: ["build.internal"]),
            Item(id: 7, name: "Cloudflare Workers", kind: "api_key", service: "Cloudflare", variable: "CLOUDFLARE_API_TOKEN",
                 folders: ["infra"], daysAgo: 0, environment: "production", confirmed: false, hosts: ["api.cloudflare.com"]),
            Item(id: 8, name: "Fly.io", kind: "login", username: "ops@example.com", website: "https://fly.io/app/sign-in",
                 folders: ["infra"], daysAgo: 20),
            Item(id: 9, name: "OpenAI API", kind: "api_key", service: "OpenAI", variable: "OPENAI_API_KEY",
                 folders: ["side"], daysAgo: 8, environment: "development", hosts: ["api.openai.com"]),
            Item(id: 10, name: "Billing database", kind: "database", username: "billing_rw", host: "db.acme.internal",
                 databaseName: "billing", folders: ["acme"], daysAgo: 15, environment: "production", alwaysAsk: true,
                 hosts: ["db.acme.internal"]),
            Item(id: 11, name: "Anthropic API", kind: "api_key", service: "Anthropic", variable: "ANTHROPIC_API_KEY",
                 folders: ["apassy"], daysAgo: 2, environment: "development", hosts: ["api.anthropic.com"]),
            Item(id: 12, name: "GitHub deploy bot", kind: "api_key", service: "GitHub", variable: "GITHUB_TOKEN",
                 folders: ["apassy"], daysAgo: 5, environment: "production", hosts: ["api.github.com"]),
            Item(id: 13, name: "Heroku (old)", kind: "login", username: "octo@example.com", website: "heroku.com",
                 archived: true, daysAgo: 400),
            Item(id: 14, name: "AWS root", kind: "login", username: "root@example.com", website: "https://console.aws.amazon.com",
                 folders: ["infra"], daysAgo: 90, environment: "production", otp: true, alwaysAsk: true),
        ]
        // A pair that "Find Duplicates" names: the same login twice.
        items.append(Item(id: 15, name: "GitHub (old laptop)", kind: "login", username: "octo@example.com",
                          website: "github.com", daysAgo: 200))
        if CommandLine.arguments.contains("-ApassyDemoEmpty") { items = [] }
        // `-ApassyDemoLong`: long names, for truncation and wrapping checks.
        if CommandLine.arguments.contains("-ApassyDemoLong"), let first = items.indices.first {
            items[first].name = "GitHub Enterprise Production Deploy Account of the Payments Platform Team (Ireland)"
            items[first].username = "very.long.service.account.name.for.deployments@payments-platform.example.com"
        }
        if CommandLine.arguments.contains("-ApassyDemoRevealed") {
            for index in items.indices { items[index].revealed = true }
        }
    }

    /// "Yesterday", "3 days ago".
    private static func daysAgo(_ days: UInt64) -> String {
        days == 1 ? "Yesterday" : "\(days) days ago"
    }

    // MARK: Calls

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        let id = request["id"].uint64
        switch method {
        case "items":
            return .encode(listing())
        case "search":
            let query = (request["query"].string ?? "").lowercased()
            let found = items.filter { item in
                [item.name, item.username, item.website, item.host, item.service, item.project, item.notes]
                    .contains { $0.lowercased().contains(query) }
            }
            return .encode(SearchResult(ids: found.map(\.id)))
        case "set_order":
            order = request["order"].string ?? order
            return .ok([:])
        case "item":
            guard let item = find(id) else { return gone }
            return .encode(detail(item, history: request["history"].bool ?? false))
        case "edit_form":
            guard let item = find(id) else { return gone }
            return .encode(editForm(item))
        case "add":
            return add(request)
        case "update":
            return update(request)
        case "reveal":
            guard let id, find(id) != nil else { return gone }
            return .ownerCheck(action: "Show the secret values of this item for 30 seconds.", status: "") { await self.set(id) { $0.revealed = true } }
        case "hide":
            guard let id else { return gone }
            return mutate(id) { $0.revealed = false; $0.codeShown = false }
        case "copy_field":
            guard let item = find(id) else { return gone }
            return .ownerCheck(action: "Copy the \(item.secretField.label.lowercased()) of “\(item.name)”. Apassy clears the clipboard soon after.") {}
        case "show_code":
            guard let item = find(id) else { return gone }
            return .ownerCheck(action: "Show the one-time password of “\(item.name)” for 30 seconds.", status: "") { await self.set(item.id) { $0.codeShown = true } }
        case "copy_code":
            guard let item = find(id) else { return gone }
            return .ownerCheck(action: "Copy the one-time password of “\(item.name)”. Apassy clears the clipboard soon after.") {}
        case "hide_code":
            guard let id else { return gone }
            return mutate(id) { $0.codeShown = false }
        case "archive":
            guard let id else { return gone }
            return mutate(id) { $0.archived = true; $0.revealed = false }
        case "unarchive":
            guard let item = find(id) else { return gone }
            return .ownerCheck(action: "Bring “\(item.name)” back from the archive. Agents can use it again.") { await self.set(item.id) { $0.archived = false } }
        case "delete":
            guard let item = find(id) else { return gone }
            return .ownerCheck(action: "Delete “\(item.name)” for good.") { await self.remove(item.id) }
        case "set_always_ask":
            guard let item = find(id) else { return gone }
            if request["on"].bool == true { return mutate(item.id) { $0.alwaysAsk = true } }
            return .ownerCheck(action: "Turn off “Always ask me” for “\(item.name)”. The bouncer decides each use.") { await self.set(item.id) { $0.alwaysAsk = false } }
        case "set_environment":
            guard let item = find(id), let environment = request["environment"].string else { return gone }
            if environment == "production" { return mutate(item.id) { $0.environment = environment; $0.confirmed = true } }
            return .ownerCheck(action: "Mark “\(item.name)” as \(environment). The bouncer is less careful with it.") {
                await self.set(item.id) { $0.environment = environment; $0.confirmed = true }
            }
        case "remove_rule":
            guard let item = find(id), let index = request["index"].uint64.map(Int.init), index < item.rules.count else { return gone }
            if !item.rules[index].checked { return mutate(item.id) { $0.rules.remove(at: index) } }
            return .ownerCheck(action: "Remove “\(item.rules[index].title)”. The bouncer decides each use.") { await self.set(item.id) { $0.rules.remove(at: index) } }
        case "move_items", "add_to_folder", "remove_from_folder":
            return changeFolders(method, request)
        case "undo_move":
            guard let undo else { return .fail("invalid_input", "Nothing to undo.") }
            for (id, previous) in undo.folders { _ = mutateItem(id) { $0.folders = previous } }
            self.undo = nil
            changes += 1
            return .ok(.null)
        default:
            return organize(method, request)
        }
    }

    func summary() async -> JSONValue {
        ["changes": .number(Double(changes)), "revealed": .bool(items.contains { $0.revealed || $0.codeShown }), "undo": .bool(undo != nil)]
    }

    // MARK: Answers

    private var gone: DemoReply { .fail("not_found", "The credential is gone.") }

    private func find(_ id: UInt64?) -> Item? { items.first { $0.id == id } }

    private func set(_ id: UInt64, _ change: (inout Item) -> Void) {
        _ = mutateItem(id, change)
    }

    private func remove(_ id: UInt64) {
        items.removeAll { $0.id == id }
        changes += 1
    }

    private func mutateItem(_ id: UInt64, _ change: (inout Item) -> Void) -> Bool {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return false }
        change(&items[index])
        changes += 1
        return true
    }

    private func mutate(_ id: UInt64, _ change: (inout Item) -> Void) -> DemoReply {
        // Null: the backend answers `state` (DemoBackend writes it).
        mutateItem(id, change) ? .ok(.null) : gone
    }

    private func listing() -> Listing {
        let now = UInt64(Date().timeIntervalSince1970)
        let rows = items.map { item in
            ItemRow(
                id: item.id, name: item.name, kind: item.kind, kindLabel: item.kindLabel, service: item.service,
                project: item.project, folders: item.folders, archived: item.archived, conflict: false,
                subtitle: item.username.isEmpty ? item.kindLabel : item.username, username: item.username,
                production: item.environment == "production" && item.confirmed, createdAt: now - item.daysAgo * 86_400
            )
        }
        return Listing(folders: folders, items: rows, order: order, review: [], undo: undo?.label)
    }

    private func path(_ uuid: String) -> String {
        var names: [String] = []
        var current: String? = uuid
        while let id = current, let folder = folders.first(where: { $0.uuid == id }) {
            names.insert(folder.name, at: 0)
            current = folder.parent
        }
        return names.joined(separator: " › ")
    }

    private func detail(_ item: Item, history: Bool) -> ItemDetail {
        let secret = item.secretField
        let environment = item.environment.map { $0.prefix(1).uppercased() + $0.dropFirst() }
        let cap: ItemDetail.Cap? = item.confirmed ? environment.map { .init(label: $0, production: $0 == "Production") } : nil
        let status: String
        if item.archived {
            status = "Agents cannot use it while it is archived."
        } else if item.alwaysAsk {
            status = "Each use by an agent waits for you."
        } else if item.environment == nil {
            status = "Each run waits for you until you set the environment."
        } else if item.environment == "production" {
            status = "You allow production once; then the bouncer decides each use more strictly."
        } else {
            status = "The bouncer decides each use and asks you when it is not sure."
        }
        let link: ItemDetail.Link? = item.website.isEmpty ? nil : {
            let url = item.website.contains("://") ? item.website : "https://\(item.website)"
            let host = URL(string: url)?.host() ?? item.website
            return .init(host: host, url: url)
        }()
        return ItemDetail(
            id: item.id, revision: item.revision, name: item.name, kind: item.kind, kindLabel: item.kindLabel,
            provider: item.service.isEmpty ? nil : item.service, cap: cap, service: item.service, project: item.project,
            username: item.username, website: item.website, websiteLink: link,
            addWebsite: item.kind == "login" && item.website.isEmpty && !item.archived,
            host: item.host, databaseName: item.databaseName, publicLabel: item.publicLabel, variable: item.variable,
            notes: item.notes, archived: item.archived,
            secrets: [.init(name: secret.name, label: secret.label, value: item.revealed ? demoValue(item) : nil, copyable: true)],
            codes: item.otp ? [.init(name: "detail_one_time_password", label: "One-time password",
                                     code: item.codeShown ? "482 913" : nil, left: 30 - Int(Date().timeIntervalSince1970) % 30,
                                     period: 30, error: nil)] : [],
            details: item.details.enumerated().map { index, detail in
                .init(name: "detail_\(index)", label: detail.label, value: detail.hidden ? nil : detail.value, hidden: detail.hidden,
                      setupKey: false, revealed: detail.hidden && item.revealed ? detail.value : nil, copyable: detail.hidden,
                      imported: false)
            },
            revealed: item.revealed,
            note: item.revealed ? "Anyone who can see your screen can read the values. They hide after 30 seconds." :
                item.codeShown ? "The code is visible for 30 seconds, or until you hide it or lock the vault." : nil,
            folders: item.folders, folderLabel: item.folders.isEmpty ? "No folder" : item.folders.map(path).joined(separator: ", "),
            canAddFolder: item.folders.count < folders.count, canAddDetail: item.details.count < 20,
            conflict: nil, review: nil,
            environmentQuestion: !item.confirmed && !item.archived
                ? "It goes to \(item.hosts.first ?? "its provider"). Until you answer, the bouncer treats it as production." : nil,
            passkey: nil, agentsUseIt: true, uses: item.uses, scopes: [], rules: item.rules,
            access: .init(
                status: item.rules.isEmpty ? status : "\(status) Your rules also apply.",
                alwaysAsk: item.alwaysAsk, alwaysAskNote: "Each use by an agent waits for you.",
                environment: item.environment == nil ? "Not set" : item.confirmed ? environment ?? "" : "Not confirmed",
                canChooseEnvironment: item.environment != nil,
                environmentNote: item.environment == nil ? "Each run waits for you until you set it."
                    : item.confirmed ? nil : "Treated as production until you choose one.",
                hosts: item.hosts,
                hostsNote: item.hosts.isEmpty ? "A command that names a host waits for you, unless your answer covers it." : nil,
                declaration: item.environment == nil ? nil : item.confirmed ? "Set by you" : "Set automatically"
            ),
            history: history ? .init(
                events: [
                    .init(id: 3, text: "Edited name, Username", detail: nil, when: "Yesterday"),
                    .init(id: 2, text: "Moved", detail: item.folders.isEmpty ? "No folder" : path(item.folders[0]), when: "3 days ago"),
                    .init(id: 1, text: "Added", detail: nil, when: Self.daysAgo(item.daysAgo)),
                ],
                requests: item.uses.prefix(2).enumerated().map { index, use in
                    .init(id: UInt64(index), agent: use.who, operation: use.command, decision: use.mark == "refused" ? "Denied" : "Allowed",
                          reason: "", when: use.when)
                }
            ) : nil,
            footer: item.daysAgo == 0 ? "Added today" : "Added \(Self.daysAgo(item.daysAgo).lowercased()) · Changed yesterday"
        )
    }

    /// A revealed value of the demo: plainly not a real credential.
    private func demoValue(_ item: Item) -> String {
        switch item.kind {
        case "login", "database": "demo-password-not-real"
        case "ssh_key": "-----BEGIN DEMO KEY-----\nnot-a-real-private-key\n-----END DEMO KEY-----"
        default: "demo-token-not-a-real-key"
        }
    }

    private func editForm(_ item: Item) -> EditForm {
        let fields: [EditForm.Field] = switch item.kind {
        case "login": [.init(key: "username", label: "Username", value: item.username), .init(key: "website", label: "Website", value: item.website)]
        case "database": [.init(key: "username", label: "Username", value: item.username), .init(key: "host", label: "Host", value: item.host),
                          .init(key: "database_name", label: "Database", value: item.databaseName)]
        case "ssh_key": [.init(key: "public_label", label: "Public key", value: item.publicLabel)]
        case "custom": [.init(key: "field_name", label: "Field name", value: "secret")]
        default: []
        }
        let secrets: [EditForm.SecretField] = switch item.kind {
        case "login", "database": [.init(key: "password", label: "Password")]
        case "ssh_key": [.init(key: "private_key", label: "Private key"), .init(key: "key_passphrase", label: "Key passphrase")]
        case "custom": [.init(key: "custom_value", label: "Secret value")]
        default: [.init(key: "token", label: "Token")]
        }
        var details = item.details.enumerated().map { index, detail in
            EditForm.CustomDetail(label: detail.label, value: detail.hidden ? "" : detail.value, hidden: detail.hidden,
                                  stored: detail.hidden ? "detail_\(index)" : nil, locked: false)
        }
        if item.otp {
            details.insert(.init(label: "One-time password", value: "", hidden: true, stored: "detail_one_time_password", locked: true), at: 0)
        }
        return EditForm(
            id: item.id, revision: item.revision, kind: item.kind, kindLabel: item.kindLabel, name: item.name, fields: fields,
            secrets: secrets, service: item.service, project: item.project, notes: item.notes, details: details,
            maxDetails: 20, otpLabel: "One-time password", passkeyOnly: false
        )
    }

    private func add(_ request: JSONValue) -> DemoReply {
        guard let name = request["name"].string, !name.trimmingCharacters(in: .whitespaces).isEmpty else {
            return .fail("invalid_input", "Type a name.")
        }
        let id = (items.map(\.id).max() ?? 0) + 1
        var item = Item(id: id, name: name, kind: request["kind"].string ?? "api_key", daysAgo: 0)
        item.username = request["username"].string ?? ""
        item.website = request["website"].string ?? ""
        item.host = request["host"].string ?? ""
        item.databaseName = request["database_name"].string ?? ""
        item.service = request["service"].string ?? ""
        item.project = request["project"].string ?? ""
        item.notes = request["notes"].string ?? ""
        item.otp = !(request["otp"].string ?? "").isEmpty
        item.folders = request["folder"].string.map { [$0] } ?? []
        items.append(item)
        changes += 1
        return .encode(AddedItem(id: id, folder: request["folder"].string))
    }

    private func update(_ request: JSONValue) -> DemoReply {
        guard let item = find(request["id"].uint64) else { return gone }
        guard request["revision"].uint64 == item.revision else {
            return .fail("conflict", "The credential changed on another device. Close the sheet and edit again.")
        }
        guard let name = request["name"].string, !name.trimmingCharacters(in: .whitespaces).isEmpty else {
            return .fail("invalid_input", "Type a name.")
        }
        let rows: [JSONValue] = if case .array(let rows) = request["details"] { rows } else { [] }
        // The backend answers whether it changed (`update` in vault.rs), not `state`.
        _ = mutateItem(item.id) { item in
            item.name = name
            item.username = request["username"].string ?? item.username
            item.website = request["website"].string ?? item.website
            item.host = request["host"].string ?? item.host
            item.databaseName = request["database_name"].string ?? item.databaseName
            item.publicLabel = request["public_label"].string ?? item.publicLabel
            item.service = request["service"].string ?? item.service
            item.project = request["project"].string ?? item.project
            item.notes = request["notes"].string ?? item.notes
            item.otp = rows.contains { $0["label"].string == "One-time password" }
            item.details = rows.filter { $0["label"].string != "One-time password" }.map { row in
                Detail(label: row["label"].string ?? "", value: row["value"].string ?? "demo-hidden-value", hidden: row["hidden"].bool ?? false)
            }
            item.revision += 1
            item.revealed = false
        }
        return .encode(UpdateResult(changed: true))
    }

    /// The folder changes of `ui::folders`, with one Undo.
    private func changeFolders(_ method: String, _ request: JSONValue) -> DemoReply {
        let ids: [UInt64] = if case .array(let ids) = request["ids"] { ids.compactMap(\.uint64) } else { [] }
        let folder = request["folder"].string
        let place = request["place"].string
        var previous: [UInt64: [String]] = [:]
        for id in ids {
            guard let item = find(id) else { continue }
            previous[id] = item.folders
            _ = mutateItem(id) { item in
                switch method {
                case "add_to_folder":
                    if let folder, !item.folders.contains(folder) { item.folders.append(folder) }
                case "remove_from_folder":
                    item.folders.removeAll { $0 == folder }
                default:
                    if let place {
                        // The folder through which the credential is in the list goes.
                        let below = subtree(place)
                        if let from = item.folders.first(where: { $0 == place }) ?? item.folders.first(where: below.contains) {
                            item.folders.removeAll { $0 == from }
                        }
                    } else {
                        item.folders = []
                    }
                    if let folder, !item.folders.contains(folder) { item.folders.append(folder) }
                }
            }
        }
        let label = switch method {
        case "add_to_folder": "Undo Add"
        case "remove_from_folder": "Undo Remove"
        default: "Undo Move"
        }
        undo = previous.isEmpty ? undo : (label, previous)
        struct Result: Encodable { var changed: Bool; var undo: String? }
        return .encode(Result(changed: !previous.isEmpty, undo: previous.isEmpty ? nil : label))
    }

    private func subtree(_ uuid: String) -> Set<String> {
        var found: Set<String> = [uuid]
        var grew = true
        while grew {
            let more = folders.filter { $0.parent.map(found.contains) == true && !found.contains($0.uuid) }.map(\.uuid)
            grew = !more.isEmpty
            found.formUnion(more)
        }
        return found
    }
}

// MARK: Organizing (`src/desktop/headless/organize.rs`)

extension DemoVault {
    fileprivate func organize(_ method: String, _ request: JSONValue) -> DemoReply? {
        let id = request["id"].uint64
        switch method {
        case "new_form":
            return newForm(request["kind"].string ?? "api_key")
        case "detect_paste":
            return .encode(detectPaste(request["text"].string ?? "").detection)
        case "add_pasted":
            return addPasted(request)
        case "create_folder":
            guard let name = request["name"].string?.trimmingCharacters(in: .whitespaces), !name.isEmpty else {
                return .fail("invalid_input", "Type a name.")
            }
            let parent = request["parent"].string
            guard !folders.contains(where: { $0.parent == parent && $0.name.lowercased() == name.lowercased() }) else {
                return .fail("invalid_input", "A folder with this name is already there.")
            }
            let uuid = "folder-\(folders.count + 1)"
            folders.append(Folder(uuid: uuid, parent: parent, name: name, position: Int64(folders.count)))
            changes += 1
            return .encode(FolderCreated(uuid: uuid))
        case "rename_folder":
            guard let index = folders.firstIndex(where: { $0.uuid == request["uuid"].string }) else { return folderGone }
            folders[index].name = request["name"].string ?? folders[index].name
            changes += 1
            return .ok([:])
        case "move_folder":
            guard let uuid = request["uuid"].string, let index = folders.firstIndex(where: { $0.uuid == uuid }) else { return folderGone }
            let parent = request["parent"].string
            if let parent, subtree(uuid).contains(parent) { return .fail("invalid_input", "A folder cannot move into itself.") }
            folders[index].parent = parent
            changes += 1
            return .ok([:])
        case "delete_folder":
            guard let uuid = request["uuid"].string, let folder = folders.first(where: { $0.uuid == uuid }) else { return folderGone }
            for index in folders.indices where folders[index].parent == uuid { folders[index].parent = folder.parent }
            for index in items.indices where items[index].folders.contains(uuid) {
                items[index].folders.removeAll { $0 == uuid }
                if let parent = folder.parent, !items[index].folders.contains(parent) { items[index].folders.append(parent) }
            }
            folders.removeAll { $0.uuid == uuid }
            changes += 1
            return .encode(FolderDeleted(parent: folder.parent))
        case "import_read":
            importStep = (true, nil)
            return .encode(importAnswer())
        case "import_run":
            let chosen: [UInt64] = if case .array(let ids) = request["selected"] { ids.compactMap(\.uint64) } else { [] }
            for index in chosen where index < 3 {
                let title = ["Stripe test key", "Stripe copy", "Deploy key"][Int(index)]
                items.append(Item(id: (items.map(\.id).max() ?? 0) + 1, name: title, kind: index == 2 ? "ssh_key" : "api_key",
                                  service: index == 2 ? "" : "Stripe", daysAgo: 0))
            }
            importStep = (false, .init(imported: chosen.filter { $0 < 3 }.count,
                                       failed: chosen.contains(3) ? [.init(title: "Visa", reason: "A credit card has no field that Apassy keeps.")] : [],
                                       file: "/Users/demo/Downloads/1PasswordExport.1pux", deleted: nil, deleteError: nil, duplicates: true))
            changes += 1
            return .encode(importAnswer())
        case "import_delete_file":
            importStep.report?.deleted = true
            return .encode(importAnswer())
        case "import_close":
            importStep = (false, nil)
            return .ok([:])
        case "duplicates":
            return .encode(DuplicateGroups(groups: duplicateGroups()))
        case "merge_duplicates", "merge_identical":
            for group in duplicateGroups() where method == "merge_identical" ? group.identical : group.group == request["group"].uint64 {
                let keep = request["keep"].uint64 ?? group.keep ?? group.ids[0]
                for other in group.ids where other != keep { set(other) { $0.archived = true } }
            }
            return .encode(DuplicateGroups(groups: duplicateGroups()))
        case "hosts_and_risk":
            guard let item = find(id) else { return gone }
            let declared = item.environment != nil || declarations.contains(item.id)
            return .encode(HostsAndRisk(
                note: "Agents never receive a secret value. They ask Apassy to run a command or to call an API, and Apassy decides.",
                declaration: declared
                    ? .init(set: true, subtitle: "\(item.service.isEmpty ? "Project" : "\(item.service) · project") \(item.project.isEmpty ? "personal" : item.project)",
                            value: "\((item.environment ?? "production").capitalized) · \(item.environment == "production" ? "high" : "medium") risk")
                    : .init(set: false, subtitle: "Every agent run with this credential waits for you.", value: "Not set"),
                variable: .init(value: item.variable ?? "Automatic"),
                connector: item.kind == "api_key" ? .init(value: "None") : nil
            ))
        case "declaration_form":
            guard let item = find(id) else { return gone }
            let environment = request["environment"].string ?? item.environment ?? "production"
            let stripe = DeclarationForm.Provider(id: "stripe", label: "Stripe", knownHosts: ["api.stripe.com", "files.stripe.com"])
            return .encode(DeclarationForm(
                id: item.id, stored: item.environment != nil, hasSuggestion: !item.service.isEmpty, project: item.project,
                provider: item.service == "Stripe" ? "stripe" : nil, environment: environment,
                risk: environment == "production" ? "high" : "medium", scope: "read-write", reversibility: "partial",
                suggestedProvider: item.service == "Stripe" ? "stripe" : nil,
                suggested: .init(environment: .init(value: "production", conflict: false, reason: "The key starts with sk_live_."),
                                 risk: nil, scope: nil, reversibility: nil),
                options: .init(environment: ["local", "development", "staging", "production"], risk: ["low", "medium", "high"],
                               scope: ["read-only", "read-write", "admin"], reversibility: ["reversible", "partial", "irreversible"]),
                providers: [
                    .init(id: "anthropic", label: "Anthropic", knownHosts: ["api.anthropic.com"]),
                    .init(id: "github", label: "GitHub", knownHosts: ["api.github.com"]),
                    stripe,
                ],
                reasons: ["The key starts with sk_live_: a live Stripe key."],
                acceptance: "Suggested declarations saved without a change: 7 of 9 (78%). Changed fields: environment 1, risk 1."
            ))
        case "save_declaration":
            guard let item = find(id) else { return gone }
            guard !(request["project"].string ?? "").trimmingCharacters(in: .whitespaces).isEmpty else {
                return .fail("invalid_input", "Type the project name.")
            }
            let environment = request["environment"].string
            return .ownerCheck(action: "Save the declaration of “\(item.name)”. The bouncer uses it for each agent request.") {
                await self.set(item.id) { $0.environment = environment; $0.confirmed = true; $0.project = request["project"].string ?? "" }
            }
        case "variable_form":
            guard let item = find(id) else { return gone }
            return .encode(VariableForm(
                id: item.id, envName: item.variable ?? "", field: item.secretField.name,
                fields: [.init(name: item.secretField.name, label: item.secretField.label)],
                placeholder: !item.hosts.isEmpty, hosts: item.hosts.joined(separator: ", "), hasBinding: item.variable != nil,
                placeholderHint: "The program gets a placeholder with the form of the key. Apassy puts the real value into HTTPS requests to these hosts and their subdomains, and nowhere else.",
                realValueHint: "The program gets the real value. It can print it, save it, or send it to any host. The output shows [apassy:NAME] in place of the value."
            ))
        case "save_variable":
            guard let item = find(id) else { return gone }
            let name = request["env_name"].string ?? ""
            if name == "PATH" || name.hasPrefix("DYLD_") {
                return .fail("invalid_input", "Use A-Z, 0-9, and _ and start with a letter or _. System names such as PATH or DYLD_* are not permitted.")
            }
            return .ownerCheck(action: "Save the command settings of “\(item.name)”. They decide which secret a process gets.") {
                await self.set(item.id) { $0.variable = name.isEmpty ? nil : name }
            }
        case "remove_variable":
            guard let id else { return gone }
            return mutate(id) { $0.variable = nil }
        case "connector_form":
            guard let item = find(id) else { return gone }
            return .encode(ConnectorForm(id: item.id, profile: "Reporting API v0", baseUrl: "", hasConnector: false))
        case "save_connector":
            guard let item = find(id) else { return gone }
            guard let url = request["base_url"].string, url.hasPrefix("https://") || url.hasPrefix("http://127.0.0.1") || url.hasPrefix("http://localhost") else {
                return .fail("invalid_input", "Use https://, or http:// on this computer only.")
            }
            return .ownerCheck(action: "Save the connector of “\(item.name)”. It decides where the token goes.") {}
        case "remove_connector":
            return .ok([:])
        default:
            return nil
        }
    }

    private var folderGone: DemoReply { .fail("not_found", "The folder is gone. Another Mac may have deleted it.") }

    private func newForm(_ kind: String) -> DemoReply {
        typealias Input = NewForm.Input
        let fields: [Input] = switch kind {
        case "login": [Input(key: "username", label: "Username", optional: false), Input(key: "website", label: "Website", optional: true)]
        case "database": [Input(key: "username", label: "Username", optional: false), Input(key: "host", label: "Host", optional: false),
                          Input(key: "database_name", label: "Database", optional: false)]
        case "ssh_key": [Input(key: "public_label", label: "Public key", optional: true)]
        case "custom": [Input(key: "field_name", label: "Field name", optional: false)]
        default: []
        }
        let secrets: [Input] = switch kind {
        case "login", "database": [Input(key: "password", label: "Password", optional: false)]
        case "ssh_key": [Input(key: "private_key", label: "Private key", optional: false), Input(key: "key_passphrase", label: "Key passphrase", optional: true)]
        case "custom": [Input(key: "custom_value", label: "Secret value", optional: false)]
        default: [Input(key: "token", label: "Token", optional: false)]
        }
        let placeholder = ["login": "GitHub", "api_key": "Stripe live key", "ssh_key": "Deploy key", "database": "Production Postgres"][kind] ?? "Webhook secret"
        return .encode(NewForm(kind: kind, kindLabel: kind, namePlaceholder: placeholder, fields: fields, secrets: secrets,
                               otp: kind == "login", otpLabel: "One-time password"))
    }

    /// A small detection: `KEY=value` lines, a database URL, or one key. The rows have
    /// no value; the mask keeps only a known prefix.
    private func detectPaste(_ text: String) -> (detection: PasteDetection, rows: [PastedRow]) {
        let providers: [(prefix: String, label: String, host: String)] = [
            ("sk-ant-", "Anthropic", "api.anthropic.com"), ("sk_test_", "Stripe", "api.stripe.com"),
            ("sk_live_", "Stripe", "api.stripe.com"), ("re_", "Resend", "api.resend.com"), ("sntrys_", "Sentry", "sentry.io"),
        ]
        func row(_ line: Int, _ variable: String?, _ value: String) -> (PastedRow, String) {
            let provider = providers.first { value.hasPrefix($0.prefix) }
            let isURL = value.contains("://")
            let title = provider.map { "\($0.label) \(variable?.contains("SECRET") == true ? "secret key" : "API key")" }
                ?? (isURL ? "Billing database" : variable.map { $0.replacingOccurrences(of: "_", with: " ").capitalized } ?? "Credential")
            let mask = provider.map { "\($0.prefix)••••••••" } ?? (isURL ? "postgres://••••••••" : "••••••••")
            let pasted = PastedRow(
                key: "\(line)|\(variable ?? "")|\(title)", title: title, kind: isURL ? "database" : provider == nil ? "custom" : "api_key",
                provider: provider?.label ?? (isURL ? "Database" : "Secret"), service: provider?.label ?? "", variable: variable,
                host: provider?.host ?? (isURL ? "db.example.com" : nil),
                cap: value.contains("test") ? .init(label: "Development", production: false) : value.contains("live") ? .init(label: "Production", production: true) : nil
            )
            return (pasted, variable.map { "\($0)=\(mask)" } ?? mask)
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        var found: [(PastedRow, String)] = []
        if trimmed.contains("=") && !trimmed.contains("://") {
            for (index, line) in trimmed.split(separator: "\n").enumerated() where !line.hasPrefix("#") {
                let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
                if parts.count == 2 { found.append(row(index + 1, parts[0], parts[1])) }
            }
        } else if !trimmed.isEmpty {
            found.append(row(0, nil, trimmed))
        }
        return (PasteDetection(rows: found.map(\.0), masked: trimmed.isEmpty ? "" : found.map(\.1).joined(separator: "\n"),
                               nothingFound: !trimmed.isEmpty && found.isEmpty ? "Apassy found no credential in the text." : nil),
                found.map(\.0))
    }

    private func addPasted(_ request: JSONValue) -> DemoReply {
        let rows: [JSONValue] = if case .array(let rows) = request["rows"] { rows } else { [] }
        let folder = request["folder"].string
        var ids: [UInt64] = []
        for found in detectPaste(request["text"].string ?? "").rows {
            guard let chosen = rows.first(where: { $0["key"].string == found.key }), chosen["keep"].bool != false else { continue }
            let id = (items.map(\.id).max() ?? 0) + 1
            var item = Item(id: id, name: chosen["title"].string ?? found.title, kind: found.kind, service: found.service, daysAgo: 0)
            item.variable = found.variable
            item.folders = folder.map { [$0] } ?? []
            item.environment = found.cap?.production == true ? "production" : "development"
            item.hosts = found.host.map { [$0] } ?? []
            items.append(item)
            ids.append(id)
        }
        guard !ids.isEmpty else { return .fail("invalid_input", "Choose a credential to add.") }
        changes += 1
        return .encode(AddedItems(ids: ids, folder: folder))
    }

    private func importAnswer() -> ImportAnswer {
        typealias Item = ImportAnswer.Preview.Item
        let preview = importStep.read ? ImportAnswer.Preview(
            subtitle: "4 items in the 1PUX export. Apassy can import 4. Agents get no access to imported items.",
            items: [
                Item(index: 0, title: "Stripe test key", line: "Engineering · API Credential → API key", kind: "api_key",
                     duplicate: false, skipReason: nil, warnings: [], canImport: true, selected: true),
                Item(index: 1, title: "Stripe copy", line: "Engineering · API Credential → API key", kind: "api_key",
                     duplicate: false, skipReason: nil, warnings: [], canImport: true, selected: true),
                Item(index: 2, title: "Deploy key", line: "Engineering · SSH Key → SSH key", kind: "ssh_key",
                     duplicate: false, skipReason: nil, warnings: ["The key has a passphrase in a note: check it after the import."],
                     canImport: true, selected: true),
                Item(index: 3, title: "Netflix", line: "Personal · Login → Login", kind: "login",
                     duplicate: true, skipReason: nil, warnings: [], canImport: true, selected: false),
            ]) : nil
        return ImportAnswer(preview: preview, report: importStep.report)
    }

    private func duplicateGroups() -> [DuplicateGroup] {
        let active = items.filter { !$0.archived && $0.kind == "login" }
        var groups: [DuplicateGroup] = []
        for item in active {
            let host = item.website.replacingOccurrences(of: "https://", with: "").split(separator: "/").first.map(String.init) ?? ""
            let same = active.filter { other in
                other.username == item.username && !host.isEmpty
                    && other.website.replacingOccurrences(of: "https://", with: "").hasPrefix(host)
            }
            guard same.count > 1, same.first?.id == item.id else { continue }
            groups.append(DuplicateGroup(
                group: item.id, ids: same.map(\.id), titles: same.map(\.name).joined(separator: ", "),
                summary: "Login · Differs: Notes, One-time password", identical: false, keep: item.id,
                choices: same.map { .init(id: $0.id, label: $0.name) }, reason: nil
            ))
        }
        return groups
    }
}

