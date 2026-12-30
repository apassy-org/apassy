import Foundation

public enum FakeMultiVault {
    /// Each scenario adds the vault "Work" to the list. It has item numbers, an item name, and a
    /// folder name of the active vault. `FakeTransport.fixturePassphrase` unlocks it.
    public enum Scenario: Sendable {
        case locked
        /// "Work" is unlocked beside the active vault.
        case unlocked
        /// "Work" is unlocked, but the core cannot read it. The list names it in `failures`.
        case unreadable
    }

    public static func transport(_ scenario: Scenario) async -> FakeTransport {
        let transport = FakeTransport(state: .unlocked)
        await transport.configureMultiVault(scenario)
        return transport
    }

    fileprivate static let workItems: [ItemDetails] = [
        FakeTransport.fixture(12, "Linear", .apiKey, service: "api.linear.app", host: "api.linear.app",
                              secret: "Secret"),
        FakeTransport.fixture(14, "GitHub", .login, service: "github.com", username: "work@example.com",
                              website: "https://github.com", secret: "Password"),
        FakeTransport.fixture(21, "Postgres production", .database, host: "db.work.example.com",
                              secret: "Password"),
    ]
}

/// The additional vaults of one `FakeTransport`. All keys are vault paths.
struct SyntheticMultiVault: Sendable {
    struct Folders: Sendable {
        var tree = FolderTree(folders: [], maxDepth: 4, maxNameBytes: 64)
        var placements: [Int64: [String]] = [:]
    }

    /// The core locks the additional vaults before these operations.
    static let lockAllBefore: Set<String> = ["lock", "vault_open", "open_choose", "open_passphrase"]

    /// These operations use fixtures without a vault: agents, decisions, paired devices, and remote
    /// access. They belong to `home`, so the fake refuses them while another vault is active.
    fileprivate static let homeOnly: Set<String> = [
        "agent", "agent_add", "agent_setup", "agent_remove", "agent_report",
        "history_entry", "history_act", "item_answer_remove", "item_exception_remove",
        "devices", "device_remove", "pair_start", "pair_status", "pair_confirm", "pair_refuse",
        "pair_new_code", "pair_code",
        "requests_here", "requests_allow", "requests_refuse", "requests_set", "requests_move",
        "requests_ask", "requests_ask_cancel",
        "remote_on", "remote_off", "remote_route", "remote_retry", "remote_agent_remove",
    ]

    /// The vault that owns the fixtures without a vault. Nil until this fake has the "Work" vault or
    /// changes the active vault with `multi_vault_activate`.
    fileprivate var home: String?
    /// The open additional vaults with the number of each unlock.
    fileprivate(set) var unlocks: [String: UInt64] = [:]
    fileprivate var latestSearch: UInt64 = 0
    fileprivate var unreadable: Set<String> = []
    /// The folder operations answer only for the active vault. This has the folders that the last
    /// combined list read there, for the time when the vault is an additional one.
    fileprivate var folders: [String: Folders] = [:]

    mutating func lockAll() {
        unlocks = [:]
    }
}

private struct MultiVaultCall: Decodable {
    let op: String
    let vault: String?
    let id: Int64?
    let unlock_id: String?
    let passphrase: String?
    let query: String?
    let kind: CredentialKind?
    let folder: String?
    let search_generation: UInt64?
}

private struct StatusReply: Encodable {
    struct Vault: Encodable {
        let id: String
        let name: String
        let path: String
        let active: Bool
        let state: Session.State
        let unlock_id: String?
    }

    let scope: String
    let vaults: [Vault]
}

private struct ItemsReply: Encodable {
    struct Item: Encodable {
        let vault: String
        let summary: ItemSummary
        let folders: [String]

        private enum CodingKeys: String, CodingKey { case vault, folders }

        func encode(to encoder: any Encoder) throws {
            try summary.encode(to: encoder)
            var fields = encoder.container(keyedBy: CodingKeys.self)
            try fields.encode(vault, forKey: .vault)
            try fields.encode(folders, forKey: .folders)
        }
    }

    struct Folder: Encodable {
        let vault: String
        let uuid: String
        let parent: String?
        let name: String
        let position: Int
        let path: [String]
        let count: Int
    }

    struct Failure: Encodable {
        let vault: String
        let code: String
        let message: String
    }

    let scope: String
    let vaults: [StatusReply.Vault]
    let items: [Item]
    let folders: [Folder]
    let failures: [Failure]
}

private struct ItemReply: Encodable {
    let vault: String
    let unlock_id: String
    let item: ItemDetails

    private enum CodingKeys: String, CodingKey { case vault, unlock_id }

    func encode(to encoder: any Encoder) throws {
        try item.encode(to: encoder)
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(vault, forKey: .vault)
        try fields.encode(unlock_id, forKey: .unlock_id)
    }
}

extension FakeTransport {
    static var multiVaultHandlers: [String: Handler] {
        let ops = [
            "multi_vault_status", "multi_vault_unlock", "multi_vault_activate", "multi_vault_lock",
            "multi_vault_items", "multi_vault_item",
        ]
        let handle: Handler = { fake, data in try fake.respondToMultiVault(data) }
        return Dictionary(uniqueKeysWithValues: ops.map { ($0, handle) })
    }

    /// Call it before the models start. It needs a vault, and a second call changes nothing.
    public func configureMultiVault(_ scenario: FakeMultiVault.Scenario) {
        guard let active = session.vault,
              let work = addSyntheticVault(name: "Work", items: FakeMultiVault.workItems) else { return }
        multiVault.home = active.path
        // The registered folder operations keep these folders, also after a change of the active vault.
        try! withSyntheticVault(active.path) { _ = try addFolder("Shared", item: 14) }
        try! withSyntheticVault(work.path) {
            let shared = try addFolder("Shared", item: 14)
            _ = try addFolder("Databases", parent: shared, item: 21)
            multiVault.folders[work.path] = try activeFolders(FakeMultiVault.workItems)
        }
        if scenario != .locked { unlockAdditional(work.path) }
        if scenario == .unreadable { multiVault.unreadable.insert(work.path) }
    }

    // MARK: - Fixtures of one vault

    private var showsAnotherVaultThanHome: Bool {
        guard let home = multiVault.home, session.state == .unlocked else { return false }
        return session.vault?.path != home
    }

    func refusesForActiveVault(_ op: String) -> Bool {
        SyntheticMultiVault.homeOnly.contains(op) && showsAnotherVaultThanHome
    }

    func unsupportedForActiveVault() throws -> String {
        try failure("unavailable", "The synthetic data does not support this action in this vault.")
    }

    /// Leave the figures and rules of the home vault out of a reply for another active vault.
    func scopeToActiveVault(_ op: String, reply: () throws -> String) throws -> String {
        guard showsAnotherVaultThanHome else { return try reply() }
        switch op {
        case "agents":
            return try success(AgentList(agents: [], hosts: []))
        case "history":
            // The home vault uses stamps with 16 digits.
            return try success(HistorySnapshot(
                stamp: "synthetic-empty", unchanged: false, entries: [], agents: [], more: false,
                noneYet: true, attempt: nil
            ))
        case "menu":
            return try changeResult(of: reply()) { $0["today"] = [Any]() }
        case "item_actions":
            return try changeResult(of: reply()) { $0["answers"] = [Any]() }
        case "settings":
            return try changeResult(of: reply()) { result in
                guard var approvals = result["approvals"] as? [String: Any] else { return }
                for figure in ["today", "reasons", "learning"] { approvals[figure] = nil }
                result["approvals"] = approvals
            }
        default:
            return try reply()
        }
    }

    private func changeResult(of reply: String, _ change: (inout [String: Any]) -> Void) throws -> String {
        guard var envelope = try JSONSerialization.jsonObject(with: Data(reply.utf8)) as? [String: Any],
              var result = envelope["result"] as? [String: Any] else { return reply }
        change(&result)
        envelope["result"] = result
        return String(decoding: try JSONSerialization.data(withJSONObject: envelope), as: UTF8.self)
    }

    // MARK: - Operations

    private func respondToMultiVault(_ data: Data) throws -> String {
        guard let request = try? JSONDecoder().decode(MultiVaultCall.self, from: data) else {
            return try invalidMultiVaultRequest()
        }
        switch request.op {
        case "multi_vault_unlock": return try unlockMultiVault(request)
        case "multi_vault_activate": return try activateMultiVault(request, data)
        case "multi_vault_lock": return try lockMultiVault(request)
        case "multi_vault_items": return try multiVaultItems(request)
        case "multi_vault_item": return try multiVaultItem(request)
        default: return try success(multiVaultStatus)
        }
    }

    private func unlockMultiVault(_ request: MultiVaultCall) throws -> String {
        guard let id = request.vault, let passphrase = request.passphrase else {
            return try invalidMultiVaultRequest()
        }
        if let refusal = try refusalWithoutUnlockedVault() { return refusal }
        guard let path = syntheticVaults.first(where: { Self.vaultID($0.ref) == id })?.ref.path else {
            return try failure("not_found", "This vault is not in the vault list.")
        }
        guard unlockID(path) == nil else {
            return try failure("changed", "This vault is already unlocked.")
        }
        guard syntheticVaultMatches(passphrase, at: path) else {
            return try failure("wrong_passphrase", "The passphrase is incorrect.")
        }
        unlockAdditional(path)
        return try success(multiVaultStatus)
    }

    /// The new active vault keeps its unlock ID. The earlier one stays open in a new unlock.
    private func activateMultiVault(_ request: MultiVaultCall, _ data: Data) throws -> String {
        let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let id = request.vault, let unlock = request.unlock_id,
              let fields, Set(fields.keys) == ["op", "vault", "unlock_id"] else {
            return try invalidMultiVaultRequest()
        }
        if let refusal = try refusalWithoutUnlockedVault() { return refusal }
        guard let earlier = session.vault?.path,
              let path = syntheticVaults.first(where: { Self.vaultID($0.ref) == id })?.ref.path,
              path != earlier, let revision = multiVault.unlocks[path], unlockID(path) == unlock else {
            return try changedMultiVault()
        }
        // The folder operations of an active vault cannot show the unreadable state.
        guard !multiVault.unreadable.contains(path), let folders = try activeFolders(activeItems) else {
            return try failure("internal", "Apassy could not read the folders of this vault.")
        }
        multiVault.folders[earlier] = folders
        multiVault.home = multiVault.home ?? earlier
        var others = multiVault.unlocks
        others[path] = nil
        activateSyntheticVault(path, revision: revision)
        multiVault.unlocks = others
        unlockAdditional(earlier)
        return try success(multiVaultStatus)
    }

    private func lockMultiVault(_ request: MultiVaultCall) throws -> String {
        guard let id = request.vault else { return try invalidMultiVaultRequest() }
        if let active = session.vault, Self.vaultID(active) == id {
            return try failure("invalid_input", "This is the active vault. Lock Apassy to lock it.")
        }
        if let path = syntheticVaults.first(where: { Self.vaultID($0.ref) == id })?.ref.path {
            multiVault.unlocks[path] = nil
        }
        return try success(multiVaultStatus)
    }

    private func multiVaultItems(_ request: MultiVaultCall) throws -> String {
        guard let query = request.query, request.folder == nil || request.vault != nil else {
            return try invalidMultiVaultRequest()
        }
        if let generation = request.search_generation {
            multiVault.latestSearch = max(multiVault.latestSearch, generation)
            guard generation == multiVault.latestSearch else {
                return try failure("cancelled", "A newer credential search is active.")
            }
        }
        if let refusal = try refusalWithoutUnlockedVault() { return refusal }
        let shown = syntheticVaults.filter { vault in
            (request.vault == nil || request.vault == Self.vaultID(vault.ref)) && unlockID(vault.ref.path) != nil
        }
        guard !shown.isEmpty else { return try changedMultiVault() }

        var items: [ItemsReply.Item] = []
        var folders: [ItemsReply.Folder] = []
        var failures: [ItemsReply.Failure] = []
        for vault in shown {
            let id = Self.vaultID(vault.ref)
            guard let read = try readFolders(of: vault.ref.path, items: vault.items) else {
                failures.append(ItemsReply.Failure(
                    vault: id, code: "internal", message: "Apassy could not read the folders of this vault."
                ))
                continue
            }
            if let folder = request.folder, !read.tree.folders.contains(where: { $0.uuid == folder }) {
                return try failure("not_found", "This folder does not exist.")
            }
            items += vault.items.compactMap { item -> ItemsReply.Item? in
                let placements = read.placements[item.id] ?? []
                guard Self.matches(item, query: query, kind: request.kind),
                      request.folder == nil || placements.contains(where: { uuid in
                          read.tree.path(to: uuid).contains { $0.uuid == request.folder }
                      }) else { return nil }
                return ItemsReply.Item(vault: id, summary: item.summary, folders: placements)
            }
            folders += read.tree.folders.map { folder in
                ItemsReply.Folder(
                    vault: id, uuid: folder.uuid, parent: folder.parent, name: folder.name,
                    position: folder.position, path: read.tree.path(to: folder.uuid).map(\.name), count: folder.count
                )
            }
        }
        items.sort {
            ($0.summary.name.lowercased(), $0.vault, $0.summary.id)
                < ($1.summary.name.lowercased(), $1.vault, $1.summary.id)
        }
        let status = multiVaultStatus
        return try success(ItemsReply(
            scope: status.scope, vaults: status.vaults, items: items, folders: folders, failures: failures
        ))
    }

    private func multiVaultItem(_ request: MultiVaultCall) throws -> String {
        guard let id = request.vault, let item = request.id, let unlock = request.unlock_id else {
            return try invalidMultiVaultRequest()
        }
        if let refusal = try refusalWithoutUnlockedVault() { return refusal }
        guard let vault = syntheticVaults.first(where: { Self.vaultID($0.ref) == id }),
              unlockID(vault.ref.path) == unlock else { return try changedMultiVault() }
        guard let details = vault.items.first(where: { $0.id == item }) else {
            return try failure("not_found", "Credential not found.")
        }
        return try success(ItemReply(vault: id, unlock_id: unlock, item: details))
    }

    private var multiVaultStatus: StatusReply {
        let rows = syntheticVaults.map { vault in
            let unlock = unlockID(vault.ref.path)
            return StatusReply.Vault(
                id: Self.vaultID(vault.ref), name: vault.ref.name, path: vault.ref.path,
                active: vault.ref.path == session.vault?.path, state: unlock == nil ? .locked : .unlocked,
                unlock_id: unlock
            )
        }
        let scope = rows.compactMap { row in row.unlock_id.map { "\(row.id):\($0)" } }
        return StatusReply(scope: scope.joined(separator: ","), vaults: rows)
    }

    /// The names of the synthetic vaults are unique.
    private static func vaultID(_ vault: Session.Vault) -> String { "fake-\(vault.name)" }

    private func unlockID(_ path: String) -> String? {
        let number = path == session.vault?.path
            ? (session.state == .unlocked ? syntheticSessionRevision : nil)
            : multiVault.unlocks[path]
        // The same text as `scope.unlock_id` of the menu operations, also after a vault becomes active.
        return number.map { "synthetic-unlock-\($0)" }
    }

    private func unlockAdditional(_ path: String) {
        multiVault.unlocks[path] = nextUnlockNumber()
    }

    /// Nil when the vault cannot be read.
    private func readFolders(of path: String, items: [ItemDetails]) throws -> SyntheticMultiVault.Folders? {
        guard path == session.vault?.path else {
            return multiVault.unreadable.contains(path) ? nil : multiVault.folders[path] ?? .init()
        }
        let folders = try activeFolders(items)
        if let folders { multiVault.folders[path] = folders }
        return folders
    }

    /// The folders of the active vault, from the registered folder operations.
    private func activeFolders(_ items: [ItemDetails]) throws -> SyntheticMultiVault.Folders? {
        guard let tree = try result(FolderTree.self, of: #"{"op":"folders"}"#) else { return nil }
        var folders = SyntheticMultiVault.Folders(tree: tree)
        guard !tree.folders.isEmpty else { return folders }
        for item in items {
            guard let found = try result(ItemFolders.self, of: #"{"op":"item_folders","id":\#(item.id)}"#) else {
                return nil
            }
            folders.placements[item.id] = found.folders.map(\.uuid)
        }
        return folders
    }

    private func addFolder(_ name: String, parent: String? = nil, item: Int64) throws -> String {
        let parent = parent.map { #""\#($0)""# } ?? "null"
        guard let folder = try result(
            FolderCreated.self, of: #"{"op":"folder_create","name":"\#(name)","parent":\#(parent)}"#
        ) else { throw CoreError.internal("The synthetic folder was refused.") }
        _ = try respond(to: Data(
            #"{"op":"folder_items_change","changes":[{"id":\#(item),"add":"\#(folder.uuid)"}]}"#.utf8
        ))
        return folder.uuid
    }

    private func result<Result: Decodable>(_ type: Result.Type, of request: String) throws -> Result? {
        let reply = try respond(to: Data(request.utf8))
        return try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(reply.utf8)).result
    }

    private func refusalWithoutUnlockedVault() throws -> String? {
        switch session.state {
        case .unlocked: nil
        case .noVault: try failure("no_vault", "No vault is open.")
        case .locked, .unknown: try failure("locked", "Unlock the vault first.")
        }
    }

    private func invalidMultiVaultRequest() throws -> String {
        try failure("invalid_input", "The request is invalid.")
    }

    private func changedMultiVault() throws -> String {
        try failure("changed", "The vault session changed. Try again.")
    }
}
