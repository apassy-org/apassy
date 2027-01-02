import CryptoKit
import Foundation

/// A vault in memory with synthetic items, for `#Preview`, the model tests, and the UI
/// work before the core is linked. It follows the contract closely enough for the
/// screens: a join waits for two polls, the passphrase is `passphrase`, and a sync
/// changes nothing. No value in it is real.
///
/// Several vaults can be open, each with its own items, as in the core (`PreviewVaultService+MultiVault.swift`).
/// `bound(to:)` gives another handle of the same type over the same state (`PreviewStore`).
public actor PreviewVaultService: VaultService {
    public static let passphrase = "preview passphrase"

    struct Stored {
        var row: ItemRow
        var notes: String
        var fields: [FieldView]
        var secrets: [String: String]
        var passkey: Passkey? = nil
    }

    /// A synthetic passkey with a key made here, or imported (P-256 only in the preview).
    struct Passkey {
        var summary: PasskeySummary
        var key: P256.Signing.PrivateKey
        var prf: PasskeyPRFSecrets? = nil
        var largeBlob: PasskeyLargeBlob? = nil
    }

    /// The state of every handle. The handles run on its one queue.
    let store: PreviewStore
    /// The vault that the item and folder calls are for (`bound(to:)`); nil: the active one.
    let route: String?

    public nonisolated var unownedExecutor: UnownedSerialExecutor { store.queue.asUnownedSerialExecutor() }

    /// The passphrase that opens this vault: `passphrase`, or the one of the demo.
    let unlockPassphrase: String

    /// The ID of the synthetic vault.
    public static let vaultID = "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c"

    /// - Parameters:
    ///   - empty: no vault on this iPhone (the setup flow).
    ///   - unlocked: the vault starts unlocked.
    ///   - vaultName: the name of the synthetic vault.
    ///   - syncSource: `"icloud"`, or nil for a vault that is only on this iPhone (the demo).
    ///   - passphrase: the passphrase that opens the vault.
    public init(
        empty: Bool = false, unlocked: Bool = true, vaultName: String = "Personal", syncSource: String? = "icloud",
        passphrase: String = PreviewVaultService.passphrase
    ) {
        unlockPassphrase = passphrase
        route = nil
        let vault = VaultEntry(
            id: Self.vaultID, name: vaultName,
            relayURL: nil, teamID: nil, deviceID: nil,
            addedAt: 1_791_000_000, syncSource: syncSource)
        store = PreviewStore(vaults: empty ? [] : [vault], unlocked: !empty && unlocked)
        guard !empty else { return }
        var contents = PreviewVaultContents()
        contents.status = SyncStatus(
            enabled: true, state: .ok, message: "Saved to the iCloud file.", version: 41,
            lastSyncAt: Int64(Date().timeIntervalSince1970) - 60, pushed: false, merged: nil)
        contents.organize.folders = PreviewOrganize.sampleFolders
        contents.add(Self.samples())
        store.contents[vault.id] = contents
    }

    /// A handle for one vault over the state of another handle.
    init(_ other: PreviewVaultService, route: String) {
        store = other.store
        unlockPassphrase = other.unlockPassphrase
        self.route = route
    }

    // MARK: - Synthetic items

    struct Sample {
        var title: String
        var kind: ItemKind
        var tags: [String]
        var notes: String
        var fields: [(name: String, label: String, role: FieldRole, value: String, secret: Bool, custom: Bool)]
        var conflictOf: UInt64? = nil
        var archived = false
        var daysOld: Int64 = 3
        /// The folder UUID (`PreviewOrganize.FolderID`), nil at the top level.
        var folder: String? = nil
        /// The provider label of the declaration.
        var provider: String? = nil
        var options = PreviewOrganize.Options()
        /// When it was added; never after its last change.
        var addedDaysAgo: Int64 = 400
        /// The last use on this iPhone; nil: never.
        var usedMinutesAgo: Int64? = nil
    }

    private static func samples() -> [Sample] {
        [
            Sample(
                title: "GitHub", kind: .login, tags: ["work"], notes: "Personal account. Recovery codes are in the safe.",
                fields: [
                    ("username", "Username", .username, "octocat", false, false),
                    ("password", "Password", .password, "synthetic-Pw-7Hq2!kLm9x", true, false),
                    ("x_57656273697465", "Website", .website, "https://github.com", false, true),
                    (
                        "x_4f6e652d74696d652070617373776f7264", "One-time password", .totp,
                        "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP", true, true
                    ),
                ], folder: PreviewOrganize.FolderID.acme, provider: "GitHub",
                options: .init(envName: "APASSY_ITEM_100", environment: .development, source: .owner),
                usedMinutesAgo: 3 * 1440),
            Sample(
                title: "Stripe live key", kind: .apiKey, tags: ["billing", "production"], notes: "",
                fields: [
                    ("service", "Service", .service, "stripe", false, false),
                    ("project", "Project", .project, "shop", false, false),
                    ("token", "Token", .token, "sk_synthetic_4eC39HqLyjWDarjtT1zdp7dc", true, false),
                ], folder: PreviewOrganize.FolderID.billing, provider: "Stripe",
                options: .init(envName: "STRIPE_SECRET_KEY", environment: .production, source: .signal),
                usedMinutesAgo: 12),
            Sample(
                title: "OpenAI", kind: .apiKey, tags: ["ai"], notes: "",
                fields: [("token", "Token", .token, "synthetic-openai-key-0000", true, false)],
                options: .init(envName: "APASSY_ITEM_102"), addedDaysAgo: 3),
            Sample(
                title: "Production Postgres", kind: .database, tags: ["production"], notes: "Read replica: db-ro.internal",
                fields: [
                    ("host", "Host", .host, "db.internal.example.com", false, false),
                    ("database", "Database", .database, "shop", false, false),
                    ("username", "Username", .username, "app", false, false),
                    ("password", "Password", .password, "short1", true, false),
                ], folder: PreviewOrganize.FolderID.billing, provider: "PostgreSQL",
                options: .init(envName: "DATABASE_PASSWORD", environment: .production, source: .default),
                usedMinutesAgo: 26 * 60),
            Sample(
                title: "Deploy key", kind: .sshKey, tags: [], notes: "",
                fields: [
                    (
                        "private_key", "Private key", .privateKey,
                        "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----", true,
                        false
                    ),
                    ("public_key", "Public key", .publicKey, "deploy@ci", false, false),
                ], folder: PreviewOrganize.FolderID.acme, options: .init(envName: "APASSY_ITEM_104"), addedDaysAgo: 5),
            Sample(
                title: "Netflix", kind: .login, tags: ["home"], notes: "",
                fields: [
                    ("username", "Username", .username, "family@example.com", false, false),
                    ("password", "Password", .password, "short1", true, false),
                    ("x_75726c", "url", .website, "netflix.com", false, true),
                ], daysOld: 500, folder: PreviewOrganize.FolderID.personal, addedDaysAgo: 520),
            Sample(
                title: "Wi-Fi at home", kind: .custom, tags: ["home"], notes: "Guest network: Apassy-Guest",
                fields: [("wifi_password", "wifi_password", .other, "synthetic wifi words", true, false)],
                folder: PreviewOrganize.FolderID.personal, addedDaysAgo: 9),
            Sample(
                title: "GitHub (conflict copy, MacBook Pro)", kind: .login, tags: ["work"], notes: "",
                fields: [
                    ("username", "Username", .username, "octocat", false, false),
                    ("password", "Password", .password, "synthetic-older-Pw", true, false),
                ], conflictOf: 100, folder: PreviewOrganize.FolderID.acme, provider: "GitHub"),
            Sample(
                title: "Old Heroku", kind: .apiKey, tags: [], notes: "",
                fields: [("token", "Token", .token, "synthetic-heroku", true, false)], archived: true),
        ]
    }

    static func make(_ sample: Sample, id: UInt64) -> Stored {
        let now = Int64(Date().timeIntervalSince1970)
        let subtitle =
            sample.fields.first { $0.role == .username }?.value
            ?? sample.fields.first { $0.role == .host || $0.role == .publicKey || $0.role == .service }?.value
            ?? ""
        var secrets: [String: String] = [:]
        let fields = sample.fields.map { field -> FieldView in
            if field.secret { secrets[field.name] = field.value }
            return FieldView(
                name: field.name, label: field.label, secret: field.secret, value: field.secret ? nil : field.value,
                role: field.role, custom: field.custom)
        }
        let row = ItemRow(
            id: id, revision: 1, title: sample.title, kind: sample.kind, subtitle: subtitle,
            websites: sample.fields.filter { $0.role == .website }.map(\.value), tags: sample.tags,
            archived: sample.archived, hasTotp: sample.fields.contains { $0.role == .totp },
            conflictOf: sample.conflictOf, addedAt: now - 86_400 * sample.addedDaysAgo,
            changedAt: now - 86_400 * sample.daysOld, usedAt: sample.usedMinutesAgo.map { now - $0 * 60 },
            hasPassword: Self.storesPassword(secrets), folder: sample.folder, provider: sample.provider,
            production: sample.options.production)
        return Stored(row: row, notes: sample.notes, fields: fields, secrets: secrets)
    }

    // MARK: - Helpers

    /// As the core: a password counts when its value is not empty. The row says so without the value.
    static func storesPassword(_ secrets: [String: String]) -> Bool {
        secrets["password"].map { !$0.isEmpty } == true
    }

    /// Test support: the answers of the next `passkeyImport` calls (`scriptedPasskeyImports`).
    func scriptPasskeyImportsForTesting(_ answers: [PasskeyImportResult]) {
        scriptedPasskeyImports = answers
    }

    /// Test support: the accounts of each `passkeyImport` call.
    func passkeyImportCallsForTesting() -> [[PasskeyImportAccount]] { passkeyImportCalls }

    /// Test support: a stored secret password with no value. The ordinary calls refuse it, but
    /// the core can hold one (an older import). The row follows the stored value.
    func storeEmptyPasswordForTesting(id: UInt64) throws {
        var item = try stored(id)
        item.secrets["password"] = ""
        if !item.fields.contains(where: { $0.name == "password" }) {
            item.fields.append(
                FieldView(name: "password", label: "Password", secret: true, value: nil, role: .password, custom: false))
        }
        item.row.hasPassword = Self.storesPassword(item.secrets)
        items[id] = item
    }

    private func requireVault() throws {
        guard selected != nil else { throw VaultError(.noVault, "No vault is open on this iPhone.") }
    }

    func requireUnlocked() throws {
        try requireVault()
        if let route { try requireOnPhone(route) }
        guard unlocked else { throw VaultError(.locked, "The vault is locked.") }
    }

    func stored(_ id: UInt64) throws -> Stored {
        try requireUnlocked()
        guard let item = items[id] else { throw VaultError(.notFound, "This item is not in the vault any more.") }
        return item
    }

    /// The subtitle of a saved item. As in the core, a custom item has the first line of its visible
    /// service there, which is the marker of a structured type.
    private static func savedSubtitle(kind: ItemKind, fields: [FieldView]) -> String {
        if let value = fields.first(where: { $0.role == .username })?.value { return value }
        if let value = fields.first(where: { $0.role == .host })?.value { return value }
        guard kind == .custom,
            let service = fields.first(where: { $0.role == .service && !$0.secret })?.value,
            let line = service.split(whereSeparator: \.isNewline).first
        else { return "" }
        return line.trimmingCharacters(in: .whitespaces)
    }

    /// The structured types that start with "Always ask me" on: the marker in the plain field `service`,
    /// and the secret main field. The list of the core (`ASKING_TEMPLATES` in `src/vault/policy.rs`),
    /// which leaves out Wi-Fi.
    private static let askingTemplates: [(marker: String, main: String)] = [
        ("Payment card", "card_number"),
        ("Bank account", "account_number"),
        ("Secure note", "note"),
        ("File", "file_data"),
        ("Identity document", "document_number"),
    ]

    /// As `asks_from_the_start` of the core: the kind, the exact marker, and the secret main field. One
    /// of them alone decides nothing.
    private static func asksFromTheStart(kind: ItemKind, fields: [FieldView]) -> Bool {
        kind == .custom
            && askingTemplates.contains { template in
                fields.contains { $0.name == "service" && !$0.secret && $0.value == template.marker }
                    && fields.contains { $0.name == template.main && $0.secret }
            }
    }

    private static func label(for name: String) -> (String, FieldRole) {
        switch name {
        case "username": ("Username", .username)
        case "password": ("Password", .password)
        case "token": ("Token", .token)
        case "private_key": ("Private key", .privateKey)
        case "passphrase": ("Key passphrase", .keyPassphrase)
        case "host": ("Host", .host)
        case "database": ("Database", .database)
        case "public_key": ("Public key", .publicKey)
        case "service": ("Service", .service)
        case "project": ("Project", .project)
        default: (name, .other)
        }
    }

    // MARK: - 5.1

    public func info() async throws -> CoreInfo {
        CoreInfo(
            vaults: vaults, selected: store.active, unlocked: store.unlocked, join: store.join, schema: 16,
            version: "0.3.4")
    }

    public func select(vaultID: String) async throws {
        try requireOnPhone(vaultID)
        closeBeside()
        makeActive(vaultID)
        store.unlocked = false
    }

    public func suspend() async throws {
        if store.unlocked { store.suspended = true }
        store.unlocked = false
        closeBeside()
        dropQuestionContexts()
    }

    public func resume() async throws -> Bool {
        if store.suspended && store.kept {
            store.unlocked = true
            openQuestionContext(of: store.active)
        }
        store.suspended = false
        return store.unlocked
    }

    public func unlock(passphrase: String, keep: Bool) async throws {
        try requireActive()
        store.kept = keep
        try requireVault()
        try await Task.sleep(for: .milliseconds(300))
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        // As the core: an unlock opens the home vault alone.
        closeBeside()
        store.unlocked = true
        openQuestionContext(of: store.active)
    }

    public func lock() async throws {
        store.unlocked = false
        store.kept = false
        store.suspended = false
        closeBeside()
        dropQuestionContexts()
    }

    public func checkPassphrase(_ passphrase: String) async throws -> Bool {
        try requireVault()
        return passphrase == unlockPassphrase
    }

    public func createLocalVault(name: String, passphrase: String) async throws -> VaultEntry {
        guard passphrase.utf8.count >= 12 else {
            throw VaultError(.invalidInput, "The passphrase needs at least 12 characters.")
        }
        let vault = VaultEntry(
            id: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(), name: name, relayURL: nil,
            teamID: nil, deviceID: nil, addedAt: Int64(Date().timeIntervalSince1970))
        addOpenVault(vault)
        return vault
    }

    public func openICloudVault(url: URL, name: String, passphrase: String) async throws -> VaultEntry {
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        let vault = VaultEntry(id: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            name: name, relayURL: nil, teamID: nil, deviceID: nil,
            addedAt: Int64(Date().timeIntervalSince1970), syncSource: "icloud")
        addOpenVault(vault)
        store.contents[vault.id, default: PreviewVaultContents()].status = SyncStatus(
            enabled: true, state: .ok, message: "Saved to the iCloud file.",
            version: 1, lastSyncAt: Int64(Date().timeIntervalSince1970), pushed: false, merged: nil)
        return vault
    }

    public func reconnectICloudVault(url: URL, vaultID: String) async throws {
        guard store.unlocked else { throw VaultError(.locked, "The vault is locked.") }
        guard store.active == vaultID, vaults.first(where: { $0.id == vaultID })?.isICloud == true else {
            throw VaultError(.invalidInput, "Select the iCloud vault first.")
        }
    }

    public func saveToICloudDrive(vaultID: String, folder: URL?, passphrase: String) async throws -> SyncStatus {
        guard store.unlocked else { throw VaultError(.locked, "The vault is locked.") }
        guard store.active == vaultID, let index = vaults.firstIndex(where: { $0.id == vaultID && $0.isOnlyCopy })
        else { throw VaultError(.invalidInput, "Select a vault that is only on this iPhone.") }
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        vaults[index].syncSource = "icloud"
        let status = SyncStatus(
            enabled: true, state: .ok, message: "Saved to the iCloud file.",
            version: 1, lastSyncAt: Int64(Date().timeIntervalSince1970), pushed: true, merged: nil)
        store.contents[vaultID, default: PreviewVaultContents()].status = status
        return status
    }

    public func deleteOnlyCopy(id: String) async throws { _ = remove(id: id) }

    public func removeVault(id: String, force: Bool) async throws -> Bool {
        guard vaults.first(where: { $0.id == id })?.isOnlyCopy != true else {
            throw VaultError(.onlyCopy, "This iPhone has the only copy of this vault.")
        }
        return remove(id: id)
    }

    private func remove(id: String) -> Bool {
        let leftRelay = vaults.first(where: { $0.id == id })?.isRelay == true
        // The removal closes the other vaults, and the home vault is active again.
        closeBeside()
        vaults.removeAll { $0.id == id }
        dropQuestionContexts()
        if store.active == id {
            store.unlocked = false
            if let next = vaults.first?.id {
                // The questions of the removed vault must not show under the name of the next one.
                dropOwnQuestions()
                makeActive(next)
            } else {
                store.active = nil
            }
        }
        forget(id)
        return leftRelay
    }

    // MARK: - 5.2

    public func joinStart(link: String, deviceName: String, answerKey: Data?) async throws -> JoinInfo {
        guard link.contains("apassy_lnk_") else {
            throw VaultError(.linkInvalid, "This code does not work.")
        }
        if let error = store.nextJoinError {
            store.nextJoinError = nil
            throw error
        }
        store.joinPolls = 0
        questionsState.attachAnswerKey = answerKey
        // A pinned link names a node; its pin and name stay with the entry. Nothing is sent.
        let (node, pin) = Self.node(of: link)
        store.joinPin = pin
        let info = JoinInfo(
            state: .waiting, team: "Personal", words: ["amber", "marble"],
            expiresAt: Int64(Date().timeIntervalSince1970) + 600, node: node)
        store.join = info
        return info
    }

    /// Test support: make the next `joinStart` fail with `error`.
    public func failNextJoin(_ error: VaultError) { store.nextJoinError = error }

    /// Test support: make the next `joinPoll` calls fail with `errors`, in order.
    public func failJoinPolls(_ errors: [VaultError]) { store.joinPollErrors = errors }

    /// The node and the pin of a device link with `&pin=` (node-pairing-v1 section 5), as the
    /// core reads them, without its checks: synthetic links only.
    static func node(of link: String) -> (NodeInfo?, String?) {
        let parts = link.split(separator: "#", maxSplits: 1).map(String.init)
        guard parts.count == 2, let origin = parts[0].components(separatedBy: "/link").first else { return (nil, nil) }
        var pin: String?
        var name: String?
        for pair in parts[1].split(separator: "&").dropFirst() {
            let kv = pair.split(separator: "=", maxSplits: 1).map(String.init)
            guard kv.count == 2 else { continue }
            if kv[0] == "pin" { pin = kv[1] }
            if kv[0] == "name" { name = kv[1].removingPercentEncoding }
        }
        guard let pin else { return (nil, nil) }
        // The preview never hashes: it knows the node words of the contract's synthetic pin only
        // (node-pairing-v1 section 4a). The real core computes them for every pin.
        let words = pin == "u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE" ? "noodle monkey dinner sled guitar garden" : nil
        return (NodeInfo(origin: origin, name: name, nodeWords: words), pin)
    }

    public func joinPoll() async throws -> JoinInfo {
        guard var info = store.join else { throw VaultError(.invalidInput, "No join waits.") }
        if !store.joinPollErrors.isEmpty { throw store.joinPollErrors.removeFirst() }
        store.joinPolls += 1
        if store.joinPolls >= 2 { info.state = .ready }
        store.join = info
        return info
    }

    public func joinCancel() async throws { store.join = nil }

    public func joinFinish(passphrase: String) async throws -> VaultEntry {
        guard store.join?.state == .ready else { throw VaultError(.invalidInput, "The Mac did not confirm this iPhone yet.") }
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        let node = store.join?.node
        store.join = nil
        let vault = VaultEntry(
            id: "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", name: "Personal",
            relayURL: node?.origin ?? "https://apassy-relay.wyderka.cc",
            teamID: "t_7k2m5q4x3c", deviceID: 3, addedAt: Int64(Date().timeIntervalSince1970),
            pin: node == nil ? nil : store.joinPin, nodeName: node?.name)
        store.joinPin = nil
        closeBeside()
        vaults = [vault]
        store.active = vault.id
        store.unlocked = true
        var contents = store.contents[vault.id] ?? PreviewVaultContents()
        contents.status = SyncStatus(
            enabled: true, state: .ok, message: "Up to date.", version: 41,
            lastSyncAt: Int64(Date().timeIntervalSince1970), pushed: false, merged: nil)
        if contents.items.isEmpty {
            contents.organize.folders = PreviewOrganize.sampleFolders
            contents.add(Self.samples())
        }
        store.contents = [vault.id: contents]
        return vault
    }

    // MARK: - 5.3

    public func items(archived: ArchiveFilter) async throws -> [ItemRow] {
        try requireUnlocked()
        return items.values.map(\.row)
            .filter {
                switch archived {
                case .no: !$0.archived
                case .yes: $0.archived
                case .all: true
                }
            }
            .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }

    public func item(id: UInt64) async throws -> ItemDetail {
        let item = try stored(id)
        return organizeDetail(
            ItemDetail(row: item.row, notes: item.notes, fields: item.fields, passkey: item.passkey?.summary))
    }

    public func reveal(id: UInt64, field: String) async throws -> String {
        let item = try stored(id)
        guard let value = item.secrets[field] ?? item.fields.first(where: { $0.name == field })?.value else {
            throw VaultError(.notFound, "This field is not in the item.")
        }
        noteUse(id)
        return value
    }

    /// As the core: a reveal and a fill are the last use of the item.
    private func noteUse(_ id: UInt64) {
        items[id]?.row.usedAt = Int64(Date().timeIntervalSince1970)
    }

    /// Give an item of the open vault believable times, for the demo and the tests.
    public func setTimes(id: UInt64, addedAt: Int64?, usedAt: Int64?) {
        items[id]?.row.addedAt = addedAt
        items[id]?.row.usedAt = usedAt
    }

    public func totp(id: UInt64, field: String) async throws -> TotpCode {
        _ = try stored(id)
        let now = Int(Date().timeIntervalSince1970)
        let counter = now / 30
        let code = String(format: "%06d", (counter &* 7_919 &+ Int(id)) % 1_000_000)
        return TotpCode(code: code, period: 30, remaining: 30 - now % 30, digits: 6)
    }

    public func history(id: UInt64) async throws -> [ItemEvent] {
        let item = try stored(id)
        return [
            ItemEvent(at: item.row.changedAt ?? 0, kind: "edited", detail: "Changed on MacBook Pro"),
            ItemEvent(at: item.row.addedAt ?? 0, kind: "added", detail: "Added"),
        ]
    }

    public func save(id: UInt64?, revision: UInt64?, draft: ItemDraft) async throws -> SavedItem {
        try requireUnlocked()
        let title = draft.title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty else { throw VaultError(.invalidInput, "The item name is required.") }
        var old: Stored?
        if let id {
            old = try stored(id)
            guard old?.row.revision == revision else {
                throw VaultError(.conflict, "This item changed. Open it again to see the new version.")
            }
            guard old?.row.kind == draft.kind else {
                throw VaultError(.invalidInput, "The item category cannot change. Delete the item and add a new one.")
            }
        }
        var fields: [FieldView] = []
        var secrets: [String: String] = [:]
        for field in draft.fields {
            let name: String
            let label: String
            var role: FieldRole
            let custom = field.label != nil
            if let detail = field.label {
                name = "x_" + detail.utf8.map { String(format: "%02x", $0) }.joined()
                label = detail
                let lower = detail.lowercased()
                role = lower.hasPrefix("website") || lower.hasPrefix("url") ? .website : .other
                if field.secret, lower.hasPrefix("one-time password") { role = .totp }
            } else {
                name = field.name ?? ""
                (label, role) = Self.label(for: name)
            }
            if name.hasPrefix("passkey_") {
                throw VaultError(.invalidInput, "This field name is reserved.")
            }
            if field.secret {
                guard let value = field.value ?? old?.secrets[name], !value.isEmpty else {
                    throw VaultError(.invalidInput, "Enter a value for \(label).")
                }
                secrets[name] = value
            }
            fields.append(
                FieldView(
                    name: name, label: label, secret: field.secret,
                    value: field.secret ? nil : field.value?.trimmingCharacters(in: .whitespacesAndNewlines),
                    role: role, custom: custom))
        }
        let newID = id ?? nextID
        if id == nil { nextID += 1 }
        let now = Int64(Date().timeIntervalSince1970)
        let row = ItemRow(
            id: newID, revision: (revision ?? 0) + 1, title: title, kind: draft.kind,
            subtitle: Self.savedSubtitle(kind: draft.kind, fields: fields),
            websites: fields.filter { $0.role == .website }.compactMap(\.value), tags: draft.tags,
            archived: old?.row.archived ?? false, hasTotp: fields.contains { $0.role == .totp },
            conflictOf: old?.row.conflictOf, addedAt: old?.row.addedAt ?? now, changedAt: now, usedAt: old?.row.usedAt,
            hasPasskey: old?.passkey != nil, hasPassword: Self.storesPassword(secrets), folder: old?.row.folder,
            folders: old?.row.folders, provider: old?.row.provider, production: old?.row.production ?? false)
        items[newID] = Stored(row: row, notes: draft.notes, fields: fields, secrets: secrets, passkey: old?.passkey)
        // With the item, not after it. An edit keeps the setting, which the owner may have turned off.
        if id == nil, Self.asksFromTheStart(kind: draft.kind, fields: fields) {
            organizeState.options[newID, default: PreviewOrganize.Options()].alwaysAsk = true
        }
        return SavedItem(id: newID, revision: row.revision)
    }

    public func archive(id: UInt64, archived: Bool) async throws {
        var item = try stored(id)
        item.row.archived = archived
        items[id] = item
    }

    public func delete(id: UInt64, revision: UInt64) async throws {
        let item = try stored(id)
        guard item.row.revision == revision else {
            throw VaultError(.conflict, "This item changed. Open it again to see the new version.")
        }
        items[id] = nil
    }

    // MARK: - 5.4

    public func generate(_ options: GeneratorOptions) async throws -> GeneratedPassword {
        var rng = SystemRandomNumberGenerator()
        switch options.style {
        case .pin:
            let value = String((0..<options.length).map { _ in "0123456789".randomElement(using: &rng)! })
            return GeneratedPassword(value: value, bits: Double(options.length) * log2(10))
        case .memorable:
            let words = ["amber", "marble", "river", "copper", "lantern", "meadow", "orbit", "velvet", "harbor", "cedar"]
            let picked = (0..<options.words).map { _ -> String in
                let word = words.randomElement(using: &rng)!
                return options.capitalize ? word.capitalized : word
            }
            return GeneratedPassword(
                value: picked.joined(separator: options.separator), bits: Double(options.words) * log2(7776))
        case .random:
            var alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            if options.digits { alphabet += "0123456789" }
            if options.symbols { alphabet += "!#$%&*+-=?@^_~" }
            let value = String((0..<options.length).map { _ in alphabet.randomElement(using: &rng)! })
            return GeneratedPassword(value: value, bits: Double(options.length) * log2(Double(alphabet.count)))
        }
    }

    public func strength(_ value: String) async throws -> Strength {
        let bits = Double(value.count) * 4.5
        let score =
            switch bits {
            case ..<28: 0
            case ..<36: 1
            case ..<60: 2
            case ..<80: 3
            default: 4
            }
        return Strength(bits: bits, score: score)
    }

    public func watchtower() async throws -> WatchtowerReport {
        try requireUnlocked()
        let live = items.values.filter { !$0.row.archived }
        let weak = live.filter { ($0.secrets["password"]?.count ?? 99) < 8 }.map(\.row.id).sorted()
        var groups: [String: [UInt64]] = [:]
        for item in live {
            if let password = item.secrets["password"] { groups[password, default: []].append(item.row.id) }
        }
        let now = Int64(Date().timeIntervalSince1970)
        return WatchtowerReport(
            weak: weak, reused: groups.values.filter { $0.count > 1 }.map { $0.sorted() },
            old: live.filter { ($0.row.changedAt ?? now) < now - 86_400 * 365 && $0.secrets["password"] != nil }
                .map(\.row.id),
            conflicts: live.filter { $0.row.conflictOf != nil }.map(\.row.id),
            checked: live.filter { $0.secrets["password"] != nil }.count)
    }

    // MARK: - 5.5

    public func sync() async throws -> SyncStatus {
        try requireActive()
        try requireUnlocked()
        let syncing = store.active
        try await Task.sleep(for: .milliseconds(600))
        guard store.active == syncing else {
            throw VaultError(.wrongVault, "Another vault is active now. Try again.")
        }
        if status.state == .ok { status.lastSyncAt = Int64(Date().timeIntervalSince1970) }
        return currentSyncStatus()
    }

    private func currentSyncStatus() -> SyncStatus {
        guard let vault = vaults.first(where: { $0.id == selected }), vault.syncs else {
            return SyncStatus(enabled: false, state: .off, message: "", version: 0,
                lastSyncAt: nil, pushed: false, merged: nil)
        }
        var current = status
        current.enabled = true
        if vault.isICloud, current.state == .ok { current.message = "Saved to the iCloud file." }
        return current
    }

    public func syncStatus() async throws -> SyncStatus {
        try requireActive()
        return currentSyncStatus()
    }

    public func syncWait(timeout: Int) async throws -> Bool {
        try requireActive()
        try requireUnlocked()
        try await Task.sleep(for: .seconds(max(1, min(timeout, 5))))
        return false
    }

    public func takeNewPassphrase(_ passphrase: String) async throws -> PassphraseChange {
        try requireActive()
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        status.state = .ok
        status.message = "Up to date."
        return PassphraseChange(status: status, rekeyed: true)
    }

    public func useRelayCopy() async throws -> SyncStatus {
        try requireActive()
        guard vaults.first(where: { $0.id == selected })?.isRelay == true else {
            throw VaultError(.notAllowed, "This vault does not use a relay.")
        }
        status.state = .ok
        status.message = "Up to date."
        return status
    }

    public func devices() async throws -> [RelayDevice] {
        try requireActive()
        guard vaults.first(where: { $0.id == selected })?.isRelay == true else { return [] }
        let now = Int64(Date().timeIntervalSince1970)
        return [
            RelayDevice(id: 1, name: "Mac mini", this: false, lastSeenAt: now - 120),
            RelayDevice(id: 2, name: "MacBook Pro", this: false, lastSeenAt: now - 86_400),
            RelayDevice(id: 3, name: "iPhone", this: true, lastSeenAt: now),
        ]
    }

    // MARK: - 5.7

    private func fill(_ item: Stored) -> FillCandidate {
        FillCandidate(
            id: item.row.id, title: item.row.title, username: item.row.subtitle, website: item.row.websites.first,
            hasTotp: item.row.hasTotp)
    }

    public func autofillList(domains: [String]) async throws -> AutofillList {
        try requireUnlocked()
        let logins = items.values.filter { $0.row.kind == .login && !$0.row.archived }
            .sorted { $0.row.title < $1.row.title }
        let hosts = domains.map { $0.lowercased() }
        let matches = logins.filter { item in
            item.row.websites.contains { site in hosts.contains { site.lowercased().contains($0) } }
        }
        let others = logins.filter { item in !matches.contains { $0.row.id == item.row.id } }
        return AutofillList(matches: matches.map(fill), others: others.map(fill))
    }

    public func autofillCredential(id: UInt64) async throws -> FillCredential {
        let item = try stored(id)
        noteUse(id)
        return FillCredential(username: item.row.subtitle, password: item.secrets["password"] ?? "")
    }

    public func identitySet() async throws -> IdentitySet {
        let passwords = try await credentialIdentities()
        let passkeys = activePasskeys().map {
            PasskeyIdentity(
                id: $0.row.id, rpID: $0.passkey!.summary.rpID, userName: $0.passkey!.summary.accountName,
                credentialID: $0.passkey!.summary.credentialID, userHandle: $0.passkey!.summary.userHandle)
        }
        let codes = items.values.filter { $0.row.kind == .login && !$0.row.archived && $0.row.hasTotp }
            .sorted { $0.row.id < $1.row.id }
            .flatMap { item in
                item.row.websites.compactMap { site -> CodeIdentity? in
                    guard let host = URL(string: site.contains("://") ? site : "https://\(site)")?.host() else { return nil }
                    return CodeIdentity(id: item.row.id, title: item.row.title, username: item.row.subtitle, host: host)
                }
            }
        return IdentitySet(passwords: passwords, passkeys: passkeys, codes: codes)
    }

    // MARK: - Passkeys

    private func activePasskeys() -> [Stored] {
        items.values.filter { $0.passkey != nil && !$0.row.archived && $0.row.conflictOf == nil }
            .sorted { $0.row.id < $1.row.id }
    }

    public func passkeys(rpID: String, allowed: [Data]) async throws -> [PasskeyCandidate] {
        try requireUnlocked()
        return activePasskeys().compactMap { item in
            guard let summary = item.passkey?.summary, summary.rpID == rpID,
                allowed.isEmpty || allowed.contains(summary.credentialID)
            else { return nil }
            return PasskeyCandidate(
                id: item.row.id, title: item.row.title, rpID: summary.rpID, userName: summary.userName,
                userDisplayName: summary.userDisplayName, credentialID: summary.credentialID,
                userHandle: summary.userHandle)
        }
    }

    public func passkeyAssert(_ request: PasskeyAssertionRequest) async throws -> PasskeyAssertion {
        try PasskeyRequestCheck.clientDataHash(request.clientDataHash)
        let item = try stored(request.id)
        guard let passkey = item.passkey, passkey.summary.rpID == request.rpID,
            passkey.summary.credentialID == request.credentialID
        else { throw VaultError(.notFound, "This passkey is not in the vault.") }
        let authenticator = PreviewAuthenticator(rpID: passkey.summary.rpID, key: passkey.key)
        let data = authenticator.assertionData()
        return PasskeyAssertion(
            credentialID: passkey.summary.credentialID, userHandle: passkey.summary.userHandle, authenticatorData: data,
            signature: try authenticator.sign(data, clientDataHash: request.clientDataHash),
            algorithm: PasskeyAlgorithm.es256)
    }

    public func passkeyRegister(_ request: PasskeyRegistration) async throws -> PasskeyCreated {
        try requireUnlocked()
        try PasskeyRequestCheck.clientDataHash(request.clientDataHash)
        guard request.algorithms.isEmpty || request.algorithms.contains(PasskeyAlgorithm.es256) else {
            throw VaultError(.unsupportedAlgorithm, "The website accepts no passkey algorithm of Apassy.")
        }
        if !request.excluded.isEmpty, !(try await passkeys(rpID: request.rpID, allowed: request.excluded)).isEmpty {
            throw VaultError(.excluded, "This account has a passkey in the vault already.")
        }
        let credentialID = Data(SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) })
        let key = P256.Signing.PrivateKey()
        let summary = PasskeySummary(
            rpID: request.rpID, userName: request.userName, userDisplayName: request.userDisplayName,
            credentialID: credentialID, userHandle: request.userHandle)
        let id: UInt64
        if let attach = request.attach {
            var item = try stored(attach.id)
            guard item.row.revision == attach.revision else {
                throw VaultError(.conflict, "This item changed. Open it again to see the new version.")
            }
            guard item.row.kind == .login, item.passkey == nil else {
                throw VaultError(.invalidInput, "Only a login without a passkey can take one.")
            }
            item.passkey = Passkey(summary: summary, key: key)
            item.row.hasPasskey = true
            item.row.revision += 1
            items[attach.id] = item
            id = attach.id
        } else {
            id = insertPasskeyLogin(title: request.title, summary: summary, key: key)
        }
        return PasskeyCreated(
            id: id, credentialID: credentialID,
            attestationObject: PreviewAuthenticator(rpID: request.rpID, key: key).attestationObject(credentialID: credentialID))
    }

    private func insertPasskeyLogin(title: String, summary: PasskeySummary, key: P256.Signing.PrivateKey) -> UInt64 {
        let id = nextID
        nextID += 1
        let now = Int64(Date().timeIntervalSince1970)
        var fields: [FieldView] = []
        if !summary.userName.isEmpty {
            fields.append(
                FieldView(name: "username", label: "Username", secret: false, value: summary.userName, role: .username,
                    custom: false))
        }
        fields.append(
            FieldView(name: "x_57656273697465", label: "Website", secret: false, value: "https://\(summary.rpID)",
                role: .website, custom: true))
        let row = ItemRow(
            id: id, revision: 1, title: title.isEmpty ? summary.rpID : title, kind: .login, subtitle: summary.userName,
            websites: ["https://\(summary.rpID)"], tags: [], archived: false, hasTotp: false, conflictOf: nil,
            addedAt: now, changedAt: now, usedAt: nil, hasPasskey: true, hasPassword: false)
        items[id] = Stored(row: row, notes: "", fields: fields, secrets: [:], passkey: Passkey(summary: summary, key: key))
        return id
    }

    public func passkeyImport(_ accounts: [PasskeyImportAccount]) async throws -> PasskeyImportResult {
        try requireUnlocked()
        passkeyImportCalls.append(accounts)
        if !scriptedPasskeyImports.isEmpty { return scriptedPasskeyImports.removeFirst() }
        var result = PasskeyImportResult(imported: 0, skippedExisting: 0, failed: 0)
        for account in accounts {
            if items.values.contains(where: {
                $0.passkey?.summary.rpID == account.rpID && $0.passkey?.summary.credentialID == account.credentialID
            }) {
                result.skippedExisting += 1
                continue
            }
            guard let key = try? P256.Signing.PrivateKey(derRepresentation: account.key),
                PasskeyRequestCheck.importable(
                    rpID: account.rpID, credentialID: account.credentialID, userHandle: account.userHandle)
            else {
                result.failed += 1
                continue
            }
            let summary = PasskeySummary(
                rpID: account.rpID, userName: account.userName, userDisplayName: account.userDisplayName,
                credentialID: account.credentialID, userHandle: account.userHandle)
            let passkey = Passkey(summary: summary, key: key, prf: account.prf, largeBlob: account.largeBlob)
            if let attachID = account.attachID {
                // As the core does: only an active login without a passkey takes it.
                guard var item = items[attachID], item.row.kind == .login, item.passkey == nil, !item.row.archived,
                    item.row.conflictOf == nil
                else {
                    result.failed += 1
                    continue
                }
                item.passkey = passkey
                item.row.hasPasskey = true
                item.row.revision += 1
                items[attachID] = item
            } else {
                let id = insertPasskeyLogin(title: account.title, summary: summary, key: key)
                items[id]?.passkey = passkey
            }
            result.imported += 1
        }
        return result
    }

    public func passkeyRemove(id: UInt64, revision: UInt64) async throws {
        var item = try stored(id)
        guard item.row.revision == revision else {
            throw VaultError(.conflict, "This item changed. Open it again to see the new version.")
        }
        guard item.passkey != nil else { throw VaultError(.notFound, "This login has no passkey.") }
        // As the core does: a login without a password has no other way in, so it goes whole.
        guard Self.storesPassword(item.secrets) else {
            items[id] = nil
            return
        }
        item.passkey = nil
        item.row.hasPasskey = false
        item.row.revision += 1
        items[id] = item
    }

    public func credentialExport() async throws -> CredentialExport {
        try requireUnlocked()
        var exported: [ExportedItem] = []
        var skipped = 0
        for item in items.values.sorted(by: { $0.row.id < $1.row.id }) {
            guard item.row.kind == .login, !item.row.archived, item.row.conflictOf == nil else {
                skipped += 1
                continue
            }
            var totp: ExportedTotp?
            if let field = item.fields.first(where: { $0.role == .totp }), let uri = item.secrets[field.name],
                let components = URLComponents(string: uri),
                let secret = components.queryItems?.first(where: { $0.name == "secret" })?.value,
                let bytes = OTPAuthURI.decodeBase32(secret)
            {
                totp = ExportedTotp(secret: bytes, period: 30, digits: 6, algorithm: "sha1", issuer: item.row.title, user: item.row.subtitle)
            }
            exported.append(
                ExportedItem(
                    id: item.row.id, title: item.row.title, notes: item.notes, tags: item.row.tags,
                    createdAt: item.row.addedAt, changedAt: item.row.changedAt,
                    username: item.row.subtitle.isEmpty ? nil : item.row.subtitle, password: item.secrets["password"],
                    websites: item.row.websites, totp: totp,
                    passkey: item.passkey.map {
                        ExportedPasskey(
                            rpID: $0.summary.rpID, credentialID: $0.summary.credentialID, userHandle: $0.summary.userHandle,
                            userName: $0.summary.userName, userDisplayName: $0.summary.userDisplayName,
                            key: $0.key.derRepresentation, algorithm: PasskeyAlgorithm.es256, prf: $0.prf,
                            largeBlob: $0.largeBlob)
                    }))
        }
        return CredentialExport(items: exported, skipped: skipped)
    }

    public func credentialIdentities() async throws -> [CredentialIdentity] {
        try requireUnlocked()
        return items.values.filter { $0.row.kind == .login && !$0.row.archived }.flatMap { item in
            item.row.websites.compactMap { site -> CredentialIdentity? in
                let url = URL(string: site.contains("://") ? site : "https://\(site)")
                guard let host = url?.host() else { return nil }
                return CredentialIdentity(id: item.row.id, username: item.row.subtitle, host: host)
            }
        }
    }
}
