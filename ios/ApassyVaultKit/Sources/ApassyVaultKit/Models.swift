import Foundation

// The answers of the vault core (contract ios-core-v1, section 5). JSON keys are
// snake_case; the decoder of `VaultWire` converts them.

/// A vault on this iPhone (contract section 5.1).
public struct VaultEntry: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var relayURL: String?
    public var teamID: String?
    public var deviceID: UInt64?
    public var addedAt: Int64
    public var syncSource: String?
    /// The pin of a node relay (contract node-pairing-v1 section 9): the relay is the one in a Mac
    /// (or a Linux node) on the tailnet, reached only with this certificate. Nil for a hosted relay.
    public var pin: String?
    /// The alternative destinations of a node relay, `host:port` each. Empty for a hosted relay.
    public var alt: [String]
    /// The node's display name from the pairing link, a label only (node-pairing-v1 section 7).
    public var nodeName: String?

    public init(
        id: String, name: String, relayURL: String?, teamID: String?, deviceID: UInt64?, addedAt: Int64,
        syncSource: String? = nil, pin: String? = nil, alt: [String] = [], nodeName: String? = nil
    ) {
        self.id = id
        self.name = name
        self.relayURL = relayURL
        self.teamID = teamID
        self.deviceID = deviceID
        self.addedAt = addedAt
        self.syncSource = syncSource
        self.pin = pin
        self.alt = alt
        self.nodeName = nodeName
    }

    enum CodingKeys: String, CodingKey {
        case id, name, pin, alt
        case relayURL = "relay_url"
        case teamID = "team_id"
        case deviceID = "device_id"
        case addedAt = "added_at"
        case syncSource = "sync_source"
        case nodeName = "node_name"
    }

    /// `pin`, `alt`, and `node_name` are absent in older lists and for a hosted relay.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        relayURL = try container.decodeIfPresent(String.self, forKey: .relayURL)
        teamID = try container.decodeIfPresent(String.self, forKey: .teamID)
        deviceID = try container.decodeIfPresent(UInt64.self, forKey: .deviceID)
        addedAt = try container.decode(Int64.self, forKey: .addedAt)
        syncSource = try container.decodeIfPresent(String.self, forKey: .syncSource)
        pin = try container.decodeIfPresent(String.self, forKey: .pin)
        alt = try container.decodeIfPresent([String].self, forKey: .alt) ?? []
        nodeName = try container.decodeIfPresent(String.self, forKey: .nodeName)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encodeIfPresent(relayURL, forKey: .relayURL)
        try container.encodeIfPresent(teamID, forKey: .teamID)
        try container.encodeIfPresent(deviceID, forKey: .deviceID)
        try container.encode(addedAt, forKey: .addedAt)
        try container.encodeIfPresent(syncSource, forKey: .syncSource)
        try container.encodeIfPresent(pin, forKey: .pin)
        if !alt.isEmpty { try container.encode(alt, forKey: .alt) }
        try container.encodeIfPresent(nodeName, forKey: .nodeName)
    }

    /// Whether the vault uses its encrypted file in iCloud Drive.
    public var isICloud: Bool { syncSource == "icloud" }
    public var isRelay: Bool { !isICloud && relayURL != nil }
    public var syncs: Bool { isICloud || isRelay }
    /// No relay and no iCloud file: this iPhone has the only copy that Apassy knows.
    public var isOnlyCopy: Bool { syncSource == nil && relayURL == nil }
    /// Whether the vault syncs through a node on the tailnet (a pinned relay): "via your Mac".
    public var isNode: Bool { isRelay && pin != nil }
}

/// The answer of `info`.
public struct CoreInfo: Codable, Sendable, Equatable {
    public var vaults: [VaultEntry]
    public var selected: String?
    public var unlocked: Bool
    public var join: JoinInfo?
    public var schema: Int
    public var version: String

    public init(vaults: [VaultEntry], selected: String?, unlocked: Bool, join: JoinInfo?, schema: Int, version: String) {
        self.vaults = vaults
        self.selected = selected
        self.unlocked = unlocked
        self.join = join
        self.schema = schema
        self.version = version
    }

    /// The selected vault.
    public var selectedVault: VaultEntry? { vaults.first { $0.id == selected } }
}

/// A join that waits for the Mac, or that has the copy (contract section 5.2).
public struct JoinInfo: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable { case waiting, ready }

    public var state: State
    /// The name of the vault (the relay team).
    public var team: String
    /// The two safety words. The Mac shows the same words for this iPhone.
    public var words: [String]
    public var expiresAt: Int64
    /// The node of a pinned link (contract node-pairing-v1): the vault comes from a Mac (or a Linux
    /// node) over the tailnet. Nil for a link of a hosted relay.
    public var node: NodeInfo?

    public init(state: State, team: String, words: [String], expiresAt: Int64, node: NodeInfo? = nil) {
        self.state = state
        self.team = team
        self.words = words
        self.expiresAt = expiresAt
        self.node = node
    }

    enum CodingKeys: String, CodingKey {
        case state, team, words, node
        case expiresAt = "expires_at"
    }
}

/// A node relay as the app shows it: the relay inside a Mac app (or `apassy serve` on Linux) on the
/// tailnet, behind a pinned certificate (contract node-pairing-v1).
public struct NodeInfo: Codable, Sendable, Equatable {
    /// The origin that this iPhone stores and signs: `https://<Tailscale IPv4>:<port>`.
    public var origin: String
    /// The node's display name from its link, a label only. Nil when the link had none.
    public var name: String?
    /// The six node words of the node's certificate pin (contract node-pairing-v1 section 4a),
    /// computed by the core: the Mac shows the same words. A visual check, never the trust. Nil
    /// when the core gave none.
    public var nodeWords: String?

    public init(origin: String, name: String? = nil, nodeWords: String? = nil) {
        self.origin = origin
        self.name = name
        self.nodeWords = nodeWords
    }

    enum CodingKeys: String, CodingKey {
        case origin, name
        case nodeWords = "node_words"
    }
}

/// The kind of an item. The Mac calls it the category.
public enum ItemKind: String, Codable, Sendable, CaseIterable, Identifiable {
    case login
    case apiKey = "api_key"
    case sshKey = "ssh_key"
    case database
    case custom

    public var id: String { rawValue }

    /// The name in the app, singular.
    public var label: String {
        switch self {
        case .login: "Login"
        case .apiKey: "API key"
        case .sshKey: "SSH key"
        case .database: "Database"
        case .custom: "Other"
        }
    }

    /// The name of a list of items of this kind.
    public var pluralLabel: String {
        switch self {
        case .login: "Logins"
        case .apiKey: "API keys"
        case .sshKey: "SSH keys"
        case .database: "Databases"
        case .custom: "Other"
        }
    }

    /// An SF Symbol.
    public var symbol: String {
        switch self {
        case .login: "person.badge.key"
        case .apiKey: "key.horizontal"
        case .sshKey: "terminal"
        case .database: "cylinder.split.1x2"
        case .custom: "square.grid.2x2"
        }
    }
}

/// An item in a list (contract section 5.3, `Row`).
public struct ItemRow: Codable, Sendable, Hashable, Identifiable {
    public var id: UInt64
    public var revision: UInt64
    public var title: String
    public var kind: ItemKind
    public var subtitle: String
    public var websites: [String]
    public var tags: [String]
    public var archived: Bool
    public var hasTotp: Bool
    /// A login with a passkey (contract: `Row.has_passkey`). False from an older core.
    public var hasPasskey: Bool
    /// Whether the item stores a secret password with a value (contract: `Row.has_password`). The
    /// value itself is never in a row. nil from an older core: then nothing is known, and the
    /// removal of a passkey must not promise that the login stays.
    public var hasPassword: Bool?
    public var conflictOf: UInt64?
    public var addedAt: Int64?
    public var changedAt: Int64?
    public var usedAt: Int64?
    /// The first folder UUID of the item (by the time it was added); nil at the top level, and from
    /// an older core (contract section 5.11).
    public var folder: String?
    /// Every folder UUID of the item, `folder` first; empty at the top level. From an older core
    /// without `folders`: `folder` alone.
    public var folders: [String]
    /// The label of the provider of its declaration, such as "Stripe", for the provider tile. nil
    /// without one, and from an older core.
    public var provider: String?
    /// Production that the owner or a signal set: the red dot. nil from an older core.
    public var production: Bool?

    public init(
        id: UInt64, revision: UInt64, title: String, kind: ItemKind, subtitle: String, websites: [String],
        tags: [String], archived: Bool, hasTotp: Bool, conflictOf: UInt64?, addedAt: Int64?,
        changedAt: Int64?, usedAt: Int64?, hasPasskey: Bool = false, hasPassword: Bool? = nil,
        folder: String? = nil, folders: [String]? = nil, provider: String? = nil, production: Bool? = nil
    ) {
        self.id = id
        self.revision = revision
        self.title = title
        self.kind = kind
        self.subtitle = subtitle
        self.websites = websites
        self.tags = tags
        self.archived = archived
        self.hasTotp = hasTotp
        self.hasPasskey = hasPasskey
        self.hasPassword = hasPassword
        self.conflictOf = conflictOf
        self.addedAt = addedAt
        self.changedAt = changedAt
        self.usedAt = usedAt
        self.folder = folder
        self.folders = folders ?? folder.map { [$0] } ?? []
        self.provider = provider
        self.production = production
    }

    enum CodingKeys: String, CodingKey {
        case id, revision, title, kind, subtitle, websites, tags, archived, folder, folders, provider, production
        case hasTotp = "has_totp"
        case hasPasskey = "has_passkey"
        case hasPassword = "has_password"
        case conflictOf = "conflict_of"
        case addedAt = "added_at"
        case changedAt = "changed_at"
        case usedAt = "used_at"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UInt64.self, forKey: .id)
        revision = try container.decode(UInt64.self, forKey: .revision)
        title = try container.decode(String.self, forKey: .title)
        kind = try container.decode(ItemKind.self, forKey: .kind)
        subtitle = try container.decode(String.self, forKey: .subtitle)
        websites = try container.decode([String].self, forKey: .websites)
        tags = try container.decode([String].self, forKey: .tags)
        archived = try container.decode(Bool.self, forKey: .archived)
        hasTotp = try container.decode(Bool.self, forKey: .hasTotp)
        hasPasskey = try container.decodeIfPresent(Bool.self, forKey: .hasPasskey) ?? false
        hasPassword = try container.decodeIfPresent(Bool.self, forKey: .hasPassword)
        conflictOf = try container.decodeIfPresent(UInt64.self, forKey: .conflictOf)
        addedAt = try container.decodeIfPresent(Int64.self, forKey: .addedAt)
        changedAt = try container.decodeIfPresent(Int64.self, forKey: .changedAt)
        usedAt = try container.decodeIfPresent(Int64.self, forKey: .usedAt)
        folder = try container.decodeIfPresent(String.self, forKey: .folder)
        folders = try container.decodeIfPresent([String].self, forKey: .folders) ?? folder.map { [$0] } ?? []
        provider = try container.decodeIfPresent(String.self, forKey: .provider)
        production = try container.decodeIfPresent(Bool.self, forKey: .production)
    }
}

/// What the app does with a field (contract section 5.3).
public enum FieldRole: String, Codable, Sendable {
    case username, password, token
    case privateKey = "private_key"
    case keyPassphrase = "key_passphrase"
    case host, database
    case publicKey = "public_key"
    case service, project, website, totp, other

    /// Unknown roles of a newer core decode as `other`.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = FieldRole(rawValue: raw) ?? .other
    }
}

/// A field of an item (contract section 5.3, `Field`).
public struct FieldView: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var label: String
    public var secret: Bool
    /// The value of a plain field. Always nil for a secret field: `reveal` gives it.
    public var value: String?
    public var role: FieldRole
    /// A custom detail (`x_<hex label>`).
    public var custom: Bool

    public var id: String { name }

    public init(name: String, label: String, secret: Bool, value: String?, role: FieldRole, custom: Bool) {
        self.name = name
        self.label = label
        self.secret = secret
        self.value = value
        self.role = role
        self.custom = custom
    }

    /// A value that reads better in several lines (a key).
    public var multiline: Bool { role == .privateKey || role == .publicKey }
}

/// An item with its fields (contract section 5.3, `Detail`).
public struct ItemDetail: Codable, Sendable, Hashable, Identifiable {
    public var row: ItemRow
    public var notes: String
    public var fields: [FieldView]
    /// The passkey of a login: what it is for, never its key. The key is not a field, so no
    /// reveal, copy, or large type can show it.
    public var passkey: PasskeySummary?
    /// The folder names from the top level; empty at the top level. nil from an older core.
    public var folderPath: [String]?
    /// The variable that agent processes get. nil without one, and from an older core.
    public var envName: String?
    /// "Always ask me": each use by an agent waits for the owner. nil from an older core.
    public var alwaysAsk: Bool?
    /// The environment of the declaration. nil without a declaration, and from an older core.
    public var environment: CredentialEnvironment?
    /// Where the environment came from. nil without a declaration, and from an older core.
    public var environmentSource: DeclarationSource?

    public var id: UInt64 { row.id }
    /// The folder UUID (`row.folder`).
    public var folder: String? { row.folder }
    /// The provider label (`row.provider`).
    public var provider: String? { row.provider }

    public init(
        row: ItemRow, notes: String, fields: [FieldView], passkey: PasskeySummary? = nil,
        folderPath: [String]? = nil, envName: String? = nil, alwaysAsk: Bool? = nil,
        environment: CredentialEnvironment? = nil, environmentSource: DeclarationSource? = nil
    ) {
        self.row = row
        self.notes = notes
        self.fields = fields
        self.passkey = passkey
        self.folderPath = folderPath
        self.envName = envName
        self.alwaysAsk = alwaysAsk
        self.environment = environment
        self.environmentSource = environmentSource
    }

    enum CodingKeys: String, CodingKey {
        case notes, fields, passkey
        case folderPath = "folder_path"
        case envName = "env_name"
        case alwaysAsk = "always_ask"
        case environment
        case environmentSource = "environment_source"
    }

    public init(from decoder: any Decoder) throws {
        row = try ItemRow(from: decoder)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        notes = try container.decode(String.self, forKey: .notes)
        fields = try container.decode([FieldView].self, forKey: .fields)
        passkey = try container.decodeIfPresent(PasskeySummary.self, forKey: .passkey)
        folderPath = try container.decodeIfPresent([String].self, forKey: .folderPath)
        envName = try container.decodeIfPresent(String.self, forKey: .envName)
        alwaysAsk = try container.decodeIfPresent(Bool.self, forKey: .alwaysAsk)
        // A value of a newer core that this app does not know reads as unknown.
        environment = try container.decodeIfPresent(String.self, forKey: .environment)
            .flatMap(CredentialEnvironment.init(rawValue:))
        environmentSource = try container.decodeIfPresent(String.self, forKey: .environmentSource)
            .flatMap(DeclarationSource.init(rawValue:))
    }

    public func encode(to encoder: any Encoder) throws {
        try row.encode(to: encoder)
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(notes, forKey: .notes)
        try container.encode(fields, forKey: .fields)
        try container.encodeIfPresent(passkey, forKey: .passkey)
        try container.encodeIfPresent(folderPath, forKey: .folderPath)
        try container.encodeIfPresent(envName, forKey: .envName)
        try container.encodeIfPresent(alwaysAsk, forKey: .alwaysAsk)
        try container.encodeIfPresent(environment, forKey: .environment)
        try container.encodeIfPresent(environmentSource, forKey: .environmentSource)
    }

    /// The first field with `role`.
    public func field(_ role: FieldRole) -> FieldView? { fields.first { $0.role == role } }
}

/// A field of a draft (contract section 5.3, `Draft`): a built-in `name`, or the
/// `label` of a custom detail.
public struct DraftField: Codable, Sendable, Hashable {
    public var name: String?
    public var label: String?
    /// nil on a secret field of an existing item keeps the stored value.
    public var value: String?
    public var secret: Bool

    public static func named(_ name: String, _ value: String?, secret: Bool) -> DraftField {
        DraftField(name: name, label: nil, value: value, secret: secret)
    }

    public static func detail(_ label: String, _ value: String?, secret: Bool) -> DraftField {
        DraftField(name: nil, label: label, value: value, secret: secret)
    }

    public init(name: String?, label: String?, value: String?, secret: Bool) {
        self.name = name
        self.label = label
        self.value = value
        self.secret = secret
    }
}

/// The body of a new or edited item.
public struct ItemDraft: Codable, Sendable, Hashable {
    public var title: String
    public var kind: ItemKind
    public var notes: String
    public var tags: [String]
    public var fields: [DraftField]

    public init(title: String, kind: ItemKind, notes: String, tags: [String], fields: [DraftField]) {
        self.title = title
        self.kind = kind
        self.notes = notes
        self.tags = tags
        self.fields = fields
    }
}

/// The answer of `save`.
public struct SavedItem: Codable, Sendable, Equatable {
    public var id: UInt64
    public var revision: UInt64

    public init(id: UInt64, revision: UInt64) {
        self.id = id
        self.revision = revision
    }
}

/// A one-time code (contract section 7).
public struct TotpCode: Codable, Sendable, Equatable {
    public var code: String
    public var period: Int
    public var remaining: Int
    public var digits: Int

    public init(code: String, period: Int, remaining: Int, digits: Int) {
        self.code = code
        self.period = period
        self.remaining = remaining
        self.digits = digits
    }
}

/// An entry of the history of an item.
public struct ItemEvent: Codable, Sendable, Hashable {
    public var at: Int64
    public var kind: String
    public var detail: String

    public init(at: Int64, kind: String, detail: String) {
        self.at = at
        self.kind = kind
        self.detail = detail
    }
}

public enum ArchiveFilter: String, Codable, Sendable {
    case no, yes, all
}

/// The options of the password generator (contract section 5.4).
public struct GeneratorOptions: Codable, Sendable, Hashable {
    public enum Style: String, Codable, Sendable, CaseIterable, Identifiable {
        case random, memorable, pin
        public var id: String { rawValue }
        public var label: String {
            switch self {
            case .random: "Random"
            case .memorable: "Memorable"
            case .pin: "PIN"
            }
        }
    }

    public var style: Style
    public var length: Int
    public var digits: Bool
    public var symbols: Bool
    public var words: Int
    public var separator: String
    public var capitalize: Bool

    public init(
        style: Style = .random, length: Int = 24, digits: Bool = true, symbols: Bool = true, words: Int = 5,
        separator: String = "-", capitalize: Bool = true
    ) {
        self.style = style
        self.length = length
        self.digits = digits
        self.symbols = symbols
        self.words = words
        self.separator = separator
        self.capitalize = capitalize
    }

    /// The length range of a style.
    public static func lengths(_ style: Style) -> ClosedRange<Int> {
        style == .pin ? 4...12 : 8...64
    }

    /// The separators of a memorable password.
    public static let separators = ["-", ".", "_", " ", ","]
}

public struct GeneratedPassword: Codable, Sendable, Equatable {
    public var value: String
    public var bits: Double

    public init(value: String, bits: Double) {
        self.value = value
        self.bits = bits
    }
}

/// The strength of a value (contract section 9).
public struct Strength: Codable, Sendable, Equatable {
    public var bits: Double
    /// 0 (very weak) to 4 (very strong).
    public var score: Int

    public init(bits: Double, score: Int) {
        self.bits = bits
        self.score = score
    }

    public var label: String {
        switch score {
        case ..<1: "Very weak"
        case 1: "Weak"
        case 2: "Fair"
        case 3: "Strong"
        default: "Very strong"
        }
    }
}

/// The answer of `watchtower` (contract section 9). IDs only.
public struct WatchtowerReport: Codable, Sendable, Equatable {
    public var weak: [UInt64]
    public var reused: [[UInt64]]
    public var old: [UInt64]
    public var conflicts: [UInt64]
    public var checked: Int

    public init(weak: [UInt64], reused: [[UInt64]], old: [UInt64], conflicts: [UInt64], checked: Int) {
        self.weak = weak
        self.reused = reused
        self.old = old
        self.conflicts = conflicts
        self.checked = checked
    }

    /// The number of items that need a look.
    public var issueCount: Int {
        Set(weak + reused.flatMap(\.self) + old + conflicts).count
    }
}

/// The state of sync for the selected vault (contract section 5.5).
public struct SyncStatus: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable {
        case off, never, ok, offline, pending
        case needsPassphrase = "needs_passphrase"
        case removed, damaged
        case staleCopy = "stale_copy"
        case forkedCopy = "forked_copy"
        /// A vault store of Apassy Connect: the sync waits until another device of the account
        /// syncs. A plain state, not an error; nothing was changed.
        case waitsForDevice = "waits_for_device"
        case busy, error

        public init(from decoder: any Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = State(rawValue: raw) ?? .error
        }
    }

    public struct Merged: Codable, Sendable, Equatable {
        public var inserted: Int
        public var updated: Int
        public var deleted: Int
        public var conflicts: Int

        public init(inserted: Int, updated: Int, deleted: Int, conflicts: Int) {
            self.inserted = inserted
            self.updated = updated
            self.deleted = deleted
            self.conflicts = conflicts
        }
    }

    public var enabled: Bool
    public var state: State
    public var message: String
    public var version: UInt64
    public var lastSyncAt: Int64?
    public var pushed: Bool
    public var merged: Merged?

    public init(
        enabled: Bool, state: State, message: String, version: UInt64, lastSyncAt: Int64?, pushed: Bool,
        merged: Merged?
    ) {
        self.enabled = enabled
        self.state = state
        self.message = message
        self.version = version
        self.lastSyncAt = lastSyncAt
        self.pushed = pushed
        self.merged = merged
    }

    enum CodingKeys: String, CodingKey {
        case enabled, state, message, version, pushed, merged
        case lastSyncAt = "last_sync_at"
    }
}

/// A device of the relay team of the vault.
public struct RelayDevice: Codable, Sendable, Hashable, Identifiable {
    public var id: UInt64
    public var name: String
    public var this: Bool
    public var lastSeenAt: Int64?

    public init(id: UInt64, name: String, this: Bool, lastSeenAt: Int64?) {
        self.id = id
        self.name = name
        self.this = this
        self.lastSeenAt = lastSeenAt
    }

    enum CodingKeys: String, CodingKey {
        case id, name, this
        case lastSeenAt = "last_seen_at"
    }
}

/// A login that AutoFill can offer (contract section 5.7).
public struct FillCandidate: Codable, Sendable, Hashable, Identifiable {
    public var id: UInt64
    public var title: String
    public var username: String
    public var website: String?
    public var hasTotp: Bool

    public init(id: UInt64, title: String, username: String, website: String?, hasTotp: Bool) {
        self.id = id
        self.title = title
        self.username = username
        self.website = website
        self.hasTotp = hasTotp
    }

    enum CodingKeys: String, CodingKey {
        case id, title, username, website
        case hasTotp = "has_totp"
    }
}

public struct AutofillList: Codable, Sendable, Equatable {
    public var matches: [FillCandidate]
    public var others: [FillCandidate]

    public init(matches: [FillCandidate], others: [FillCandidate]) {
        self.matches = matches
        self.others = others
    }
}

/// A username and password for AutoFill. Keep it only until it is handed to iOS.
public struct FillCredential: Codable, Sendable {
    public var username: String
    public var password: String

    public init(username: String, password: String) {
        self.username = username
        self.password = password
    }
}

/// A login for the QuickType bar of iOS: no password.
public struct CredentialIdentity: Codable, Sendable, Hashable {
    public var id: UInt64
    public var username: String
    public var host: String

    public init(id: UInt64, username: String, host: String) {
        self.id = id
        self.username = username
        self.host = host
    }
}

/// The answer of `take_new_passphrase`.
public struct PassphraseChange: Codable, Sendable, Equatable {
    public var status: SyncStatus
    /// Whether the vault took the typed passphrase. False when the iPhone had no anchor
    /// ("Use the relay copy"): the passphrase only opened the copy, and the vault keeps its
    /// own, so the app must not store the typed one for Face ID.
    public var rekeyed: Bool

    public init(status: SyncStatus, rekeyed: Bool) {
        self.status = status
        self.rekeyed = rekeyed
    }
}
