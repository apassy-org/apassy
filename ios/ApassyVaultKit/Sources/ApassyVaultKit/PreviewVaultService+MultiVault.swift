import Foundation

/// The rows, the folders, and the sync state of one preview vault. Each vault numbers its items from
/// 100, as each vault of the core has its own numbers: the same ID in two vaults is two items.
struct PreviewVaultContents {
    var items: [UInt64: PreviewVaultService.Stored] = [:]
    var nextID: UInt64 = 100
    var organize = PreviewOrganize()
    var status = SyncStatus(
        enabled: true, state: .ok, message: "Up to date.", version: 1, lastSyncAt: nil, pushed: false, merged: nil)

    mutating func add(_ samples: [PreviewVaultService.Sample]) {
        for sample in samples {
            items[nextID] = PreviewVaultService.make(sample, id: nextID)
            organize.options[nextID] = sample.options
            nextID += 1
        }
    }
}

/// The state of a preview service and of every handle that `bound(to:)` made from it.
///
/// `@unchecked Sendable`: only the isolated code of `PreviewVaultService` reads and writes it, and
/// all its handles run on `queue`, one at a time.
final class PreviewStore: @unchecked Sendable {
    let queue = DispatchSerialQueue(label: "com.wydrox.apassy.preview-vault")

    var vaults: [VaultEntry]
    /// The active vault, open or not.
    var active: String?
    /// The home vault while another open one is active.
    var home: String?
    /// The active vault is open.
    var unlocked: Bool
    /// The open vaults that are not the active one.
    var beside: Set<String> = []
    /// Counts the closes. An unlock of one more vault keeps it only when none came meanwhile.
    var closings = 0
    var contents: [String: PreviewVaultContents] = [:]
    /// The questions of the vault that `questionsState` was about before another one became active.
    var parked: (vaultID: String, questions: PreviewQuestions)?
    var kept = false
    var suspended = false

    var join: JoinInfo?
    var joinPolls = 0
    /// The pin of the link of the join that waits: a node (contract node-pairing-v1).
    var joinPin: String?
    /// Test support: the next `joinStart` fails with this error (a node that does not answer).
    var nextJoinError: VaultError?
    /// Test support: the next `joinPoll` calls fail with these errors, in order.
    var joinPollErrors: [VaultError] = []

    var questionsState = PreviewQuestions()
    var accessPreviewRows: [RelayAccessRequest] = []
    var accessPreviewPosts: [PreviewVaultService.AccessPost] = []
    var accessPreviewAttempts: [String: Int] = [:]
    var accessPreviewFailures: [VaultError] = []
    var credentialPreviewRows: [RelayCredentialRequest] = []
    var credentialPreviewPosts: [PreviewVaultService.CredentialPost] = []
    var credentialPreviewAttempts: [String: Int] = [:]
    var credentialPreviewFailures: [VaultError] = []
    var credentialPreviewPrepared: [String: [CredentialValue]] = [:]
    var credentialPreviewHoldsSettle = false
    var declarationState = PreviewDeclarations()
    var feedState = PreviewFeed()
    var connectState = PreviewConnect()
    var scriptedPasskeyImports: [PasskeyImportResult] = []
    var passkeyImportCalls: [[PasskeyImportAccount]] = []

    init(vaults: [VaultEntry], unlocked: Bool) {
        self.vaults = vaults
        active = vaults.first?.id
        self.unlocked = unlocked
    }
}

// MARK: - The state of a handle

extension PreviewVaultService {
    var vaults: [VaultEntry] {
        get { store.vaults }
        set { store.vaults = newValue }
    }

    /// The vault of the call: the one of the handle, else the active one.
    var selected: String? { route ?? store.active }

    /// The vault of the call is open.
    var unlocked: Bool {
        guard let route else { return store.unlocked }
        return isOpen(route)
    }

    /// The contents of the vault of the call. A vault without any has none: it never shows those of
    /// another vault.
    private var contents: PreviewVaultContents {
        get { store.contents[selected ?? ""] ?? PreviewVaultContents() }
        set { store.contents[selected ?? ""] = newValue }
    }

    var items: [UInt64: Stored] {
        get { contents.items }
        set { contents.items = newValue }
    }

    var nextID: UInt64 {
        get { contents.nextID }
        set { contents.nextID = newValue }
    }

    /// Folders and the options of each credential (`PreviewVaultService+Organize.swift`).
    var organizeState: PreviewOrganize {
        get { contents.organize }
        set { contents.organize = newValue }
    }

    var status: SyncStatus {
        get { contents.status }
        set { contents.status = newValue }
    }

    /// Questions through the relay (`PreviewVaultService+Questions.swift`).
    var questionsState: PreviewQuestions {
        get { store.questionsState }
        set { store.questionsState = newValue }
    }

    var accessPreviewRows: [RelayAccessRequest] {
        get { store.accessPreviewRows }
        set { store.accessPreviewRows = newValue }
    }

    var accessPreviewPosts: [AccessPost] {
        get { store.accessPreviewPosts }
        set { store.accessPreviewPosts = newValue }
    }

    var accessPreviewAttempts: [String: Int] {
        get { store.accessPreviewAttempts }
        set { store.accessPreviewAttempts = newValue }
    }

    var accessPreviewFailures: [VaultError] {
        get { store.accessPreviewFailures }
        set { store.accessPreviewFailures = newValue }
    }

    /// Credential requests (`PreviewVaultService+CredentialRequests.swift`).
    var credentialPreviewRows: [RelayCredentialRequest] {
        get { store.credentialPreviewRows }
        set { store.credentialPreviewRows = newValue }
    }

    var credentialPreviewPosts: [CredentialPost] {
        get { store.credentialPreviewPosts }
        set { store.credentialPreviewPosts = newValue }
    }

    var credentialPreviewAttempts: [String: Int] {
        get { store.credentialPreviewAttempts }
        set { store.credentialPreviewAttempts = newValue }
    }

    var credentialPreviewFailures: [VaultError] {
        get { store.credentialPreviewFailures }
        set { store.credentialPreviewFailures = newValue }
    }

    var credentialPreviewPrepared: [String: [CredentialValue]] {
        get { store.credentialPreviewPrepared }
        set { store.credentialPreviewPrepared = newValue }
    }

    var credentialPreviewHoldsSettle: Bool {
        get { store.credentialPreviewHoldsSettle }
        set { store.credentialPreviewHoldsSettle = newValue }
    }

    /// Declaration requests (`PreviewVaultService+DeclarationRequests.swift`).
    var declarationState: PreviewDeclarations {
        get { store.declarationState }
        set { store.declarationState = newValue }
    }

    /// The agents of the Macs (`PreviewVaultService+Feed.swift`).
    var feedState: PreviewFeed {
        get { store.feedState }
        set { store.feedState = newValue }
    }

    /// Apassy Connect (`PreviewVaultService+Connect.swift`).
    var connectState: PreviewConnect {
        get { store.connectState }
        set { store.connectState = newValue }
    }

    /// Test support: answers that the next `passkeyImport` calls give without importing (for
    /// example the core's "exists" for an attach target that got a passkey meanwhile).
    var scriptedPasskeyImports: [PasskeyImportResult] {
        get { store.scriptedPasskeyImports }
        set { store.scriptedPasskeyImports = newValue }
    }

    /// Test support: the accounts of each `passkeyImport` call, in order.
    var passkeyImportCalls: [[PasskeyImportAccount]] {
        get { store.passkeyImportCalls }
        set { store.passkeyImportCalls = newValue }
    }
}

// MARK: - Several open vaults

/// The rules of the core (`multi_vault.rs`): the home vault opens with `unlock`, the others beside it
/// with their passphrase, and every lock or suspend closes all of them.
extension PreviewVaultService {
    public nonisolated func bound(to vaultID: String) -> any VaultService {
        PreviewVaultService(self, route: vaultID)
    }

    public func openVaults() async throws -> OpenVaults {
        let open = store.beside.union(store.unlocked ? [store.active].compactMap { $0 } : [])
        return OpenVaults(home: store.home ?? store.active, active: store.active, open: open.sorted())
    }

    public func openAdditionalVault(id: String, passphrase: String) async throws {
        try requireOnPhone(id)
        guard store.unlocked else { throw Self.closed }
        let closings = store.closings
        // The key derivation of the core takes a moment.
        try await Task.sleep(for: .milliseconds(300))
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        // A lock, a suspend, or a removal came first: the vault stays closed.
        guard store.unlocked, store.closings == closings else { throw Self.closed }
        guard !isOpen(id) else { return }
        store.beside.insert(id)
        openQuestionContext(of: id)
    }

    public func activateVault(id: String) async throws {
        try requireOnPhone(id)
        guard isOpen(id), let leaving = store.active else { throw Self.closed }
        guard leaving != id else { return }
        let home = store.home ?? leaving
        store.beside.remove(id)
        store.beside.insert(leaving)
        store.home = home == id ? nil : home
        makeActive(id)
    }

    public func closeAdditionalVaults(id: String?) async throws {
        guard let active = store.active else { throw VaultError(.noVault, "No vault is open on this iPhone.") }
        let home = store.home ?? active
        if let id {
            try requireOnPhone(id)
            guard id != home else {
                throw VaultError(.invalidInput, "This vault stays open until Apassy locks.")
            }
        }
        if active != home, id == nil || id == active { try await activateVault(id: home) }
        let closing = store.beside.filter { $0 != home && (id == nil || $0 == id) }
        if id == nil || closing.isEmpty { store.closings += 1 }
        store.beside.subtract(closing)
    }

    /// As `sync`, it changes no item. A vault in iCloud Drive or on this iPhone only does not sync here.
    public func syncOpenVault(id: String) async throws -> OpenVaultSync {
        try requireOnPhone(id)
        guard id != store.active else {
            throw VaultError(.invalidInput, "This is the active vault. Sync it as such.")
        }
        guard isOpen(id) else { throw Self.closed }
        guard vaults.first(where: { $0.id == id })?.isRelay == true else {
            return OpenVaultSync(synced: false, changed: false)
        }
        store.contents[id, default: PreviewVaultContents()].status.lastSyncAt = Int64(Date().timeIntervalSince1970)
        return OpenVaultSync(synced: true, changed: false)
    }

    // MARK: Helpers

    private static let closed = VaultError(.locked, "The vault is locked.")

    func isOpen(_ id: String) -> Bool { store.unlocked && (id == store.active || store.beside.contains(id)) }

    func requireOnPhone(_ id: String) throws {
        guard vaults.contains(where: { $0.id == id }) else {
            throw VaultError(.noVault, "This vault is not on this iPhone.")
        }
    }

    /// A call that only the active vault has.
    func requireActive() throws {
        guard route == nil || route == store.active else {
            throw VaultError(.wrongVault, "Another vault is active now. Try again.")
        }
    }

    /// Every vault but the home one closes, and the home vault is active again.
    func closeBeside() {
        store.beside = []
        store.closings += 1
        guard let home = store.home else { return }
        store.home = nil
        makeActive(home)
    }

    func makeActive(_ id: String) {
        guard store.active != id else { return }
        moveQuestions(to: id)
        store.active = id
    }

    /// A new vault: it is the home vault, open, and without items.
    func addOpenVault(_ vault: VaultEntry) {
        closeBeside()
        vaults.append(vault)
        makeActive(vault.id)
        store.unlocked = true
    }

    /// Drop what the preview holds of a removed vault.
    func forget(_ id: String) {
        store.contents[id] = nil
        guard store.parked?.vaultID == id else { return }
        store.parked = nil
        questionsState.others.removeAll { $0.id == id }
    }

    // MARK: Questions

    /// An unlock reads the questions keys of the vault too. The ones of `questionsState` itself follow
    /// the lock without this.
    func openQuestionContext(of id: String?) {
        guard let id, let at = questionsState.others.firstIndex(where: { $0.id == id }) else { return }
        questionsState.others[at].open = true
        feedKeysRead(vaultID: id)
    }

    /// `questionsState` has the questions of the active vault in its own members. Before another vault
    /// gets active they move to `others`, so they never show under its name; they move back with
    /// their vault.
    private func moveQuestions(to next: String) {
        if let parked = store.parked {
            guard next == parked.vaultID else { return }
            store.parked = nil
            guard let at = questionsState.others.firstIndex(where: { $0.id == next }) else { return }
            let own = questionsState.others.remove(at: at)
            questionsState.enabled = true
            questionsState.questions = own.questions
            questionsState.answerKey = own.answerKey
            questionsState.registered = own.registered
            questionsState.removed = own.removed
            questionsState.pushToken = own.pushToken
            questionsState.ownOpen = own.open
            questionsState.node = parked.questions.node
            questionsState.nodeUnreachable = parked.questions.nodeUnreachable
            questionsState.relayEnded = parked.questions.relayEnded
            return
        }
        guard questionsState.enabled, let vault = vaults.first(where: { $0.id == store.active }) else { return }
        let own = questionsState
        store.parked = (vault.id, own)
        let error: VaultError.Code? =
            own.relayEnded ? .relayEnded : own.nodeUnreachable ? .relayUnreachable : nil
        questionsState.others.append(
            .init(
                id: vault.id, name: vault.name, team: "t_7k2m5q4x3c", questions: own.questions,
                answerKey: own.answerKey, registered: own.registered, removed: own.removed, pushToken: own.pushToken,
                open: store.unlocked || own.ownOpen, node: own.node, error: error?.rawValue))
        dropOwnQuestions()
    }

    /// The active vault has no questions team in `questionsState` itself.
    func dropOwnQuestions() {
        questionsState.enabled = false
        questionsState.questions = []
        questionsState.answerKey = nil
        questionsState.pushToken = nil
        questionsState.ownOpen = false
        questionsState.node = nil
        questionsState.nodeUnreachable = false
        questionsState.relayEnded = false
    }
}

// MARK: - A second synthetic vault

extension PreviewVaultService {
    /// The usernames of the item 100, "GitHub", in the two sample vaults.
    public static let personalGitHubUsername = "octocat"
    public static let familyGitHubUsername = "household@example.invalid"

    /// Give a vault on this iPhone the items of a synthetic "Family" vault. They have the item IDs, a
    /// folder UUID, a folder name, and a title of the "Personal" sample, with other values. Items
    /// that the vault has already stay.
    public func seedFamilyItems(vaultID: String) {
        guard store.contents[vaultID] == nil else { return }
        var contents = PreviewVaultContents()
        contents.organize.folders = [
            Folder(uuid: PreviewOrganize.FolderID.acme, parent: nil, name: "Acme", position: 0, count: 0)
        ]
        contents.add([
            Sample(
                title: "GitHub", kind: .login, tags: ["home"], notes: "",
                fields: [
                    ("username", "Username", .username, Self.familyGitHubUsername, false, false),
                    ("password", "Password", .password, "synthetic-Family-Pw-3!", true, false),
                ], folder: PreviewOrganize.FolderID.acme, provider: "GitHub"),
            Sample(
                title: "Family calendar", kind: .login, tags: ["home"], notes: "",
                fields: [
                    ("username", "Username", .username, "calendar@example.invalid", false, false),
                    ("password", "Password", .password, "synthetic-Calendar-Pw-8!", true, false),
                ]),
        ])
        store.contents[vaultID] = contents
    }
}
