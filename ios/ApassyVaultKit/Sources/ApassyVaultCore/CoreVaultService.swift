// Not built for watchOS: the Apple Watch uses WatchCoreService (ADR 0039).
#if !os(watchOS)
import ApassyCoreFFI
import ApassyVaultKit
import Foundation

/// `VaultService` over the Rust core (contract ios-core-v1). One per process: the app,
/// or the AutoFill extension with `role: .autofill`.
///
/// Each call runs on a concurrent queue, never on the main thread. The core takes calls
/// from several threads at once, so a long poll or a sync does not hold up item calls.
public final class CoreVaultService: VaultService, @unchecked Sendable {
    public enum Role: String, Sendable { case app, autofill }

    private let role: Role
    /// The vault that every call is for (`bound(to:)`); nil: the active one.
    private let vaultID: String?
    /// The service that `bound(to:)` made this one from. It owns the core.
    private let owner: CoreVaultService?
    private let cloudSession: ICloudSession
    private let cloud: ICloudVaultTransfer
    private let core: CorePointer
    // Owns the callback's unretained context until core_free has returned.
    private let historyKeyStore: KeychainHistoryKeyStore?
    // The Connect account key (section 5.14); the same lifetime rule.
    private let accountKeyStore: KeychainAccountKeyStore?
    private let queue: DispatchQueue

    private static let historyKeyProvider: apassy_history_key_provider = { context, vaultID, mayCreate, output in
        guard let context else { return 2 }
        // Bound the C-string read and validate before it can become a Keychain account.
        var idBytes: [UInt8] = []
        for index in 0...64 {
            let byte = vaultID[index]
            if byte == 0 { break }
            guard index < 64, byte == 45 || (48...57).contains(byte) || (97...102).contains(byte) else {
                return 2
            }
            idBytes.append(UInt8(byte))
        }
        let id = String(decoding: idBytes, as: UTF8.self)
        guard KeychainHistoryKeyStore.isValidVaultID(id) else { return 2 }
        let store = Unmanaged<KeychainHistoryKeyStore>.fromOpaque(context).takeUnretainedValue()
        switch store.key(vaultID: id, mayCreate: mayCreate) {
        case .key(let key):
            guard key.count == 32 else { return 2 }
            key.copyBytes(to: output, count: 32)
            return 0
        case .missing:
            return 1
        case .unavailable:
            return 2
        }
    }

    private static let accountKeyRead: apassy_account_key_read = { context, output, capacity, length in
        guard let context else { return 2 }
        let store = Unmanaged<KeychainAccountKeyStore>.fromOpaque(context).takeUnretainedValue()
        switch store.read() {
        case .value(let key):
            guard key.count <= capacity else { return 2 }
            key.copyBytes(to: output, count: key.count)
            length.pointee = key.count
            return 0
        case .missing:
            return 1
        case .unavailable:
            return 2
        }
    }

    private static let accountKeyWrite: apassy_account_key_write = { context, key, length in
        guard let context else { return 2 }
        let store = Unmanaged<KeychainAccountKeyStore>.fromOpaque(context).takeUnretainedValue()
        return store.write(Data(bytes: key, count: length)) ? 0 : 2
    }

    private static let accountKeyDelete: apassy_account_key_delete = { context in
        guard let context else { return 2 }
        let store = Unmanaged<KeychainAccountKeyStore>.fromOpaque(context).takeUnretainedValue()
        switch store.delete() {
        case true?: return 0
        case false?: return 1
        case nil: return 2
        }
    }

    /// - Parameters:
    ///   - dataDirectory: the App Group data folder (`SharedContainer.dataDirectory()`).
    ///   - deviceName: the name that the relay and the Macs show for this iPhone.
    ///   - historyKeyStore: an optional fake-backed store for synthetic tests.
    ///   - accountKeyStore: the Connect account key; a fake-backed store for synthetic tests. The
    ///     app only: AutoFill holds no account.
    public init(dataDirectory: URL, deviceName: String, role: Role,
                iCloudFiles: any ICloudFileAccess = CoordinatedICloudFileAccess(),
                historyKeyStore: KeychainHistoryKeyStore? = nil,
                accountKeyStore: KeychainAccountKeyStore? = nil) throws {
        self.role = role
        vaultID = nil
        owner = nil
        queue = DispatchQueue(label: "com.wydrox.apassy.core", qos: .userInitiated, attributes: .concurrent)
        let accountKeys = role == .app ? (accountKeyStore ?? KeychainAccountKeyStore()) : nil
        self.accountKeyStore = accountKeys
        let cloudSession = ICloudSession()
        self.cloudSession = cloudSession
        self.cloud = ICloudVaultTransfer(directory: dataDirectory, files: iCloudFiles, session: cloudSession)
        let keyStore = role == .app ? (historyKeyStore ?? KeychainHistoryKeyStore()) : nil
        self.historyKeyStore = keyStore
        // The app always requires history guards. Storage becomes available only
        // after backup exclusion is verified; failure must not disable enforcement.
        var historyEnabled = false
        if role == .app {
            do {
                var directory = dataDirectory.appending(path: "request-history", directoryHint: .isDirectory)
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
                let resource = try directory.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
                guard resource.isSymbolicLink != true, resource.isDirectory == true else {
                    throw VaultError(.notAllowed, "History needs a private local folder.")
                }
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try directory.setResourceValues(values)
                historyEnabled = try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
            } catch {
                historyEnabled = false
            }
        }
        if role == .app {
            // The Connect account file (section 5.14) stays on this device, as its key does: a
            // backup restored on another iPhone must not bring an account without its key.
            var directory = dataDirectory.appending(path: "connect", directoryHint: .isDirectory)
            try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? directory.setResourceValues(values)
        }
        let config: [String: Any] = [
            "request_history_enabled": historyEnabled,
            "request_guard_storage_ready": historyEnabled,
            "request_history_required": role == .app,
            "data_dir": dataDirectory.path(percentEncoded: false),
            "device_name": deviceName,
            "role": role.rawValue,
        ]
        let data = try JSONSerialization.data(withJSONObject: config)
        let text = String(decoding: data, as: UTF8.self)
        let pointer = text.withCString { config in
            if let keyStore {
                return apassy_core_new_with_history_key_provider(
                    config, Self.historyKeyProvider, Unmanaged.passUnretained(keyStore).toOpaque())
            }
            return apassy_core_new(config)
        }
        guard let core = pointer else {
            throw VaultError(.internal, "The vault core did not start.")
        }
        if let accountKeys {
            _ = apassy_core_set_account_key_store(
                core, Self.accountKeyRead, Self.accountKeyWrite, Self.accountKeyDelete,
                Unmanaged.passUnretained(accountKeys).toOpaque())
        }
        self.core = CorePointer(raw: core)
    }

    /// The service of one vault over the core of `owner`.
    private init(_ owner: CoreVaultService, vaultID: String) {
        role = owner.role
        self.vaultID = vaultID
        self.owner = owner
        cloudSession = owner.cloudSession
        cloud = owner.cloud
        core = owner.core
        historyKeyStore = owner.historyKeyStore
        accountKeyStore = owner.accountKeyStore
        queue = owner.queue
    }

    deinit {
        guard owner == nil else { return }
        withExtendedLifetime((historyKeyStore, accountKeyStore)) {
            apassy_core_free(core.raw)
        }
    }

    // MARK: - The wire

    struct Empty: Decodable {}

    /// One call: `op` with `params`, decoded as `R` (`CoreWire`).
    func call<R: Decodable & Sendable>(
        _ op: String, _ params: [String: Any] = [:], as: R.Type = R.self
    ) async throws -> R {
        try await CoreWire.call(core, on: queue, in: vaultID, op, params)
    }

    func call(_ op: String, _ params: [String: Any] = [:]) async throws {
        _ = try await call(op, params, as: Empty.self)
    }

    private static func json<T: Encodable>(_ value: T) throws -> Any {
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(value))
    }

    // MARK: - 5.1

    public func info() async throws -> CoreInfo { try await call("info") }

    public func select(vaultID: String) async throws {
        cloudSession.invalidate()
        try await call("select", ["vault_id": vaultID])
    }

    public func unlock(passphrase: String, keep: Bool) async throws {
        try await call("unlock", ["passphrase": passphrase, "keep": keep])
    }

    public func lock() async throws {
        cloudSession.invalidate()
        try await call("lock")
    }

    public func suspend() async throws {
        cloudSession.invalidate()
        try await call("suspend")
    }

    // MARK: - Several open vaults

    public func openVaults() async throws -> OpenVaults { try await call("multi_vault_status") }

    public func openAdditionalVault(id: String, passphrase: String) async throws {
        try await call("multi_vault_unlock", ["vault_id": id, "passphrase": passphrase])
    }

    public func activateVault(id: String) async throws {
        // A transfer to iCloud Drive belongs to the vault that is active now.
        cloudSession.invalidate()
        try await call("multi_vault_activate", ["vault_id": id])
    }

    public func closeAdditionalVaults(id: String?) async throws {
        // With an ID the active vault may be another one, and its transfer goes on.
        let closesActive = if let id { try await info().selected == id } else { true }
        if closesActive { cloudSession.invalidate() }
        try await call("multi_vault_lock", ["vault_id": id.map { $0 as Any } ?? NSNull()])
    }

    public func syncOpenVault(id: String) async throws -> OpenVaultSync {
        try requireApp()
        return try await call("multi_vault_sync", ["vault_id": id])
    }

    public func bound(to vaultID: String) -> any VaultService {
        CoreVaultService(owner ?? self, vaultID: vaultID)
    }

    /// `info` for a call on the active vault. The service of another vault is refused.
    private func activeInfo() async throws -> CoreInfo {
        let current = try await info()
        if let vaultID, current.selected != vaultID {
            throw VaultError(.wrongVault, "Another vault is active now. Try again.")
        }
        return current
    }

    private struct Resumed: Decodable, Sendable { var unlocked: Bool }

    public func resume() async throws -> Bool { try await call("resume", as: Resumed.self).unlocked }

    private struct Checked: Decodable, Sendable { var ok: Bool }

    public func checkPassphrase(_ passphrase: String) async throws -> Bool {
        try await call("check_passphrase", ["passphrase": passphrase], as: Checked.self).ok
    }

    private struct VaultAnswer: Decodable, Sendable { var vault: VaultEntry }

    public func createLocalVault(name: String, passphrase: String) async throws -> VaultEntry {
        // A creation that fails changes nothing, so a transfer that runs goes on.
        let vault = try await call(
            "create_local_vault", ["name": name, "passphrase": passphrase], as: VaultAnswer.self).vault
        cloudSession.invalidate()
        return vault
    }

    private struct Removed: Decodable, Sendable {
        var leftRelay: Bool
        enum CodingKeys: String, CodingKey { case leftRelay = "left_relay" }
    }

    public func removeVault(id: String, force: Bool) async throws -> Bool {
        cloudSession.invalidate()
        let left = try await call("remove_vault", ["vault_id": id, "force": force], as: Removed.self).leftRelay
        await cloud.remove(id)
        return left
    }

    public func deleteOnlyCopy(id: String) async throws {
        cloudSession.invalidate()
        _ = try await call("remove_vault", ["vault_id": id, "delete_only_copy": true], as: Removed.self)
        await cloud.remove(id)
    }

    private func requireApp() throws {
        guard role == .app else { throw VaultError(.notAllowed, "AutoFill cannot sync an iCloud vault.") }
    }

    /// Calls of the app only: the import, the export, and the removal of a passkey.
    private func requireAppOwner() throws {
        guard role == .app else { throw VaultError(.notAllowed, "Open Apassy to do this.") }
    }

    public func openICloudVault(url: URL, name: String, passphrase: String) async throws -> VaultEntry {
        try requireApp()
        cloudSession.invalidate()
        let epoch = cloudSession.capture()
        let previous = try await info().selected
        return try await cloud.importVault(url: url, name: name, passphrase: passphrase, epoch: epoch,
            importer: { [self] input, name, passphrase in
                try await call("icloud_import", ["input_path": input.path, "name": name,
                    "passphrase": passphrase], as: VaultAnswer.self).vault
            }, rollback: { [self] id in
                _ = try? await call("remove_vault", ["vault_id": id, "force": true], as: Removed.self)
                // Do not restore selection after a newer lock/select/suspend action.
                if let previous, (try? cloudSession.check(epoch)) != nil {
                    try? await call("select", ["vault_id": previous])
                }
            })
    }

    public func reconnectICloudVault(url: URL, vaultID: String) async throws {
        try requireApp()
        let epoch = cloudSession.capture()
        let current = try await info()
        guard current.selected == vaultID, current.selectedVault?.isICloud == true else {
            throw VaultError(.invalidInput, "Select the iCloud vault first.")
        }
        guard current.unlocked else { throw VaultError(.locked, "Unlock the vault before you connect its iCloud file.") }
        try cloudSession.check(epoch)
        try await cloud.reconnect(url: url, id: vaultID, epoch: epoch, prepare: prepareICloud)
    }

    public func hasUnfinishedICloudSave(vaultID: String) async -> Bool {
        role == .app ? await cloud.hasDestination(vaultID) : false
    }

    private struct Published: Decodable, Sendable { var status: SyncStatus }

    public func saveToICloudDrive(vaultID: String, folder: URL?, passphrase: String) async throws -> SyncStatus {
        try requireApp()
        let epoch = cloudSession.capture()
        let current = try await info()
        guard let vault = current.selectedVault, vault.id == vaultID, vault.isOnlyCopy else {
            throw VaultError(.invalidInput, "Select a vault that is only on this iPhone.")
        }
        guard current.unlocked else { throw VaultError(.locked, "Unlock the vault before you save it to iCloud Drive.") }
        return try await cloud.publishNew(
            id: vaultID, name: vault.name, folder: folder, epoch: epoch,
            prepare: { [self] output in
                try await call("icloud_publish_prepare",
                               ["vault_id": vaultID, "output_path": output.path, "passphrase": passphrase])
            },
            attach: { [self] input, output in
                try await call("icloud_publish_attach",
                               ["vault_id": vaultID, "input_path": input.path, "output_path": output.path])
            },
            complete: { [self] token in
                try await call("icloud_publish_complete", ["vault_id": vaultID, "token": token],
                               as: Published.self).status
            })
    }

    private func prepareICloud(id: String, input: URL, output: URL, passphrase: String?) async throws -> ICloudPrepared {
        var params: [String: Any] = ["vault_id": id, "input_path": input.path, "output_path": output.path]
        if let passphrase { params["passphrase"] = passphrase }
        return try await call("icloud_sync_prepare", params)
    }

    private func completeICloud(id: String, token: String) async throws -> SyncStatus {
        try await call("icloud_sync_complete", ["vault_id": id, "token": token], as: StatusAnswer.self).status
    }

    // MARK: - 5.2

    public func joinStart(link: String, deviceName: String, answerKey: Data?) async throws -> JoinInfo {
        var params = ["link": link, "device_name": deviceName]
        if let answerKey { params["answer_key"] = Base64URL.encode(answerKey) }
        return try await call("join_start", params)
    }

    public func joinPoll() async throws -> JoinInfo { try await call("join_poll") }

    public func joinCancel() async throws { try await call("join_cancel") }

    public func joinFinish(passphrase: String) async throws -> VaultEntry {
        cloudSession.invalidate()
        return try await call("join_finish", ["passphrase": passphrase], as: VaultAnswer.self).vault
    }

    // MARK: - 5.3

    private struct Items: Decodable, Sendable { var items: [ItemRow] }

    public func items(archived: ArchiveFilter) async throws -> [ItemRow] {
        try await call("items", ["archived": archived.rawValue], as: Items.self).items
    }

    public func item(id: UInt64) async throws -> ItemDetail { try await call("item", ["id": id]) }

    private struct Revealed: Decodable, Sendable { var value: String }

    public func reveal(id: UInt64, field: String) async throws -> String {
        try await call("reveal", ["id": id, "field": field], as: Revealed.self).value
    }

    public func totp(id: UInt64, field: String) async throws -> TotpCode {
        try await call("totp", ["id": id, "field": field])
    }

    private struct Events: Decodable, Sendable { var events: [ItemEvent] }

    public func history(id: UInt64) async throws -> [ItemEvent] {
        try await call("history", ["id": id], as: Events.self).events
    }

    public func save(id: UInt64?, revision: UInt64?, draft: ItemDraft) async throws -> SavedItem {
        try await call(
            "save",
            [
                "id": id.map { $0 as Any } ?? NSNull(),
                "revision": revision.map { $0 as Any } ?? NSNull(),
                "item": try Self.json(draft),
            ])
    }

    public func archive(id: UInt64, archived: Bool) async throws {
        try await call("archive", ["id": id, "archived": archived])
    }

    public func delete(id: UInt64, revision: UInt64) async throws {
        try await call("delete", ["id": id, "revision": revision])
    }

    // MARK: - 5.4

    public func generate(_ options: GeneratorOptions) async throws -> GeneratedPassword {
        guard var params = try Self.json(options) as? [String: Any] else {
            throw VaultError(.internal, "The generator options are not valid.")
        }
        params["op"] = nil
        return try await call("generate", params)
    }

    public func strength(_ value: String) async throws -> Strength { try await call("strength", ["value": value]) }

    public func watchtower() async throws -> WatchtowerReport { try await call("watchtower") }

    // MARK: - 5.5

    private struct StatusAnswer: Decodable, Sendable { var status: SyncStatus }

    public func sync() async throws -> SyncStatus {
        try requireApp()
        let epoch = cloudSession.capture()
        let current = try await activeInfo()
        try cloudSession.check(epoch)
        if let vault = current.selectedVault, vault.isICloud {
            guard current.unlocked else { throw VaultError(.locked, "The vault is locked.") }
            return try await cloud.sync(id: vault.id, passphrase: nil, epoch: epoch,
                prepare: prepareICloud, complete: completeICloud).status
        }
        return try await call("sync", as: StatusAnswer.self).status
    }

    public func syncStatus() async throws -> SyncStatus {
        let current = try await activeInfo()
        if let vault = current.selectedVault, vault.isICloud {
            if role == .autofill {
                return SyncStatus(enabled: false, state: .off, message: "", version: 0,
                    lastSyncAt: nil, pushed: false, merged: nil)
            }
            return await cloud.status(vault.id)
        }
        return try await call("sync_status", as: StatusAnswer.self).status
    }

    private struct Waited: Decodable, Sendable { var changed: Bool }

    public func syncWait(timeout: Int) async throws -> Bool {
        try requireApp()
        let epoch = cloudSession.capture()
        let current = try await activeInfo()
        try cloudSession.check(epoch)
        if let vault = current.selectedVault, vault.isICloud {
            guard current.unlocked else { throw VaultError(.locked, "The vault is locked.") }
            return try await cloud.wait(id: vault.id, timeout: timeout, epoch: epoch)
        }
        return try await call("sync_wait", ["timeout": timeout], as: Waited.self).changed
    }

    public func takeNewPassphrase(_ passphrase: String) async throws -> PassphraseChange {
        try requireApp()
        let epoch = cloudSession.capture()
        let current = try await activeInfo()
        try cloudSession.check(epoch)
        if let vault = current.selectedVault, vault.isICloud {
            guard current.unlocked else { throw VaultError(.locked, "The vault is locked.") }
            return try await cloud.sync(id: vault.id, passphrase: passphrase, epoch: epoch,
                prepare: prepareICloud, complete: completeICloud)
        }
        return try await call("take_new_passphrase", ["passphrase": passphrase])
    }

    public func useRelayCopy() async throws -> SyncStatus {
        guard try await activeInfo().selectedVault?.isICloud != true else {
            throw VaultError(.notAllowed, "This vault uses iCloud Drive.")
        }
        return try await call("use_relay_copy", as: StatusAnswer.self).status
    }

    private struct Devices: Decodable, Sendable { var devices: [RelayDevice] }

    public func devices() async throws -> [RelayDevice] {
        guard try await activeInfo().selectedVault?.isICloud != true else { return [] }
        return try await call("devices", as: Devices.self).devices
    }

    // MARK: - 5.7

    public func autofillList(domains: [String]) async throws -> AutofillList {
        try await call("autofill_list", ["domains": domains])
    }

    public func autofillCredential(id: UInt64) async throws -> FillCredential {
        try await call("autofill_credential", ["id": id])
    }

    public func credentialIdentities() async throws -> [CredentialIdentity] {
        try await identitySet().passwords
    }

    public func identitySet() async throws -> IdentitySet {
        try await call("credential_identities")
    }

    // MARK: - Passkeys

    private struct Passkeys: Decodable, Sendable { var passkeys: [PasskeyCandidate] }

    public func passkeys(rpID: String, allowed: [Data]) async throws -> [PasskeyCandidate] {
        try await call(
            "passkey_list", ["rp_id": rpID, "allowed": allowed.map { $0.base64EncodedString() }], as: Passkeys.self
        ).passkeys
    }

    public func passkeyAssert(_ request: PasskeyAssertionRequest) async throws -> PasskeyAssertion {
        var params: [String: Any] = [
            "id": request.id, "rp_id": request.rpID,
            "credential_id": request.credentialID.base64EncodedString(),
            "client_data_hash": request.clientDataHash.base64EncodedString(),
        ]
        if let prf = request.prf {
            var input: [String: Any] = ["first": prf.first.base64EncodedString(), "hashed": prf.hashed]
            if let second = prf.second { input["second"] = second.base64EncodedString() }
            params["prf"] = input
        }
        switch request.largeBlob {
        case .read: params["large_blob"] = ["read": true]
        case .write(let blob): params["large_blob"] = ["write": blob.base64EncodedString()]
        case nil: break
        }
        return try await call("passkey_assert", params)
    }

    public func passkeyRegister(_ request: PasskeyRegistration) async throws -> PasskeyCreated {
        var params: [String: Any] = [
            "rp_id": request.rpID, "user_name": request.userName, "user_display_name": request.userDisplayName,
            "user_handle": request.userHandle.base64EncodedString(),
            "client_data_hash": request.clientDataHash.base64EncodedString(), "algorithms": request.algorithms,
            "excluded": request.excluded.map { $0.base64EncodedString() }, "title": request.title,
        ]
        if let attach = request.attach {
            params["attach_id"] = attach.id
            params["attach_revision"] = attach.revision
        }
        return try await call("passkey_register", params)
    }

    public func passkeyImport(_ accounts: [PasskeyImportAccount]) async throws -> PasskeyImportResult {
        try requireAppOwner()
        let wire: [[String: Any]] = accounts.map { account in
            var entry: [String: Any] = [
                "rp_id": account.rpID, "credential_id": account.credentialID.base64EncodedString(),
                "user_handle": account.userHandle.base64EncodedString(), "user_name": account.userName,
                "user_display_name": account.userDisplayName, "key": account.key.base64EncodedString(),
                "title": account.title,
            ]
            if let prf = account.prf {
                entry["prf"] = [
                    "with_uv": prf.withUV.base64EncodedString(), "without_uv": prf.withoutUV.base64EncodedString(),
                ]
            }
            if let blob = account.largeBlob {
                let largeBlob: [String: Any] = [
                    "data": blob.data.base64EncodedString(), "uncompressed_size": blob.uncompressedSize,
                ]
                entry["large_blob"] = largeBlob
            }
            if let attachID = account.attachID { entry["attach_id"] = attachID }
            return entry
        }
        return try await call("passkey_import", ["accounts": wire])
    }

    public func passkeyRemove(id: UInt64, revision: UInt64) async throws {
        try requireAppOwner()
        try await call("passkey_remove", ["id": id, "revision": revision])
    }

    public func credentialExport() async throws -> CredentialExport {
        try requireAppOwner()
        return try await call("credential_export")
    }

    // MARK: - Duplicates

    private struct Duplicates: Decodable, Sendable { var groups: [DuplicateGroup] }

    public func duplicates() async throws -> [DuplicateGroup] {
        try requireAppOwner()
        return try await call("duplicates", as: Duplicates.self).groups
    }

    public func mergeDuplicates(keep: UInt64, keepRevision: UInt64, others: [DuplicateMergeOther]) async throws
        -> DuplicateMergeResult
    {
        try requireAppOwner()
        let wire: [[String: Any]] = others.map { ["id": $0.id, "revision": $0.revision] }
        return try await call("duplicates_merge", ["keep": keep, "keep_revision": keepRevision, "others": wire])
    }
}
#endif
