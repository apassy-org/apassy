import ApassyCoreFFI
import ApassyVaultKit
import Foundation
import Synchronization

/// `WatchService` over the Rust core with the role `watch` (ADR 0039, contract ios-core-v1
/// section 5.13). Every call name and parameter of the watch is in this file.
///
/// On watchOS the relay HTTP of the core goes through URLSession (`URLSessionCoreTransport`),
/// installed before the core starts. The access-request calls take the same parameters as on the
/// iPhone (`CoreVaultService+Questions.swift`).
public final class WatchCoreService: WatchService, @unchecked Sendable {
    private enum Op {
        static let status = "watch_status"
        static let connectStart = "watch_connect_start"
        static let connectPoll = "watch_connect_poll"
        static let connectCancel = "watch_connect_cancel"
        static let forget = "watch_forget"
        static let select = "select"
        static let unlock = "unlock"
        static let lock = "lock"
        static let suspend = "suspend"
        static let list = "access_requests_list"
        static let prepare = "access_request_prepare"
        static let answer = "access_request_answer"
        static let cancelPrepared = "access_request_cancel_prepared"
        static let wait = "questions_wait"
        static let pushTokenSet = "push_token_set"
        static let pushTokenClear = "push_token_clear"
        static let pushSummaryKeys = "push_summary_keys"
        static let runsList = "watch_runs_list"
        static let runOpen = "watch_run_open"
        static let runPrepare = "watch_run_prepare"
        static let runAnswer = "watch_run_answer"
        static let runCancelPrepared = "watch_run_cancel_prepared"
    }

    private struct Empty: Decodable, Sendable {}
    private struct Waited: Decodable, Sendable { var changed: Bool }

    private let core: CorePointer
    // Owns the callback's unretained context until core_free has returned.
    private let historyKeyStore: KeychainHistoryKeyStore
    /// The private `request-history/` folder is made, is no symlink, and is out of backups: the
    /// core may keep its access and run guards (`request_guard_storage_ready`).
    let guardStorageReady: Bool
    /// `networkProblem`: the line of the transport after the last `connectStart` that could not
    /// reach the relay.
    private let lastProblem = Mutex<String?>(nil)
    private let queue = DispatchQueue(label: "com.wydrox.apassy.watch-core", qos: .userInitiated, attributes: .concurrent)

    /// - Parameters:
    ///   - dataDirectory: the data folder of the watch app (its replica vault and state).
    ///   - deviceName: the name of the watch, when a link names none.
    ///   - historyKeyStore: the keys of the access and run guards; a fake-backed store in tests.
    public init(dataDirectory: URL, deviceName: String,
                historyKeyStore: KeychainHistoryKeyStore = .forThisWatch()) throws {
        #if os(watchOS)
            URLSessionCoreTransport.install()
        #endif
        self.historyKeyStore = historyKeyStore
        // As CoreVaultService (contract section 12): the guards may be kept only in a private
        // local folder out of backups. Without it every answer fails with
        // `history_storage_unavailable`, and nothing is sent.
        let ready = Self.prepareGuardStorage(in: dataDirectory)
        self.guardStorageReady = ready
        let config: [String: Any] = [
            "data_dir": dataDirectory.path(percentEncoded: false),
            "role": "watch",
            "request_guard_storage_ready": ready,
            // The access history of section 5.13, under the same keys.
            "request_history_enabled": ready,
            "device_name": deviceName,
        ]
        let text = String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self)
        let pointer = text.withCString { config in
            apassy_core_new_with_history_key_provider(
                config, CoreWire.historyKeyProvider, Unmanaged.passUnretained(historyKeyStore).toOpaque())
        }
        guard let core = pointer else {
            throw VaultError(.internal, "The vault core did not start.")
        }
        self.core = CorePointer(raw: core)
    }

    deinit {
        withExtendedLifetime(historyKeyStore) {
            apassy_core_free(core.raw)
        }
    }

    /// Makes `request-history/` (mode 0700) and checks that it is a real folder out of backups.
    private static func prepareGuardStorage(in dataDirectory: URL) -> Bool {
        do {
            var directory = dataDirectory.appending(path: "request-history", directoryHint: .isDirectory)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let resource = try directory.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
            guard resource.isSymbolicLink != true, resource.isDirectory == true else { return false }
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
            return try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
        } catch {
            return false
        }
    }

    private func call<R: Decodable & Sendable>(_ op: String, _ params: [String: Any] = [:], as: R.Type = R.self)
        async throws -> R
    {
        try await CoreWire.call(core, on: queue, op, params)
    }

    private func call(_ op: String, _ params: [String: Any] = [:]) async throws {
        _ = try await call(op, params, as: Empty.self)
    }

    // MARK: - The watch

    public func status(answerKey: Data?) async throws -> WatchStatus {
        var params: [String: Any] = [:]
        if let answerKey { params["answer_key"] = Base64URL.encode(answerKey) }
        return try await call(Op.status, params)
    }

    public func connectStart(link: String, name: String, answerKey: Data, passphrase: String) async throws
        -> WatchConnectInfo
    {
        let mark = URLSessionCoreTransport.shared.sendCount()
        do {
            return try await call(
                Op.connectStart,
                ["link": link, "name": name, "answer_key": Base64URL.encode(answerKey), "passphrase": passphrase])
        } catch let error as VaultError where [.relayUnreachable, .rateLimited, .busy].contains(error.code) {
            let line = URLSessionCoreTransport.shared.problem(since: mark)
            lastProblem.withLock { $0 = [error.code.rawValue, line].compactMap(\.self).joined(separator: ": ") }
            throw error
        }
    }

    public func networkProblem() async -> String? { lastProblem.withLock { $0 } }

    public func connectPoll() async throws -> WatchConnectInfo { try await call(Op.connectPoll) }

    public func connectCancel() async throws { try await call(Op.connectCancel) }

    /// The core deletes the replica, its guards and its history; then the keys of those guards go.
    public func forget() async throws {
        try await call(Op.forget)
        historyKeyStore.deleteAll()
    }

    // MARK: - The replica vault

    public func select(vaultID: String) async throws { try await call(Op.select, ["vault_id": vaultID]) }

    public func unlock(passphrase: String) async throws {
        try await call(Op.unlock, ["passphrase": passphrase, "keep": false])
    }

    public func lock() async throws { try await call(Op.lock) }

    public func suspend() async throws { try await call(Op.suspend) }

    // MARK: - Access requests (as CoreVaultService+Questions)

    public func accessRequestsList() async throws -> AccessRequestsSnapshot { try await call(Op.list) }

    public func accessRequestPrepare(_ request: RelayAccessRequest, choice: AccessChoice) async throws
        -> PreparedAccessAnswer
    {
        try await call(
            Op.prepare,
            ["vault_id": request.vault_id, "qid": request.card.qid, "digest": request.digest, "kind": choice.rawValue])
    }

    public func accessRequestAnswer(
        _ request: RelayAccessRequest, choice: AccessChoice, prepared: PreparedAccessAnswer, signature: Data?
    ) async throws -> SentAccessAnswer {
        var input: [String: Any] = [
            "vault_id": request.vault_id, "qid": request.card.qid, "digest": request.digest,
            "kind": choice.rawValue, "time": prepared.time,
        ]
        if let signature { input["signature"] = Base64URL.encode(signature) }
        return try await call(Op.answer, input)
    }

    public func accessRequestCancelPrepared() async { try? await call(Op.cancelPrepared) }

    public func wait(timeout: Int) async throws -> Bool {
        try await call(Op.wait, ["timeout": min(max(timeout, 1), 25)], as: Waited.self).changed
    }

    // MARK: - Run questions (section 5.13, "Run questions on the watch", ADR 0051)

    public func watchRunsList() async throws -> WatchRunsSnapshot { try await call(Op.runsList) }

    public func watchRunOpen(vaultID: String, qid: String) async throws -> WatchOpenedRun {
        try await call(Op.runOpen, ["vault_id": vaultID, "qid": qid])
    }

    public func watchRunPrepare(_ run: WatchRun, policyHash: String, kind: WatchRunAnswer) async throws
        -> WatchRunPrepared
    {
        guard let digest = run.digest else { throw VaultError(.runUnavailable, WatchRunText.changed) }
        return try await call(
            Op.runPrepare,
            ["vault_id": run.vaultID, "qid": run.qid, "digest": digest, "policy_hash": policyHash, "kind": kind.rawValue])
    }

    public func watchRunAnswer(_ run: WatchRun, kind: WatchRunAnswer, prepared: WatchRunPrepared, signature: Data?)
        async throws -> WatchRunSent
    {
        // The digest and the policy hash of the preparation: an answer that does not match it ends it.
        var input: [String: Any] = [
            "vault_id": run.vaultID, "qid": run.qid, "digest": prepared.digest, "policy_hash": prepared.policyHash,
            "kind": kind.rawValue, "time": prepared.time,
        ]
        if let signature { input["signature"] = Base64URL.encode(signature) }
        return try await call(Op.runAnswer, input)
    }

    public func watchRunCancelPrepared() async { try? await call(Op.runCancelPrepared) }

    // MARK: Notifications on this watch (push-gateway-v1 section 11)

    public func pushTokenSet(token: Data, environment: PushEnvironment) async throws {
        let hex = token.map { String(format: "%02x", $0) }.joined()
        try await call(Op.pushTokenSet, ["token": hex, "environment": environment.rawValue])
    }

    public func pushTokenClear() async throws { try await call(Op.pushTokenClear) }

    public func pushSummaryKeys() async throws -> [PushSummaryKey] {
        try await call(Op.pushSummaryKeys, as: PushSummaryKeys.self).keys
    }
}
