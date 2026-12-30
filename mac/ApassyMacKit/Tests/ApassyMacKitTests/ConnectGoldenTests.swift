import Foundation
import Testing
@testable import ApassyMacKit

@Test func readsConnectAndSyncContractFixtures() throws {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        .appending(path: "docs/contracts/mac-core-v1/fixtures")
    let decoder = JSONDecoder()

    for file in ["connect.json", "sync-open.json"] {
        let data = try Data(contentsOf: path.appending(path: file))
        let cases = try #require(JSONSerialization.jsonObject(with: data) as? [String: [String: Any]])
        for (name, fixture) in cases {
            let request = try #require(fixture["request"] as? [String: Any])
            let op = try #require(request["op"] as? String)
            let response = try #require(fixture["response"] as? [String: Any])
            let bytes = try JSONSerialization.data(withJSONObject: response)
            if name.hasPrefix("error_") || name.hasPrefix("backup_error_") {
                let envelope = try decoder.decode(CoreEnvelope<EmptyResult>.self, from: bytes)
                let prefix = name.hasPrefix("error_") ? "error_" : "backup_error_"
                #expect(envelope.error?.code == String(name.dropFirst(prefix.count)))
                continue
            }
            switch op {
            case "account":
                let result = try decoder.decode(CoreEnvelope<AccountSnapshot>.self, from: bytes).result
                if name == "account_future_state" {
                    #expect(result?.state == "future_state")
                    #expect(result?.text == "A new account state.")
                }
            case "backups":
                try expectSameFields(decoder.decode(CoreEnvelope<BackupSnapshot>.self, from: bytes), response, name)
            case "backup_cancel":
                try expectSameFields(decoder.decode(CoreEnvelope<BackupCancelled>.self, from: bytes), response, name)
            case "sync_options":
                _ = try decoder.decode(CoreEnvelope<SyncOptions>.self, from: bytes)
            case "sync_flow":
                _ = try decoder.decode(CoreEnvelope<SyncFlow>.self, from: bytes)
            case "sync_choice":
                _ = try decoder.decode(CoreEnvelope<SyncChoice>.self, from: bytes)
            case "sync_conflicts":
                _ = try decoder.decode(CoreEnvelope<SyncConflicts>.self, from: bytes)
            case "open_status":
                _ = try decoder.decode(CoreEnvelope<OpenVaultStatus>.self, from: bytes)
            case "account_secret":
                // These fixtures contain placeholder bytes only. The app uses callSecret.
                #expect((response["result"] as? [String: String])?["code"] != nil)
            default:
                if (response["result"] as? [String: Any])?["attempt"] != nil {
                    _ = try decoder.decode(CoreEnvelope<AccountSyncAttempt>.self, from: bytes)
                } else {
                    _ = try decoder.decode(CoreEnvelope<EmptyResult>.self, from: bytes)
                }
            }
        }
    }
}

// MARK: Backups

/// JSON with sorted keys and without `null` fields, which Swift leaves out when it encodes `nil`.
private func canonical(_ object: Any) throws -> String {
    func clean(_ value: Any) -> Any {
        if let fields = value as? [String: Any] {
            return fields.filter { !($0.value is NSNull) }.mapValues(clean)
        }
        if let list = value as? [Any] { return list.map(clean) }
        return value
    }
    let data = try JSONSerialization.data(withJSONObject: clean(object), options: [.sortedKeys])
    return String(decoding: data, as: UTF8.self)
}

/// The Swift type keeps every field of the fixture: a new or renamed field of the core fails here.
private func expectSameFields(_ value: some Encodable, _ fixture: [String: Any], _ name: String) throws {
    let encoded = try canonical(JSONSerialization.jsonObject(with: JSONEncoder().encode(value)))
    let expected = try canonical(fixture)
    #expect(encoded == expected, "\(name)")
}

/// The app against the backup fixtures: each request must be the one of the fixture.
@MainActor
@Suite struct BackupGoldenTests {
    private let cases: [String: [String: Any]]
    private let transport = FakeTransport(state: .unlocked)
    private let core: MacCore

    init() throws {
        let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
            .appending(path: "docs/contracts/mac-core-v1/fixtures/connect.json")
        cases = try #require(
            JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]]
        )
        core = MacCore(transport: transport)
    }

    /// Answer the operation of the fixture `name` with its response.
    private func serve(_ name: String) async throws {
        let fixture = try #require(cases[name])
        let request = try #require(fixture["request"] as? [String: Any])
        let op = try #require(request["op"] as? String)
        let expected = try canonical(request)
        let response = try #require(fixture["response"])
        let reply = String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
        await transport.register(op: op) { _, data in
            let sent = try canonical(JSONSerialization.jsonObject(with: data))
            #expect(sent == expected, "\(name)")
            return reply
        }
    }

    private func snapshot(_ name: String) throws -> BackupSnapshot {
        let response = try #require(cases[name]?["response"])
        let data = try JSONSerialization.data(withJSONObject: response)
        return try #require(JSONDecoder().decode(CoreEnvelope<BackupSnapshot>.self, from: data).result)
    }

    private func event(_ json: String) throws -> CoreEvent {
        try JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8))
    }

    @Test func theSnapshotsHaveTheStatesOfTheContract() throws {
        #expect(try snapshot("backups_ready").state == "ready")
        #expect(try snapshot("backups_locked").state == "locked")
        #expect(try snapshot("backups_signed_out").state == "signed_out")

        let vaults = try #require(try snapshot("backups_vaults_done").load?.vaults)
        #expect(vaults.map(\.name) == ["Personal", "Work"])
        #expect(vaults.first?.newestAt == 1_764_875_000)
        // `FakeConnect` answers an operation with the fixture of its name: an account without backups.
        #expect(try snapshot("backups").load?.vaults?.isEmpty == true)
        #expect(try snapshot("backups_vaults_failed").load?.error?.code == "plan_required")

        let history = try #require(try snapshot("backups_versions_done").load?.history)
        #expect(history.versions.map(\.backupID) == ["bak_bbbbbbbbbb", "bak_aaaaaaaaaa"], "newest first")
        #expect(history.refused == 1)

        // A wrong passphrase keeps the copy; a damaged version ends the restore.
        let wrong = try #require(try snapshot("backups_restore_wrong_passphrase").restore)
        #expect(wrong.step == "passphrase" && wrong.error?.code == "wrong_passphrase")
        let damaged = try #require(try snapshot("backups_restore_failed").restore)
        #expect(damaged.step == "failed" && damaged.error?.code == "damaged")
    }

    @Test func theCancelSaysWhetherItCameTooLate() async throws {
        let request = BackupRequest(op: "backup_cancel", attempt: 3)
        try await serve("backup_cancel")
        let cancelled: BackupCancelled = try await core.backup(request)
        #expect(cancelled.restored == nil)
        try await serve("backup_cancel_too_late")
        let late: BackupCancelled = try await core.backup(request)
        #expect(late.restored?.name == "Personal (restored)")
    }

    @Test(arguments: ["locked", "signed_out", "busy", "not_found"])
    func aRefusedCallKeepsItsCode(_ code: String) async throws {
        let name = "backup_error_\(code)"
        let fixture = try #require(cases[name]?["request"] as? [String: Any])
        let request = BackupRequest(
            op: try #require(fixture["op"] as? String),
            vaultID: fixture["vault_id"] as? String,
            backupID: fixture["backup_id"] as? String,
            attempt: (fixture["attempt"] as? NSNumber)?.uint64Value
        )
        let passphrase = (fixture["passphrase"] as? String).map { VaultPassphrase($0) }
        try await serve(name)
        do {
            let _: EmptyResult = try await core.backup(request, passphrase: passphrase)
            Issue.record("The call did not fail.")
        } catch let error as AccountSyncError {
            #expect(error.code == code)
        }
    }

    /// The whole restore: the app reads `backups` again only after an event of its topics.
    @Test func theEventsLeadFromTheListToTheRestoredVault() async throws {
        let connect = try event(#"{"topics":["connect"]}"#)
        let settings = try event(#"{"topics":["settings"]}"#)
        let both = try event(#"{"topics":["settings","connect"]}"#)
        let model = BackupsModel(core: core)
        #expect(model.receive(connect) == nil, "Nothing is open yet.")

        try await serve("backup_vaults")
        try await serve("backups_vaults_working")
        await model.open()
        #expect(model.isLoading)
        try await serve("backups_vaults_done")
        #expect(model.receive(settings) == nil)
        await model.receive(connect)?.value
        #expect(!model.isLoading)
        let vault = try #require(model.vaults?.first)

        try await serve("backup_versions")
        try await serve("backups_versions_done")
        await model.show(vault)
        #expect(model.selection == "bak_bbbbbbbbbb")
        model.selection = "bak_aaaaaaaaaa"

        try await serve("backup_restore")
        try await serve("backups_restore_downloading")
        await model.download()
        #expect(model.step == .downloading)
        try await serve("backups_restore_passphrase")
        await model.receive(connect)?.value
        #expect(model.step == .passphrase)

        try await serve("backup_open")
        try await serve("backups_restore_opening")
        await model.submit(VaultPassphrase("synthetic fixture only"))
        #expect(model.step == .opening)
        try await serve("backups_restore_wrong_passphrase")
        await model.receive(connect)?.value
        #expect(model.step == .passphrase)
        #expect(model.failure?.code == "wrong_passphrase")

        try await serve("backups_restore_opening")
        await model.submit(VaultPassphrase("synthetic fixture only"))
        #expect(model.failure == nil)
        try await serve("backups_restore_done")
        // The new vault changes the vault list too, so both topics can come in one event.
        await model.receive(both)?.value
        #expect(model.step == .restored)
        #expect(model.restored?.name == "Personal (restored)")
    }
}
