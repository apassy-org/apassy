import Foundation
import Testing
@testable import ApassyVaultKit

/// The account side of `ConnectVaultModel`. Synthetic values only.
private actor FakeAccount: ConnectVaultOpening {
    static let passphrase = "synthetic-passphrase"
    var list: ConnectVaultList
    var downloadError: VaultError?
    var openError: VaultError?
    var holdsDownload = false
    var holdsOpen = false
    private(set) var calls: [String] = []
    private var held: CheckedContinuation<Void, Never>?

    init(_ list: ConnectVaultList) { self.list = list }

    func fail(download: VaultError? = nil, open: VaultError? = nil) {
        downloadError = download
        openError = open
    }
    func hold(download: Bool = false, open: Bool = false) {
        holdsDownload = download
        holdsOpen = open
    }
    var isHeld: Bool { held != nil }
    func release() {
        held?.resume()
        held = nil
    }
    private func wait() async { await withCheckedContinuation { held = $0 } }

    func connectVaults() -> ConnectVaultList {
        calls.append("list")
        return list
    }
    func connectVaultDownload(teamID: String) async throws {
        calls.append("download \(teamID)")
        if holdsDownload { await wait() }
        if let downloadError { throw downloadError }
    }
    func connectVaultOpen(teamID: String, passphrase: String) async throws -> OpenedConnectVault {
        calls.append("open \(teamID)")
        if holdsOpen { await wait() }
        if let openError { throw openError }
        guard passphrase == Self.passphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase is not right.")
        }
        return OpenedConnectVault(vault: ConnectVaultModelTests.entry, unlocked: true)
    }
    func connectVaultCancel() { calls.append("cancel") }
    func lock() { calls.append("lock") }
    func removeVault(id: String, force: Bool) -> Bool {
        calls.append("remove \(id)")
        return true
    }
}

@MainActor private final class Outcome {
    var kept: [String] = []
    var finished: [String] = []
    var cancels = 0
}

@MainActor @Suite(.timeLimit(.minutes(1))) struct ConnectVaultModelTests {
    nonisolated static let entry = VaultEntry(
        id: "vault-1", name: "Personal", relayURL: "https://connect.example.test", teamID: nil, deviceID: nil,
        addedAt: 1, syncSource: "connect")
    private static let ready = ConnectVault(teamID: "team-1", vaultID: "vault-1", name: "Personal", state: .ready)
    private static let waiting = ConnectVault(teamID: "team-2", vaultID: "vault-2", name: "Work", state: .waiting)
    private static let all = ConnectVaultList(signedIn: true, vaults: [ready, waiting])

    private func makeModel(_ account: FakeAccount, _ outcome: Outcome, biometry: Biometry = .faceID) -> ConnectVaultModel {
        ConnectVaultModel(
            service: account, biometry: biometry, keepPassphrase: { _, id in outcome.kept.append(id) },
            onFinished: { outcome.finished.append($0.id) }, onCancel: { outcome.cancels += 1 })
    }

    private func untilHeld(_ account: FakeAccount) async {
        while await !account.isHeld { await Task.yield() }
    }

    @Test func theAnswersOfTheCoreDecode() throws {
        let list = try JSONDecoder().decode(
            ConnectVaultList.self,
            from: Data(
                """
                {"signed_in":true,"vaults":[{"team_id":"t","vault_id":"v","name":"Personal","state":"ready"},
                {"team_id":"u","vault_id":"w","name":"Work","state":"a_later_state"}]}
                """.utf8))
        #expect(list.signedIn && list.vaults.map(\.state) == [.ready, .unknown])
        let opened = try JSONDecoder().decode(
            OpenedConnectVault.self,
            from: Data(
                """
                {"unlocked":true,"vault":{"id":"v","name":"Personal","relay_url":"https://connect.example.test",
                "team_id":null,"device_id":null,"added_at":1,"sync_source":"connect"}}
                """.utf8))
        #expect(opened.unlocked && opened.vault.isConnect)
    }

    @Test func aVaultOpensAndFaceIDKeepsItsPassphrase() async {
        let account = FakeAccount(Self.all), outcome = Outcome()
        let model = makeModel(account, outcome)
        await model.load()
        #expect(model.step == .choose([Self.ready, Self.waiting]))
        await model.choose(Self.waiting)
        #expect(model.step == .choose([Self.ready, Self.waiting]))
        await model.choose(Self.ready)
        #expect(model.step == .passphrase(Self.ready))
        await model.open(passphrase: FakeAccount.passphrase)
        #expect(model.step == .faceID(Self.entry))
        #expect(outcome.kept.isEmpty)
        model.turnOnFaceID()
        #expect(outcome.kept == ["vault-1"])
        model.complete()
        model.complete()
        #expect(outcome.finished == ["vault-1"])
        #expect(await account.calls == ["list", "download team-1", "open team-1"])
    }

    @Test func noAccountIsSaid() async {
        let account = FakeAccount(ConnectVaultList(signedIn: false, vaults: []))
        let model = makeModel(account, Outcome())
        await model.load()
        #expect(model.step == .notSignedIn)
    }

    @Test func aWrongPassphraseKeepsTheCopy() async {
        let account = FakeAccount(Self.all)
        let model = makeModel(account, Outcome(), biometry: .none)
        await model.load()
        await model.choose(Self.ready)
        await model.open(passphrase: "wrong")
        #expect(model.step == .passphrase(Self.ready))
        #expect(model.message == "The passphrase is not right.")
        await model.open(passphrase: FakeAccount.passphrase)
        #expect(model.step == .done(Self.entry))
        #expect(await account.calls.filter { $0.hasPrefix("download") }.count == 1)
    }

    @Test func aRefusedStepGoesBackToTheListWithItsReason() async {
        let account = FakeAccount(Self.all)
        let model = makeModel(account, Outcome())
        await model.load()
        await account.fail(download: VaultError(.waitsForDevice, "Open it on your Mac."))
        await model.choose(Self.ready)
        #expect(model.step == .choose([Self.ready, Self.waiting]) && model.message == "Open it on your Mac.")
        await account.fail(open: VaultError(.exists, "It is here already."))
        await model.choose(Self.ready)
        await model.open(passphrase: FakeAccount.passphrase)
        #expect(model.step == .choose([Self.ready, Self.waiting]) && model.message == "It is here already.")
    }

    @Test func aLateDownloadShowsNothing() async {
        let account = FakeAccount(Self.all)
        let model = makeModel(account, Outcome())
        await model.load()
        await account.hold(download: true)
        let download = Task { await model.choose(Self.ready) }
        await untilHeld(account)
        model.chooseAnother()
        await account.release()
        await download.value
        #expect(model.step == .choose([Self.ready, Self.waiting]))
    }

    @Test func aCancelTakesBackAVaultThatOpenedMeanwhile() async {
        let account = FakeAccount(Self.all), outcome = Outcome()
        let model = makeModel(account, outcome)
        await model.load()
        await model.choose(Self.ready)
        await account.hold(open: true)
        let open = Task { await model.open(passphrase: FakeAccount.passphrase) }
        await untilHeld(account)
        let cancel = Task { await model.cancel() }
        while model.step != .cancelled { await Task.yield() }
        await account.release()
        await open.value
        await cancel.value
        #expect(model.step == .cancelled)
        #expect(outcome.cancels == 1 && outcome.finished.isEmpty && outcome.kept.isEmpty)
        let calls = await account.calls
        #expect(calls.contains("lock") && calls.last == "remove vault-1")
    }

    @Test func leavingTheAppDropsTheCopyAndLoadsTheListAgain() async {
        let account = FakeAccount(Self.all)
        let model = makeModel(account, Outcome())
        await model.load()
        await model.choose(Self.ready)
        model.enterBackground()
        #expect(model.step == .loading)
        await model.enterForeground()
        #expect(model.step == .choose([Self.ready, Self.waiting]))
        #expect(await account.calls == ["list", "download team-1", "cancel", "list"])
    }

    @Test func aVaultThatOpensInTheBackgroundIsLocked() async {
        let account = FakeAccount(Self.all), outcome = Outcome()
        let model = makeModel(account, outcome)
        await model.load()
        await model.choose(Self.ready)
        await account.hold(open: true)
        let open = Task { await model.open(passphrase: FakeAccount.passphrase) }
        await untilHeld(account)
        model.enterBackground()
        await account.release()
        await open.value
        await model.enterForeground()
        #expect(model.step == .done(Self.entry))
        #expect(await account.calls.contains("lock"))
        #expect(outcome.kept.isEmpty)
    }
}
