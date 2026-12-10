import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

@Suite @MainActor
struct UpdatesTests {
    @Test(arguments: [
        (true, "swiftui" as String?, false),
        (true, "swiftui" as String?, true),
        (false, nil as String?, false),
        (false, "egui" as String?, false),
    ])
    func developmentAndTemporaryConfigurationsRefuseUpdates(
        debug: Bool, release: String?, explicitDirectory: Bool
    ) throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let env = explicitDirectory ? ["APASSY_DEBUG_DATA_DIR": root.path] : [:]
        let configuration = try CoreConfiguration.forApp(
            debug: debug, release: release, environment: env, temporaryRoot: root
        )
        let data = try JSONEncoder().encode(configuration)
        let fields = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(fields["updates"] as? Bool == false)
        #expect(fields["data_dir"] as? String != nil)
    }

    @Test func explicitDirectoryRefusesUpdates() throws {
        let data = try JSONEncoder().encode(CoreConfiguration.directory(URL(fileURLWithPath: "/private/tmp/apassy-test")))
        let fields = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(fields["updates"] as? Bool == false)
    }

    @Test func failedDownloadHasRetryAndRestartsDownload() async {
        let fake = FakeTransport(state: .locked)
        await fake.useUpdatesFixture(.error)
        let model = UpdatesModel(core: MacCore(transport: fake), quit: {})
        await model.load()
        #expect(model.status?.state == .error)
        #expect(model.status?.error == "Apassy could not download the update.")
        #expect(model.status?.retryDownload == true)
        await model.retry()
        #expect(model.status?.state == .downloading)
        #expect(model.status?.error == nil)
    }

    @Test func anUpdateRequestsQuitOnce() async throws {
        let fake = FakeTransport(state: .unlocked)
        await fake.useUpdatesFixture(.ready)
        var quit = 0
        let core = MacCore(transport: fake)
        let model = UpdatesModel(core: core, quit: { quit += 1 })
        await model.load()
        await model.restart()
        await model.load()
        await model.restart()
        #expect(quit == 1)
        #expect(model.status?.state == .restarting)
        let session = try await core.session()
        #expect(session.state == .locked)
    }

    @Test(arguments: [true, false])
    func aSheetBlocksManualRestartBeforePreparationOrCommit(openBeforePrepare: Bool) async throws {
        let fake = FakeTransport(state: .unlocked)
        await fake.useUpdatesFixture(.ready)
        let reason = "Close the open sheet first. Then restart."
        let block = RestartBlock(openBeforePrepare ? reason : nil)
        let steps = Mutex<[String]>([])
        await fake.registerCallGate(op: "updates_restart") { _, data in
            let request = try JSONDecoder().decode(UpdatesRequest.self, from: data)
            if let step = request.step { steps.withLock { $0.append(step) } }
            if request.step == "prepare" {
                await MainActor.run { block.reason = reason }
            }
            return nil
        }
        let core = MacCore(transport: fake)
        let model = UpdatesModel(core: core, quit: { Issue.record("Unexpected quit") }, restartBlock: { block.reason })
        await model.load()
        await model.restart()
        #expect(steps.withLock { $0 } == (openBeforePrepare ? [] : ["prepare", "cancel"]))
        #expect(model.failure == reason)
        #expect(model.status?.state == .ready)
        #expect(try await core.session().state == .unlocked)
    }

    @Test func unsavedChangesBlockManualRestart() async throws {
        let fake = FakeTransport(state: .unlocked)
        await fake.useUpdatesFixture(.ready)
        await fake.registerCallGate(op: "updates_restart") { _, _ in
            Issue.record("Unexpected restart request")
            return nil
        }
        let reason = "Save or close the open edit first. Then restart."
        let core = MacCore(transport: fake)
        let model = UpdatesModel(core: core, quit: { Issue.record("Unexpected quit") }, restartBlock: { reason })
        await model.load()
        await model.restart()
        #expect(model.failure == reason)
        #expect(try await core.session().state == .unlocked)
    }

    @Test func aTypedPassphraseIsNotAnEditAndBlocksOnlyWithItsOwnSentence() {
        #expect(RestartBlockers().reason == nil)
        #expect(RestartBlockers(passphrase: true).reason == "Clear the passphrase field first. Then restart.")
        #expect(RestartBlockers(edit: true, passphrase: true).reason == "Save or close the open edit first. Then restart.")
        #expect(RestartBlockers(sheet: true, request: true, edit: true, passphrase: true).reason
            == "Close the open sheet first. Then restart.")
        #expect(RestartBlockers(request: true, edit: true).reason == "Close the open request first. Then restart.")
    }

    @Test func aClosedSheetNoLongerKeepsItsEditFlag() {
        let main = EditedWindow(number: 1, visible: true)
        let closedSheet = EditedWindow(number: 2, visible: false)
        #expect(EditedWindow.kept([1, 2], windows: [main, closedSheet], appHidden: false) == [1])
        #expect(EditedWindow.kept([2], windows: [main, closedSheet], appHidden: false).isEmpty)
        #expect(EditedWindow.kept([2], windows: [main], appHidden: false).isEmpty, "A removed window has no flag.")
        // Hide Apassy and the Dock keep the typed text, so the flag stays.
        #expect(EditedWindow.kept([1, 2], windows: [main, closedSheet], appHidden: true) == [1, 2])
        let minimized = EditedWindow(number: 3, visible: false, minimized: true)
        #expect(EditedWindow.kept([3], windows: [minimized], appHidden: false) == [3])
    }

    @Test func aRestartRefusalClearsWhenItsBlockIsGone() async {
        let fake = FakeTransport(state: .locked)
        await fake.useUpdatesFixture(.ready)
        let block = RestartBlock("Close the open sheet first. Then restart.")
        var quits = 0
        let model = UpdatesModel(core: MacCore(transport: fake), quit: { quits += 1 }, restartBlock: { block.reason })
        await model.load()
        await model.restart()
        #expect(model.failure == "Close the open sheet first. Then restart.")
        model.refreshRestartBlock()
        #expect(model.failure == "Close the open sheet first. Then restart.", "The sheet is still open.")
        block.reason = nil
        model.refreshRestartBlock()
        #expect(model.failure == nil)
        #expect(quits == 0, "Clearing the sentence does not restart.")
        await model.restart()
        #expect(quits == 1)
    }

    @Test func aFailedCheckDoesNotHideTheReadyStageFromTheRestartPolicy() async {
        let fake = FakeTransport(state: .locked)
        await fake.useUpdatesFixture(.ready, failedCheck: true)
        var quits = 0
        let model = UpdatesModel(core: MacCore(transport: fake), quit: { quits += 1 })
        await model.load()
        #expect(model.status?.error == "The last check failed: No connection.")
        await model.considerAutomaticRestart(sampleBusy: { false }, holdInput: { _ in })
        #expect(quits == 1)
    }

    @MainActor private final class RestartBlock {
        var reason: String?
        init(_ reason: String?) { self.reason = reason }
    }

    @Test func secondBusySampleCancelsAutomaticRestart() async {
        let fake = FakeTransport(state: .locked)
        await fake.useUpdatesFixture(.ready)
        let model = UpdatesModel(core: MacCore(transport: fake), quit: { Issue.record("Unexpected quit") })
        await model.load()
        var samples = 0
        await model.considerAutomaticRestart(
            sampleBusy: { samples += 1; return samples >= 3 },
            holdInput: { _ in Issue.record("Unexpected input hold") }
        )
        await model.load()
        #expect(model.status?.state == .ready)
        #expect(samples == 3)
    }

    @Test func automaticRestartHoldsInputOnlyAfterVerification() async {
        let fake = FakeTransport(state: .locked)
        await fake.useUpdatesFixture(.ready)
        var quits = 0
        var holds: [Bool] = []
        let model = UpdatesModel(core: MacCore(transport: fake), quit: { quits += 1 })
        await model.load()
        await model.considerAutomaticRestart(sampleBusy: { false }, holdInput: { holds.append($0) })
        #expect(quits == 1)
        #expect(holds == [true, false])
    }
}
