import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The questions of the vaults that are not selected (contract ios-core-v1 section 5.10, "Several
/// vaults"): the core drops every questions context on a lock and a suspend, and after a resume
/// holds the selected vault only. The app opens the others again with `questions_unlock`: those
/// whose passphrase is stored share one row, and its tap reads them all with one Face ID (a Face ID
/// unlock reads them in its own prompt); each other vault has a row with the passphrase sheet.
/// Face ID never asks by itself after an unlock or a resume.
@MainActor
@Suite("Questions of the other vaults")
struct OtherVaultsQuestionsTests {
    static let personal = previewVaultID
    static let work = (id: "8e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b", name: "Work", team: "t_wq3k7m2p5x")
    static let family = (id: "0a1b2c3d4e5f60718293a4b5c6d7e8f9", name: "Family", team: "t_fffffffff2")

    @MainActor
    final class Fixture {
        let service = PreviewVaultService(empty: false, unlocked: false)
        let store = MemoryPassphraseStore()
        let push = ScriptedPush(allows: true)
        let settings = makeSettings()
        let defaults: UserDefaults
        let vault: VaultModel
        let questions: QuestionsModel
        let signers = TeamAnswerSigners(store: ScriptedKeyStore())
        let personalQuestion: RemoteQuestion
        let workQuestion: RemoteQuestion
        let familyQuestion: RemoteQuestion

        /// Personal is selected and locked; Work and Family are on this iPhone, each with its
        /// questions team, and no context yet. Family has the newest question.
        init(now: Date = Date()) async throws {
            let suite = "questions-other-vaults-\(UUID().uuidString)"
            defaults = UserDefaults(suiteName: suite)!
            defaults.removePersistentDomain(forName: suite)
            settings.lockAfter = .fiveMinutes
            personalQuestion = PreviewVaultService.sampleQuestion(
                qid: "cGVyc29uYWwtcXVlc3Rpb24tMQ", now: now.addingTimeInterval(-90))
            workQuestion = PreviewVaultService.sampleQuestion(
                qid: "d29yay1xdWVzdGlvbi0wMDAwMQ", now: now.addingTimeInterval(-60))
            familyQuestion = PreviewVaultService.sampleQuestion(qid: "ZmFtaWx5LXF1ZXN0aW9uLTAwMQ", now: now)
            await service.setQuestions(
                enabled: true, questions: [personalQuestion], answerKey: try signers.joinKey(team: "t_7k2m5q4x3c"))
            await service.addQuestionsVault(
                id: OtherVaultsQuestionsTests.work.id, name: OtherVaultsQuestionsTests.work.name,
                team: OtherVaultsQuestionsTests.work.team, questions: [workQuestion],
                answerKey: try signers.joinKey(team: OtherVaultsQuestionsTests.work.team), onPhone: true, open: false)
            await service.addQuestionsVault(
                id: OtherVaultsQuestionsTests.family.id, name: OtherVaultsQuestionsTests.family.name,
                team: OtherVaultsQuestionsTests.family.team, questions: [familyQuestion],
                answerKey: try signers.joinKey(team: OtherVaultsQuestionsTests.family.team), onPhone: true,
                open: false)
            (vault, _) = makeVault(service: service, store: store, settings: settings)
            questions = QuestionsModel(
                service: service, signers: signers, push: push, deviceName: "Test iPhone", defaults: defaults,
                retryInterval: .milliseconds(10))
            questions.follow(vault)
            await vault.start()
        }

        /// "Unlock with Face ID" on for `vaultID`, with `passphrase` stored behind it.
        func storeFaceID(_ vaultID: String, passphrase: String = PreviewVaultService.passphrase) throws {
            try store.save(passphrase, vaultID: vaultID)
            settings.setFaceIDUnlock(true, vaultID: vaultID)
        }

        /// Unlock Personal with its typed passphrase, and wait for the other vaults.
        func unlock() async {
            await vault.unlock(passphrase: PreviewVaultService.passphrase)
            await questions.reopenFinished()
        }

        /// Unlock Personal, then tap the Face ID row of the other vaults.
        func unlockAndTapFaceID() async {
            await unlock()
            await questions.unlockFaceIDTapped()
        }

        func contexts() async -> [String: Bool] {
            [
                work.id: await service.hasQuestionsContext(vaultID: work.id),
                family.id: await service.hasQuestionsContext(vaultID: family.id),
            ]
        }

        var work: (id: String, name: String, team: String) { OtherVaultsQuestionsTests.work }
        var family: (id: String, name: String, team: String) { OtherVaultsQuestionsTests.family }

        func locked(_ id: String) -> LockedVault? { questions.lockedVaults.first { $0.id == id } }
    }

    @Test("a typed unlock asks no Face ID: the vaults with a stored passphrase share one row, and its tap opens them")
    func unlockOpensOthers() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id)
        try fixture.storeFaceID(Self.family.id)

        await fixture.unlock()

        #expect(fixture.store.prompts.isEmpty, "no Face ID by itself")
        #expect(await fixture.service.questionsUnlocks().isEmpty)
        let both = [LockedVault(id: Self.work.id, name: "Work"), LockedVault(id: Self.family.id, name: "Family")]
        #expect(fixture.questions.faceIDLocked == both)
        #expect(fixture.questions.passphraseLocked.isEmpty)
        #expect(LockedVault.faceIDText(both) == "Work, Family are locked. Unlock with Face ID to see their questions.")
        #expect(
            LockedVault.faceIDText([both[0]]) == "Work is locked. Unlock with Face ID to see its questions.")

        await fixture.questions.unlockFaceIDTapped()

        #expect(fixture.store.prompts == ["Unlock the questions of Work and Family"])
        #expect(Set(fixture.store.sessionReads) == [Self.work.id, Self.family.id])
        #expect(fixture.store.openSessions == 0)
        #expect(Set(await fixture.service.questionsUnlocks()) == [Self.work.id, Self.family.id])
        #expect(await fixture.contexts() == [Self.work.id: true, Self.family.id: true])
        #expect(fixture.questions.lockedVaults.isEmpty)
        #expect(fixture.questions.phase == .ready)
        #expect(fixture.questions.questions.count == 3)
        // The selected vault did not change.
        #expect(fixture.vault.vault?.id == Self.personal)
    }

    @Test("a resume asks no Face ID; one tap on the row opens the other vaults again with one Face ID")
    func resumeReopensWithOneFaceID() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id)
        try fixture.storeFaceID(Self.family.id)
        await fixture.unlockAndTapFaceID()
        #expect(fixture.store.prompts.count == 1)

        // The suspend drops every context.
        await fixture.vault.didEnterBackground()
        #expect(fixture.vault.isSuspended)
        #expect(await fixture.contexts() == [Self.work.id: false, Self.family.id: false])

        await fixture.vault.didBecomeActive()
        await fixture.questions.reopenFinished()
        #expect(fixture.vault.isUnlocked && !fixture.vault.isSuspended)
        // No Face ID by itself: one row for both vaults.
        #expect(fixture.store.prompts.count == 1)
        #expect(await fixture.contexts() == [Self.work.id: false, Self.family.id: false])
        #expect(fixture.questions.faceIDLocked.map(\.id) == [Self.work.id, Self.family.id])
        #expect(fixture.questions.questions.allSatisfy { $0.vaultID == Self.personal })

        await fixture.questions.unlockFaceIDTapped()
        // One more Face ID for both vaults, and both contexts again.
        #expect(fixture.store.prompts.count == 2)
        #expect(fixture.store.openSessions == 0)
        #expect(await fixture.service.questionsUnlocks().count == 4)
        #expect(await fixture.contexts() == [Self.work.id: true, Self.family.id: true])
        #expect(fixture.questions.lockedVaults.isEmpty)
        #expect(
            Set(fixture.questions.questions.map(\.vaultID))
                == [Self.personal, Self.work.id, Self.family.id])
    }

    @Test("a Face ID unlock reads the passphrases of the selected and the other vaults with one prompt")
    func faceIDUnlockIsOnePrompt() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.personal)
        try fixture.storeFaceID(Self.work.id)
        try fixture.storeFaceID(Self.family.id)

        await fixture.vault.unlockWithFaceID()
        await fixture.questions.reopenFinished()

        #expect(fixture.vault.isUnlocked)
        #expect(fixture.store.prompts == ["Unlock Personal, and the questions of Work and Family"])
        #expect(fixture.store.sessionReads.first == Self.personal)
        #expect(Set(fixture.store.sessionReads) == [Self.personal, Self.work.id, Self.family.id])
        #expect(fixture.store.openSessions == 0)
        #expect(await fixture.contexts() == [Self.work.id: true, Self.family.id: true])
        #expect(fixture.questions.lockedVaults.isEmpty)
    }

    @Test("a vault without a stored passphrase shows one Unlock row, and its sheet opens its questions only")
    func unlockRowWithoutStoredPassphrase() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id)
        await fixture.unlock()
        let family = try #require(fixture.locked(Self.family.id))
        // Work waits in the Face ID row, Family in a row of its own.
        #expect(fixture.questions.faceIDLocked.map(\.id) == [Self.work.id])
        #expect(fixture.questions.passphraseLocked == [family])
        await fixture.questions.unlockFaceIDTapped()

        #expect(fixture.questions.lockedVaults == [family])
        #expect(family.text == "Family is locked. Unlock to see its questions.")
        #expect(!fixture.questions.questions.contains { $0.vaultID == Self.family.id })

        // Unlock asks for the passphrase: no Face ID, nothing is stored for Family.
        await fixture.questions.unlockTapped(family)
        #expect(fixture.questions.unlockPrompt == family)
        #expect(fixture.store.prompts.count == 1)

        let wrong = await fixture.questions.unlockQuestions(family, passphrase: "not the passphrase")
        #expect(wrong == "The passphrase does not open this vault.")
        #expect(fixture.questions.unlockPrompt == family)

        let opened = await fixture.questions.unlockQuestions(family, passphrase: PreviewVaultService.passphrase)
        #expect(opened == nil)
        #expect(fixture.questions.unlockPrompt == nil)
        #expect(fixture.questions.lockedVaults.isEmpty)
        #expect(fixture.questions.questions.contains { $0.vaultID == Self.family.id })
        // questions_unlock, not a vault switch: Personal stays selected and open.
        #expect(fixture.vault.vault?.id == Self.personal)
        #expect(fixture.vault.isUnlocked)
        #expect(await fixture.service.questionsUnlocks().last == Self.family.id)
        #expect(fixture.store.stored(vaultID: Self.family.id) == nil)
    }

    @Test("a stored passphrase that does not open the vault keeps it locked, and Unlock asks for the passphrase")
    func wrongStoredPassphrase() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id, passphrase: "an old passphrase")
        try fixture.storeFaceID(Self.family.id)
        await fixture.unlockAndTapFaceID()

        let work = try #require(fixture.locked(Self.work.id))
        #expect(fixture.questions.lockedVaults == [work])
        // It leaves the Face ID row for a row with the passphrase sheet.
        #expect(fixture.questions.faceIDLocked.isEmpty)
        #expect(fixture.questions.passphraseLocked == [work])
        await fixture.questions.unlockTapped(work)
        #expect(fixture.questions.unlockPrompt == work)
        #expect(fixture.store.prompts.count == 1, "no second Face ID for a passphrase that failed")

        // The typed passphrase opens it and replaces the stored one for the next Face ID.
        #expect(await fixture.questions.unlockQuestions(work, passphrase: PreviewVaultService.passphrase) == nil)
        #expect(fixture.store.stored(vaultID: Self.work.id) == PreviewVaultService.passphrase)
    }

    @Test("a cancelled Face ID leaves the other vaults locked, each with Unlock")
    func cancelledFaceID() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id)
        try fixture.storeFaceID(Self.family.id)
        fixture.store.cancelsSession = true
        await fixture.unlockAndTapFaceID()

        #expect(fixture.vault.isUnlocked)
        #expect(Set(fixture.questions.lockedVaults.map(\.id)) == [Self.work.id, Self.family.id])
        #expect(fixture.questions.faceIDLocked.count == 2, "the row stays")
        #expect(await fixture.service.questionsUnlocks().isEmpty)

        // Unlock of one vault asks Face ID again for that vault only.
        fixture.store.cancelsSession = false
        await fixture.questions.unlockTapped(try #require(fixture.locked(Self.work.id)))
        #expect(
            fixture.store.prompts == ["Unlock the questions of Work and Family", "Unlock the questions of Work"])
        #expect(fixture.questions.lockedVaults.map(\.id) == [Self.family.id])
        #expect(fixture.questions.unlockPrompt == nil)
    }

    @Test("generic notifications never unlock hidden vaults or start a passphrase carousel")
    func notificationRequiresExplicitUnlock() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id)
        try fixture.storeFaceID(Self.family.id)
        await fixture.unlock()
        fixture.push.delivered = ["private-alert"]
        fixture.questions.notificationOpened()
        let before = fixture.questions.focusRequests
        #expect(await fixture.questions.takeFocus(stillFree: { true }) == nil)
        #expect(fixture.store.prompts.isEmpty)
        #expect(fixture.questions.unlockPrompt == nil)
        #expect(fixture.questions.lockedVaults.count == 2)
        #expect(await fixture.service.questionsUnlocks().isEmpty)
        #expect(fixture.push.removed.isEmpty, "A locked vault prevents aggregate-alert reconciliation")
        fixture.questions.setRequestsVisible(true)
        #expect(!fixture.push.requestsVisible, "A generic push can concern a hidden vault")

        // Only the explicit row action unlocks; closing its sheet cannot open another vault.
        let family = try #require(fixture.locked(Self.family.id))
        #expect(await fixture.questions.unlockQuestions(family, passphrase: PreviewVaultService.passphrase) == nil)
        fixture.questions.unlockPromptClosed()
        #expect(fixture.questions.focusRequests == before)
        #expect(await fixture.questions.takeFocus(stillFree: { true }) == nil)
        #expect(fixture.questions.questions.contains { $0.qid == fixture.familyQuestion.qid })
        #expect(fixture.questions.lockedVaults.map(\.id) == [Self.work.id])
    }

    @Test("a lock shows every other vault as locked, and drops every question")
    func lockShowsEveryVaultLocked() async throws {
        let fixture = try await Fixture()
        try fixture.storeFaceID(Self.work.id)
        try fixture.storeFaceID(Self.family.id)
        await fixture.unlockAndTapFaceID()
        #expect(fixture.questions.lockedVaults.isEmpty)

        await fixture.vault.lock()
        #expect(fixture.questions.phase == .locked)
        #expect(fixture.questions.questions.isEmpty)
        #expect(fixture.questions.vaults.isEmpty)
        // The selected vault opens on the lock screen, never in a row.
        #expect(Set(fixture.questions.lockedVaults.map(\.id)) == [Self.work.id, Self.family.id])
        #expect(await fixture.contexts() == [Self.work.id: false, Self.family.id: false])

        // The list read again says the same.
        await fixture.questions.refresh()
        #expect(fixture.questions.phase == .locked)
        #expect(fixture.questions.lockedVaults.count == 2)
    }

    @Test("the selected vault never gets the passphrase sheet, and nothing is stored for it")
    func selectedVaultHasNoSheet() async throws {
        let fixture = try await Fixture()
        fixture.settings.setFaceIDUnlock(true, vaultID: Self.personal)
        await fixture.unlock()
        #expect(!fixture.questions.lockedVaults.contains { $0.id == Self.personal })
        let personal = LockedVault(id: Self.personal, name: "Personal")

        await fixture.questions.unlockTapped(personal)
        #expect(fixture.questions.unlockPrompt == nil)
        let message = await fixture.questions.unlockQuestions(personal, passphrase: "not the passphrase")
        #expect(message == "Unlock “Personal” on the lock screen.")
        #expect(await fixture.service.questionsUnlocks().isEmpty)
        #expect(fixture.store.stored(vaultID: Self.personal) != "not the passphrase")

        // A notification while the vault is suspended (the core answers locked) asks for the
        // other vaults only.
        await fixture.vault.didEnterBackground()
        fixture.questions.notificationOpened()
        _ = await fixture.questions.takeFocus(stillFree: { true })
        #expect(fixture.questions.unlockPrompt?.id != Self.personal)
        await fixture.vault.didBecomeActive()
    }

    @Test("the passphrase sheet closes when the app leaves the screen, and the work stops")
    func backgroundClosesTheSheet() async throws {
        let fixture = try await Fixture()
        await fixture.unlock()
        let work = try #require(fixture.locked(Self.work.id))
        await fixture.questions.unlockTapped(work)
        #expect(fixture.questions.unlockPrompt == work)

        fixture.vault.enterBackground()
        #expect(fixture.questions.unlockPrompt == nil)
        await fixture.vault.settle()
    }

    @Test("notifications off: iOS stops, the open teams drop the token, and the closed vaults are named")
    func notificationsOffNamesClosedVaults() async throws {
        let fixture = try await Fixture()
        await fixture.unlock()
        await fixture.questions.setNotifications(true)
        await fixture.questions.receivePushToken(Data([7]))
        #expect(await fixture.service.currentPushToken() == Data([7]))

        await fixture.questions.setNotifications(false)
        #expect(fixture.push.unregistrations == 1)
        #expect(await fixture.service.currentPushToken() == nil)
        #expect(fixture.questions.notificationsPending == ["Work", "Family"])
        #expect(
            fixture.questions.notificationsPendingText
                == "Alerts are off on this iPhone. Relay registration remains for: Work, Family until you open them.")

        // Work opens: its team drops the token, and it leaves the line.
        let work = try #require(fixture.locked(Self.work.id))
        #expect(await fixture.questions.unlockQuestions(work, passphrase: PreviewVaultService.passphrase) == nil)
        #expect(fixture.questions.notificationsPending == ["Family"])

        // On again: no line.
        await fixture.questions.setNotifications(true)
        #expect(fixture.questions.notificationsPendingText == nil)
    }

    // MARK: Connect again

    @Test("a removed vault can connect while another vault works, and only its own key is renewed")
    func removedVaultConnectsBesideAnother() async throws {
        let fixture = try await Fixture()
        await fixture.unlock()
        let work = try #require(fixture.locked(Self.work.id))
        let problem = await fixture.questions.unlockQuestions(work, passphrase: PreviewVaultService.passphrase)
        #expect(problem == nil)
        #expect(!fixture.questions.canConnect)
        let workKey = try fixture.signers.joinKey(team: Self.work.team)
        let ownKey = try fixture.signers.joinKey(team: "t_7k2m5q4x3c")

        await fixture.service.setQuestionsRelayRemoved(true)
        await fixture.questions.refresh()
        #expect(fixture.questions.phase == .ready)
        #expect(fixture.questions.canConnect)

        // A code of the team of Work, scanned while Personal is open: its key stays.
        await fixture.questions.startAttach(
            link: "https://relay.example.test/link#apassy_lnk_\(Self.work.team)_00&handoff=synthetic.capsule")
        fixture.questions.cancelAttach()
        #expect(try fixture.signers.joinKey(team: Self.work.team) == workKey)

        await fixture.questions.startAttach(
            link: "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_00&handoff=synthetic.capsule",
            pollInterval: .milliseconds(10))
        await fixture.questions.attachFinished()
        #expect(fixture.questions.attach == .attached)
        #expect(try fixture.signers.joinKey(team: "t_7k2m5q4x3c") != ownKey)
        #expect(try fixture.signers.joinKey(team: Self.work.team) == workKey)
        #expect(!fixture.questions.canConnect)
    }

    @Test("the removal of another vault renews no key and offers no connection")
    func removalOfAnotherVault() async throws {
        let fixture = try await Fixture()
        await fixture.unlock()
        await fixture.service.addQuestionsVault(
            id: Self.work.id, name: Self.work.name, team: Self.work.team, onPhone: true, open: true,
            error: VaultError.Code.removed.rawValue)
        await fixture.questions.refresh()
        #expect(fixture.questions.phase == .ready)
        #expect(!fixture.questions.canConnect)
        let keys = try [Self.work.team, "t_7k2m5q4x3c"].map { try fixture.signers.joinKey(team: $0) }
        await fixture.questions.startAttach(
            link: "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_00&handoff=synthetic.capsule")
        guard case .failed = fixture.questions.attach else { Issue.record("it started"); return }
        #expect(try [Self.work.team, "t_7k2m5q4x3c"].map { try fixture.signers.joinKey(team: $0) } == keys)
    }
}
