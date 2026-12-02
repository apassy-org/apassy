import ApassyVaultKit
import Foundation
import Observation

/// The vault on this iPhone: which vault is selected, the lock, the items, the relay sync, and the
/// actions on items. Everything goes through `VaultService`; secrets are never kept here, only
/// the rows (titles, usernames, websites) while the vault is unlocked.
@MainActor
@Observable
final class VaultModel {
    /// What the app does around the model, without UIKit, so tests can pass their own.
    struct Hooks {
        var endFaceIDWindow: @MainActor () -> Void = {}
        /// Put a value on the pasteboard: `SecureClipboard.copy` with the setting.
        var copy: @MainActor (_ value: String, _ secret: Bool) -> Void = { _, _ in }
        /// Replace the AutoFill identities of a vault: logins, passkeys, and one-time passwords
        /// (`CredentialIdentitySync.replace`).
        var replaceIdentities: @MainActor (IdentitySet, String) async -> Void = { _, _ in }
        /// Remove every QuickType identity (`CredentialIdentitySync.removeAll`). Returns once iOS
        /// holds none of the removed vault (the removal, or a later replacement, was written), or
        /// after the time limit of the store; the removal then stays owed and goes on.
        var removeAllIdentities: @MainActor () async -> Void = {}
        /// Ask iOS for time to finish a vault write in the background; returns the end of it.
        var beginBackgroundWork: @MainActor (String) -> @MainActor () -> Void = { _ in {} }

        init() {}
    }

    /// The times of the sync loop and of a save; tests make them short.
    struct Timing {
        var waitTimeout = 25
        var firstBackoff = Duration.seconds(5)
        var maxBackoff = Duration.seconds(60)
        var saveDebounce = Duration.seconds(2)
        /// The clock of the auto-lock: continuous, so it counts while the iPhone sleeps and does
        /// not move when the owner sets the clock of the iPhone back.
        var now: @MainActor () -> ContinuousClock.Instant = { ContinuousClock.now }
    }

    // MARK: State

    private(set) var info: CoreInfo?
    /// Why `info` could not be read, for the error screen.
    private(set) var startError: String?
    private(set) var isUnlocked = false
    /// The app is away and the vault is closed with the passphrase kept (`suspend`). The screens
    /// stay unlocked behind the privacy cover until the app is back.
    private(set) var isSuspended = false
    /// Every item of the selected vault, archived ones too, while it is unlocked.
    private(set) var items: [ItemRow] = []
    /// Bumped after each reload, so open item screens load their item again.
    private(set) var itemsVersion = 0
    private(set) var syncStatus: SyncStatus?
    private(set) var isSyncing = false
    private(set) var watchtower: WatchtowerReport?
    /// The folders of the vault, depth first, while it is unlocked (ADR 0026 §5).
    private(set) var folders: [Folder] = []
    /// The core has folders. An older core answers that it does not know the call: the screens
    /// then show no folders.
    private(set) var hasFolders = false
    /// Bumped when revealed values must go: the app left the screen, or the vault locked.
    private(set) var revealEpoch = 0
    /// Bumped when the open vault session ends: a lock, the background, a removal. A short
    /// inactive moment bumps `revealEpoch` only, so a sync or an export goes on through it.
    @ObservationIgnored private(set) var sessionEpoch = 0

    // The lock screen.
    private(set) var isUnlocking = false
    var unlockMessage: String?
    /// iOS dropped the stored passphrase (a new Face ID enrollment). The next unlock stores it again.
    private(set) var faceIDNeedsRepair = false
    /// The lock screen tries Face ID by itself before it shows the passphrase field, and shows the
    /// cover of the app until then, so the field never flashes behind the prompt. False once that
    /// try ended without opening the vault; true again when the app comes back, after an unlock,
    /// and for another vault.
    private(set) var triesFaceIDFirst = true
    /// Another vault is being selected: no Face ID try until it is the selected one.
    private(set) var isSelecting = false
    @ObservationIgnored private var isTryingFaceID = false
    /// Bumped when the app leaves: a try that ends after that leaves the field hidden, and the
    /// return tries again.
    @ObservationIgnored private var faceIDTry = 0

    /// A message for an alert after a failed action.
    var alert: String?

    /// Show the error of an action. A vault that the core closed (`locked`) shows the lock screen.
    /// While a sheet shows the messages itself (`capturingAlert`), the message goes to it.
    func report(_ error: any Error) {
        if (error as? VaultError)?.code == .locked {
            Task { await closedByCore() }
            return
        }
        if let capture = AlertCapture.current {
            capture.messages.append(error.localizedDescription)
            return
        }
        alert = error.localizedDescription
    }

    /// Run `work` and return the last message that it reported, instead of putting it in `alert`.
    /// The alert of the tabs cannot show above a sheet, so a sheet such as the folder picker shows
    /// the message itself and stays open. A `locked` answer still closes the vault. The capture
    /// belongs to the task of `work` (a task-local value): two captures at once keep their own
    /// messages, and a report of another task, such as a sync, still goes to `alert`.
    func capturingAlert(_ work: () async -> Void) async -> String? {
        let capture = CapturedAlerts()
        await AlertCapture.$current.withValue(capture) { await work() }
        return capture.messages.last
    }

    /// The core answered `locked`. While the app is away or the vault is suspended that is
    /// expected, and a lock would erase the kept passphrase; else the lock screen shows.
    private func closedByCore() async {
        guard !isSuspended, !isInBackground else { return }
        await lock()
    }

    let settings: VaultSettings
    let gate: OwnerGate
    let service: any VaultService
    @ObservationIgnored let passphraseStore: any PassphraseStore
    @ObservationIgnored private let hooks: Hooks
    @ObservationIgnored private let timing: Timing
    @ObservationIgnored private var syncTask: Task<Void, Never>?
    @ObservationIgnored private var syncGeneration = 0
    @ObservationIgnored private var debounceTask: Task<Void, Never>?
    @ObservationIgnored private var leftAt: ContinuousClock.Instant?
    /// The app is in the background: set at once when the phase changes, before any await.
    @ObservationIgnored private(set) var isInBackground = false
    /// The last background or foreground transition. Each one waits for the one before, so a
    /// return never runs while the vault is still being closed.
    @ObservationIgnored private var transition: Task<Void, Never>?
    /// The questions of the vaults (`QuestionsModel.follow`): an open of the vault opens the
    /// questions of the others, and a lock drops them.
    @ObservationIgnored weak var questions: QuestionsModel?
    /// The agents of the Macs (`AgentsModel`): a lock drops them, an open reads them again.
    @ObservationIgnored weak var agents: AgentsModel?
    /// The Face ID of a Face ID unlock, for the questions of the other vaults; it holds no
    /// passphrase, and ends when they are read.
    @ObservationIgnored private var pendingReads: (any PassphraseReads)?

    init(
        service: any VaultService, settings: VaultSettings, gate: OwnerGate, passphraseStore: any PassphraseStore,
        hooks: Hooks = Hooks(), timing: Timing = Timing()
    ) {
        self.service = service
        self.settings = settings
        self.gate = gate
        self.passphraseStore = passphraseStore
        self.hooks = hooks
        self.timing = timing
    }

    var vaults: [VaultEntry] { info?.vaults ?? [] }
    var vault: VaultEntry? { info?.selectedVault }
    var hasVault: Bool { !vaults.isEmpty }
    var activeItems: [ItemRow] { VaultQuery.active(items) }
    var folderTree: FolderTree { FolderTree(folders) }

    func item(_ id: UInt64) -> ItemRow? { items.first { $0.id == id } }

    // MARK: Start and the lock

    /// Read which vaults are on this iPhone. Selects the first one when none is selected.
    func start() async {
        do {
            var fresh = try await service.info()
            if fresh.selected == nil, let first = fresh.vaults.first {
                try await service.select(vaultID: first.id)
                fresh = try await service.info()
            }
            info = fresh
            startError = nil
            if fresh.unlocked, fresh.selectedVault != nil {
                await didUnlock()
            } else {
                isUnlocked = false
            }
        } catch {
            startError = error.localizedDescription
        }
    }

    /// Read `info` again, for example after a join or a removal.
    func refreshInfo() async {
        if let fresh = try? await service.info() { info = fresh }
    }

    /// Whether the lock screen offers Face ID for the selected vault.
    var faceIDUnlockOn: Bool {
        guard let vault else { return false }
        return settings.faceIDUnlock(vaultID: vault.id) && gate.biometry != .none
    }

    /// Whether a passphrase is stored behind Face ID for the selected vault. Never prompts.
    var hasStoredPassphrase: Bool {
        guard let vault else { return false }
        return passphraseStore.hasPassphrase(vaultID: vault.id)
    }

    /// Whether the lock screen shows the passphrase field. While Face ID tries by itself it shows
    /// the cover of the app instead.
    var showsPassphraseField: Bool {
        !(triesFaceIDFirst && faceIDUnlockOn && hasStoredPassphrase)
    }

    /// Whether the lock screen should start the Face ID try (`unlockWithFaceIDFirst`) once the app
    /// is active.
    var waitsForFaceIDTry: Bool { triesFaceIDFirst && !isSelecting }

    /// Face ID by itself, when the lock screen shows and the app is active (a prompt cannot show
    /// in the background). One try each time: when it does not open the vault (a cancel, a failed
    /// match, a changed enrollment, a wrong stored passphrase), the passphrase field shows.
    func unlockWithFaceIDFirst() async {
        guard triesFaceIDFirst, !isSelecting, !isTryingFaceID, !isUnlocked, !isInBackground else { return }
        guard faceIDUnlockOn, hasStoredPassphrase else {
            triesFaceIDFirst = false
            return
        }
        isTryingFaceID = true
        defer { isTryingFaceID = false }
        while true {
            let attempt = faceIDTry
            await unlockWithFaceID()
            if isUnlocked { return }
            if attempt == faceIDTry, !isInBackground {
                triesFaceIDFirst = false
                return
            }
            // The app left during the prompt, so the field stays hidden. Still away: the return
            // starts the next try. Already back: the return came while this try ran, so try now.
            guard !isInBackground, triesFaceIDFirst, !isSelecting else { return }
        }
    }

    func unlock(passphrase: String) async {
        guard let vault, !isUnlocking else { return }
        guard !passphrase.isEmpty else {
            unlockMessage = "Type the passphrase."
            return
        }
        isUnlocking = true
        defer { isUnlocking = false }
        do {
            // The core keeps the passphrase in memory only when the vault may stay unlocked while
            // the app is away; then `resume` opens it again on return.
            try await service.unlock(passphrase: passphrase, keep: settings.lockAfter != .immediately)
        } catch let error as VaultError where error.code == .locked {
            // The app went away during the key derivation and the core closed the vault first.
            unlockMessage = nil
            return
        } catch {
            unlockMessage = error.localizedDescription
            return
        }
        unlockMessage = nil
        // Face ID changed since the passphrase was stored: store it again for the new enrollment.
        if faceIDNeedsRepair || (settings.faceIDUnlock(vaultID: vault.id) && !passphraseStore.hasPassphrase(vaultID: vault.id)) {
            faceIDNeedsRepair = false
            do {
                try passphraseStore.save(passphrase, vaultID: vault.id)
            } catch {
                alert = error.localizedDescription
            }
        }
        if isInBackground {
            // The app went away while the core opened the vault: close it again at once.
            await closeOpenedWhileAway()
            return
        }
        await didUnlock()
    }

    /// The vault opened (an unlock or a resume) after the app went to the background. Close it
    /// inside a background task: "Immediately" locks; else it is suspended, and the return
    /// resumes it as after any other time away.
    private func closeOpenedWhileAway() async {
        let end = hooks.beginBackgroundWork("Close the vault")
        defer { end() }
        if settings.lockAfter == .immediately {
            await lock()
            return
        }
        do {
            try await service.suspend()
            isUnlocked = true
            isSuspended = true
            leftAt = timing.now()
        } catch {
            await lock()
        }
    }

    /// Read the stored passphrase with Face ID and unlock. Cancelled: the field stays. The same
    /// Face ID reads the passphrases of the other vaults whose questions open with Face ID, so the
    /// owner sees one prompt.
    func unlockWithFaceID() async {
        guard let vault, !isUnlocking else { return }
        let others = questions?.faceIDVaults(excluding: vault.id) ?? []
        guard others.isEmpty else {
            await unlockWithFaceID(vault, others: others)
            return
        }
        let passphrase: String
        do {
            passphrase = try await passphraseStore.read(vaultID: vault.id, reason: "Unlock “\(vault.name)”")
        } catch let error as VaultError where error.code == .locked {
            faceIDNeedsRepair = true
            unlockMessage = error.message
            return
        } catch let error as VaultError where error.code == .cancelled {
            return
        } catch {
            unlockMessage = error.localizedDescription
            return
        }
        await unlock(passphrase: passphrase)
    }

    /// One Face ID for the selected vault and for the questions of `others`.
    private func unlockWithFaceID(_ vault: VaultEntry, others: [VaultEntry]) async {
        let reads: any PassphraseReads
        do {
            reads = try await passphraseStore.readSession(
                reason: QuestionsModel.reopenReason(others.map(\.name), unlocking: vault.name))
        } catch let error as VaultError where error.code == .cancelled {
            return
        } catch {
            unlockMessage = error.localizedDescription
            return
        }
        let passphrase: String
        do {
            passphrase = try await reads.read(vaultID: vault.id)
        } catch let error as VaultError where error.code == .locked {
            reads.end()
            faceIDNeedsRepair = true
            unlockMessage = error.message
            return
        } catch {
            reads.end()
            unlockMessage = error.localizedDescription
            return
        }
        pendingReads = reads
        await unlock(passphrase: passphrase)
        // The unlock did not open the vault: the reads go unused.
        pendingReads?.end()
        pendingReads = nil
    }

    func select(vaultID: String) async {
        guard vaultID != vault?.id else { return }
        // The new vault tries Face ID first too, once it is the selected one.
        isSelecting = true
        triesFaceIDFirst = true
        defer { isSelecting = false }
        await lock()
        do {
            try await service.select(vaultID: vaultID)
        } catch {
            alert = error.localizedDescription
        }
        faceIDNeedsRepair = false
        unlockMessage = nil
        await refreshInfo()
    }

    private func didUnlock() async {
        isUnlocked = true
        isSuspended = false
        leftAt = nil
        // The next lock screen tries Face ID first again.
        triesFaceIDFirst = true
        let reads = pendingReads
        pendingReads = nil
        if let questions { questions.vaultDidOpen(reads: reads) } else { reads?.end() }
        agents?.vaultDidOpen()
        syncStatus = try? await service.syncStatus()
        await reloadAndPublish()
        startSync()
    }

    /// Lock the vault and drop everything read from it.
    func lock() async {
        hooks.endFaceIDWindow()
        questions?.vaultDidLock()
        agents?.vaultDidLock()
        stopSync()
        debounceTask?.cancel()
        debounceTask = nil
        gate.cancel()
        revealEpoch += 1
        endSession()
        isUnlocked = false
        isSuspended = false
        leftAt = nil
        items = []
        watchtower = nil
        folders = []
        itemsVersion += 1
        try? await service.lock()
        await refreshInfo()
    }

    // MARK: The app leaves and comes back

    /// The app goes to the background. Called at once on the phase change: the flag is set and
    /// revealed values go before anything awaits; the vault closes in a transition after the
    /// one before it.
    func enterBackground() {
        isInBackground = true
        // Each return to the app tries Face ID first again; behind the privacy cover the
        // passphrase field goes away unseen.
        triesFaceIDFirst = true
        faceIDTry += 1
        questions?.vaultWillLeave()
        agents?.vaultWillLeave()
        gate.cancel()
        revealEpoch += 1
        endSession()
        stopSync()
        debounceTask?.cancel()
        debounceTask = nil
        let previous = transition
        transition = Task { [weak self] in
            await previous?.value
            await self?.closeForBackground()
        }
    }

    /// The app is active again. Waits for a background transition that still runs.
    func enterForeground() {
        isInBackground = false
        let previous = transition
        transition = Task { [weak self] in
            await previous?.value
            await self?.reopen()
        }
    }

    /// `enterBackground`, and wait until the vault is closed.
    func didEnterBackground() async {
        enterBackground()
        await transition?.value
    }

    /// `enterForeground`, and wait until the vault is open again or locked.
    func didBecomeActive() async {
        enterForeground()
        await transition?.value
    }

    /// Wait for the last transition (tests).
    func settle() async {
        await transition?.value
    }

    /// Close the vault for the background. The vault holds a file lock in the App Group
    /// container while it is open, and iOS kills a suspended app that holds one, so it closes
    /// inside a background task: "Immediately" locks, any other setting suspends (the core keeps
    /// the passphrase until the time is up). When the screens are not unlocked, an unlock or a
    /// join may be opening the vault right now: the core's lock closes whatever is open (it does
    /// nothing when nothing is). A suspended vault is never locked here: that would erase the
    /// kept passphrase.
    private func closeForBackground() async {
        guard isInBackground, !isSuspended else { return }
        let end = hooks.beginBackgroundWork("Close the vault")
        defer { end() }
        guard isUnlocked else {
            try? await service.lock()
            return
        }
        leftAt = timing.now()
        if settings.lockAfter == .immediately {
            await lock()
            return
        }
        do {
            try await service.suspend()
            isSuspended = true
        } catch {
            await lock()
        }
    }

    /// Lock when the app was away longer than the setting, else open the vault again with the
    /// kept passphrase and sync.
    private func reopen() async {
        guard !isInBackground, isUnlocked else { return }
        guard isSuspended else {
            startSync()
            return
        }
        if settings.lockAfter == .immediately || settings.lockAfter.locks(leftAt: leftAt, now: timing.now()) {
            await lock()
            return
        }
        guard (try? await service.resume()) == true else {
            await lock()
            return
        }
        if isInBackground {
            // The app went away again while the core opened the vault.
            isSuspended = false
            await closeOpenedWhileAway()
            return
        }
        isSuspended = false
        leftAt = nil
        // The suspend dropped the questions of every vault; the core opened the selected one. The
        // others wait in Decisions for the owner's Face ID: none is asked here.
        questions?.vaultDidOpen()
        agents?.vaultDidOpen()
        await reload()
        startSync()
    }

    /// The app left the screen for a moment (inactive): revealed values go.
    func dropRevealed() {
        revealEpoch += 1
    }

    /// The scene became inactive. A prompt of the app itself (its Face ID prompt, the camera
    /// permission dialog) needs the screen and the values behind it, so it changes nothing. Any
    /// other inactive moment (the app switcher, the notification shade, Control Center, a call)
    /// drops revealed values, codes, and the paste of "New Credential" (`CoverPolicy`). Typed
    /// values of an edit stay: they are the owner's own and a SecureField keeps them masked.
    func enterInactive(appPrompt: Bool) {
        guard !isInBackground, CoverPolicy.dropsRevealed(phase: .inactive, systemPromptDepth: appPrompt ? 1 : 0)
        else { return }
        dropRevealed()
    }

    // MARK: The open session

    /// One open vault session at a moment: the vault, the session, and the reveals. Work that
    /// awaits captures one first and checks it after each await (`isOpen`, `holdsSecret`).
    struct Session: Equatable {
        let vaultID: String
        let epoch: Int
        let reveal: Int
    }

    /// The session now, when the vault is open in the foreground.
    var currentSession: Session? {
        guard let vault, isUnlocked, !isSuspended, !isInBackground else { return nil }
        return Session(vaultID: vault.id, epoch: sessionEpoch, reveal: revealEpoch)
    }

    /// The same vault is still open in the foreground, in the same session, and the task runs.
    func isOpen(_ session: Session) -> Bool {
        isCurrentSession(vaultID: session.vaultID, epoch: session.epoch)
    }

    /// `isOpen`, and no revealed value was dropped since: a secret may still reach the owner.
    func holdsSecret(_ session: Session) -> Bool {
        isOpen(session) && revealEpoch == session.reveal
    }

    /// Work bound to one session, cancelled the moment it ends (`endSession`).
    @ObservationIgnored private var sessionWork: [Int: @MainActor () -> Void] = [:]
    @ObservationIgnored private var nextSessionWork = 0

    /// Run `cancel` when `session` ends: a lock, the background, or a removal. It runs at once
    /// when the session is over already, and then nil is returned. Hand the answer to
    /// `endSessionWork` when the work ends first.
    @discardableResult
    func whenSessionEnds(_ session: Session, _ cancel: @escaping @MainActor () -> Void) -> Int? {
        guard isOpen(session) else {
            cancel()
            return nil
        }
        nextSessionWork += 1
        sessionWork[nextSessionWork] = cancel
        return nextSessionWork
    }

    /// The work ended by itself: it no longer needs the cancel of `whenSessionEnds`.
    func endSessionWork(_ id: Int?) {
        guard let id else { return }
        sessionWork[id] = nil
    }

    /// The open session ends. Synchronous, before anything awaits: a check of `isOpen` after this
    /// fails, and the work bound to the session is cancelled.
    private func endSession() {
        sessionEpoch += 1
        let work = sessionWork
        sessionWork = [:]
        for cancel in work.values { cancel() }
    }

    // MARK: Items

    /// Read the rows and the folders again, then Watchtower.
    func reload() async {
        guard isUnlocked else { return }
        do {
            items = try await service.items(archived: .all)
            itemsVersion += 1
        } catch let error as VaultError where error.code == .locked {
            await closedByCore()
            return
        } catch {
            report(error)
        }
        await reloadFolders()
        await refreshWatchtower()
    }

    /// Read the folders again. An older core has none; another error keeps what is shown.
    func reloadFolders() async {
        guard isUnlocked else { return }
        do {
            folders = try await service.folders()
            hasFolders = true
        } catch let error as VaultError where Self.lacksFolders(error) {
            folders = []
            hasFolders = false
        } catch {}
    }

    /// The answer of a core or a service without the folder calls (contract section 5.11).
    static func lacksFolders(_ error: VaultError) -> Bool {
        error.code == .notAllowed || error.code == .invalidInput
    }

    /// Reload the rows and give iOS the logins for the QuickType bar.
    func reloadAndPublish() async {
        await reload()
        await publishIdentities()
    }

    /// Give iOS the identities of the open vault. A lock, the background, a removal, or another
    /// vault during the read drops them: a removed vault must never come back in QuickType.
    private func publishIdentities() async {
        guard isUnlocked, !isSuspended, let vault else { return }
        let vaultID = vault.id
        let epoch = sessionEpoch
        guard let identities = try? await service.identitySet(),
            self.vault?.id == vaultID, sessionEpoch == epoch, isUnlocked, !isSuspended
        else { return }
        await hooks.replaceIdentities(identities, vaultID)
    }

    func refreshWatchtower() async {
        guard isUnlocked else { return }
        if let report = try? await service.watchtower() { watchtower = report }
    }

    /// Save a new or an edited item, then reload, publish, and sync in 2 s. Throws the core's
    /// message (a validation, a conflict).
    @discardableResult
    func save(id: UInt64?, revision: UInt64?, draft: ItemDraft) async throws -> SavedItem {
        let end = hooks.beginBackgroundWork("Save the item")
        defer { end() }
        let saved = try await service.save(id: id, revision: revision, draft: draft)
        await didChangeItems()
        return saved
    }

    func setArchived(_ item: ItemRow, _ archived: Bool) async {
        let end = hooks.beginBackgroundWork("Archive the item")
        defer { end() }
        do {
            try await service.archive(id: item.id, archived: archived)
        } catch {
            report(error)
            return
        }
        await didChangeItems()
    }

    /// Delete with the revision that the owner saw. A changed item answers `conflict`.
    func delete(_ item: ItemRow) async -> Bool {
        let end = hooks.beginBackgroundWork("Delete the item")
        defer { end() }
        do {
            try await service.delete(id: item.id, revision: item.revision)
        } catch {
            report(error)
            await reload()
            return false
        }
        if let vault, settings.isFavorite(item.id, vaultID: vault.id) {
            settings.toggleFavorite(item.id, vaultID: vault.id)
        }
        await didChangeItems()
        return true
    }

    private func didChangeItems() async {
        await reloadAndPublish()
        scheduleSync()
    }

    /// Remove the passkey of a login after the owner check, on the revision that `plan` was made
    /// for. With a password the login stays with its other fields. Without one, the core deletes
    /// the whole item (`plan.deletesLogin`), so the owner check names that. True when the call
    /// succeeded.
    func removePasskey(_ plan: PasskeyRemovalPlan) async -> Bool {
        guard await gate.confirm(reason: plan.ownerReason) else { return false }
        let end = hooks.beginBackgroundWork(plan.deletesLogin ? "Delete the login" : "Remove the passkey")
        defer { end() }
        do {
            try await service.passkeyRemove(id: plan.itemID, revision: plan.revision)
        } catch {
            report(error)
            await reload()
            return false
        }
        if plan.deletesLogin, let vault, settings.isFavorite(plan.itemID, vaultID: vault.id) {
            settings.toggleFavorite(plan.itemID, vaultID: vault.id)
        }
        await didChangeItems()
        return true
    }

    /// After an import from another app: reload, publish, and sync.
    func didImport() async {
        await didChangeItems()
    }

    /// Merge a group of duplicates into `keep` at the revisions that the owner saw, then reload,
    /// publish, and sync in 2 s. The caller asked for the owner check. Throws the core's error
    /// (`conflict` when an item changed); the caller shows it.
    func mergeDuplicates(keep: DuplicateMember, in group: DuplicateGroup) async throws -> DuplicateMergeResult {
        let end = hooks.beginBackgroundWork("Merge the duplicates")
        defer { end() }
        let merged = try await service.mergeDuplicates(
            keep: keep.id, keepRevision: keep.revision, others: group.others(keeping: keep.id))
        await didChangeItems()
        return merged
    }

    // MARK: Folders and options

    /// Run a change of the folders or of a credential's options, then reload and sync in 2 s. True
    /// when the call succeeded; the core's message goes to `alert`.
    private func change<T>(_ work: String, _ call: () async throws -> T) async -> T? {
        let end = hooks.beginBackgroundWork(work)
        defer { end() }
        let result: T
        do {
            result = try await call()
        } catch {
            report(error)
            await reload()
            return nil
        }
        await didChangeItems()
        return result
    }

    /// A folder in `parent` (nil: the top level).
    @discardableResult
    func createFolder(parent: String?, name: String) async -> Folder? {
        await change("Make the folder") { try await service.createFolder(parent: parent, name: name) }
    }

    @discardableResult
    func renameFolder(_ folder: Folder, to name: String) async -> Bool {
        await change("Rename the folder") { try await service.renameFolder(uuid: folder.uuid, name: name) } != nil
    }

    /// Move a folder with its subfolders and credentials into `parent` (nil: the top level).
    @discardableResult
    func moveFolder(_ folder: Folder, to parent: String?) async -> Bool {
        guard folder.parent != parent else { return true }
        return await change("Move the folder") { try await service.moveFolder(uuid: folder.uuid, parent: parent) } != nil
    }

    /// Delete a folder. Its credentials and subfolders go to its parent: no credential is
    /// deleted. Returns how many credentials moved, nil when it failed.
    @discardableResult
    func deleteFolder(_ folder: Folder) async -> Int? {
        await change("Delete the folder") { try await service.deleteFolder(uuid: folder.uuid) }
    }

    /// "Move to Folder…" (ADR 0047 §2). In the list of the folder `from`, `folder` (nil: the top
    /// level) replaces the folder of that list, and the other folders stay, as on the Mac. From
    /// "All credentials" or "No folder" (`from` nil) the credential is in `folder` alone. Sharing,
    /// rules, and history stay.
    @discardableResult
    func moveItem(_ id: UInt64, from: String? = nil, to folder: String?) async -> Bool {
        guard let from else {
            guard (item(id)?.folders ?? []) != (folder.map { [$0] } ?? []) else { return true }
            return await change("Move the item") { try await service.setItemFolder(id: id, folder: folder) } != nil
        }
        guard from != folder else { return true }
        return await change("Move the item") { try await service.moveItem(id: id, from: from, to: folder) } != nil
    }

    /// "Add to Folder…": the credential is also in `folder` and stays in its other folders.
    @discardableResult
    func addToFolder(_ id: UInt64, folder: String) async -> Bool {
        guard item(id)?.folders.contains(folder) != true else { return true }
        return await change("Add to the folder") { try await service.addItemToFolder(id: id, folder: folder) } != nil
    }

    /// "Remove from This Folder": the credential stays in its other folders (none: the top level).
    @discardableResult
    func removeFromFolder(_ id: UInt64, folder: String) async -> Bool {
        if let row = item(id), !row.folders.contains(folder) { return true }
        return await change("Remove from the folder") {
            try await service.removeItemFromFolder(id: id, folder: folder)
        } != nil
    }

    /// Save "Always ask me" or the environment. The owner check, when the change needs one, is
    /// the caller's (`ItemDetailModel`): the core does not check the owner.
    @discardableResult
    func setItemOptions(id: UInt64, alwaysAsk: Bool? = nil, environment: CredentialEnvironment? = nil) async -> Bool {
        await change("Save the options") {
            try await service.setItemOptions(id: id, alwaysAsk: alwaysAsk, environment: environment)
        } != nil
    }

    // MARK: Favorites

    var favoriteIDs: [UInt64] {
        guard let vault else { return [] }
        return settings.favorites(vaultID: vault.id)
    }

    func isFavorite(_ id: UInt64) -> Bool { favoriteIDs.contains(id) }

    /// The favorite credentials that are not archived, in the order the owner added them: the
    /// Favorites row of the Vault root and its list.
    var favoriteItems: [ItemRow] { VaultQuery.favorites(items, ids: favoriteIDs) }

    func toggleFavorite(_ id: UInt64) {
        guard let vault else { return }
        settings.toggleFavorite(id, vaultID: vault.id)
    }

    // MARK: Secrets for a human

    /// The value of a secret field, after the owner check. nil when the owner did not confirm or
    /// the core refused; the core's message goes to `alert`.
    /// The value is nil, too, when the vault locked, went to the background, changed, or dropped
    /// its revealed values during the check or the call: such a value never reaches the screen.
    func releaseSecret(itemID: UInt64, field: String, reason: String) async -> String? {
        guard let session = currentSession else { return nil }
        return await releaseSecret(itemID: itemID, field: field, reason: reason, in: session)
    }

    private func releaseSecret(itemID: UInt64, field: String, reason: String, in session: Session) async -> String? {
        guard holdsSecret(session), await gate.confirm(reason: reason), holdsSecret(session) else { return nil }
        do {
            let value = try await service.reveal(id: itemID, field: field)
            return holdsSecret(session) ? value : nil
        } catch {
            if holdsSecret(session) { report(error) }
            return nil
        }
    }

    /// Copy a field. A plain one at once; a secret one after the owner check, and only while the
    /// session that asked holds it: a lock, the background, another vault, or a drop of revealed
    /// values during the check or the read leaves the pasteboard alone.
    func copy(_ field: FieldView, of title: String, itemID: UInt64) async {
        guard field.secret else {
            hooks.copy(field.value ?? "", false)
            return
        }
        guard let session = currentSession else { return }
        await copySecretField(field, of: title, itemID: itemID, in: session)
    }

    private func copySecretField(_ field: FieldView, of title: String, itemID: UInt64, in session: Session) async {
        let reason = "Copy the \(VaultText.phrase(field.label)) of “\(title)”"
        guard let value = await releaseSecret(itemID: itemID, field: field.name, reason: reason, in: session)
        else { return }
        copySecret(value, in: session)
    }

    /// Put a secret read in `session` on the pasteboard, if the session still holds it. The last
    /// check before the pasteboard changes. True when it was copied.
    @discardableResult
    func copySecret(_ value: String, in session: Session) -> Bool {
        guard holdsSecret(session) else { return false }
        hooks.copy(value, true)
        return true
    }

    /// Copy a value that is not in the vault, for example a generated password. It is marked
    /// secret, so it expires, but it needs no owner check: nothing leaves the vault.
    func copyGenerated(_ value: String) {
        hooks.copy(value, true)
    }

    /// Copy a plain value, such as the variable of a credential.
    func copyPlain(_ value: String) {
        hooks.copy(value, false)
    }

    /// Copy the username of a row (plain).
    func copyUsername(_ item: ItemRow) {
        guard !item.subtitle.isEmpty else { return }
        hooks.copy(item.subtitle, false)
    }

    /// Copy the main secret of an item (its password, token, or key), after the owner check.
    func copyMainSecret(_ item: ItemRow) async {
        guard let session = currentSession else { return }
        let detail: ItemDetail
        do {
            detail = try await service.item(id: item.id)
        } catch {
            if holdsSecret(session) { report(error) }
            return
        }
        guard holdsSecret(session), let field = Self.mainSecret(of: detail) else { return }
        await copySecretField(field, of: item.title, itemID: item.id, in: session)
    }

    /// The secret that a swipe or a context menu copies.
    static func mainSecret(of detail: ItemDetail) -> FieldView? {
        let roles: [FieldRole] = [.password, .token, .privateKey]
        return detail.fields.first { $0.secret && roles.contains($0.role) }
            ?? detail.fields.first { $0.secret && $0.role != .totp }
    }

    /// The label of the main secret of a kind, for the swipe button.
    static func mainSecretLabel(_ kind: ItemKind) -> String {
        switch kind {
        case .login, .database: "Password"
        case .apiKey: "Token"
        case .sshKey: "Private key"
        case .custom: "Secret"
        }
    }

    // MARK: Sync

    /// Start the sync loop: a sync now, then a long poll while the vault is unlocked and the app
    /// active. A local vault does not sync.
    func startSync() {
        guard isUnlocked, !isSuspended, !isInBackground, vault?.syncs == true, syncTask == nil else { return }
        syncGeneration += 1
        let generation = syncGeneration
        syncTask = Task { [weak self] in
            await self?.syncLoop()
            guard let self, self.syncGeneration == generation else { return }
            self.syncTask = nil
        }
    }

    func stopSync() {
        syncGeneration += 1
        syncTask?.cancel()
        syncTask = nil
    }

    var isSyncLoopRunning: Bool { syncTask != nil }

    private func syncLoop() async {
        var backoff = timing.firstBackoff
        var needsSync = true
        while !Task.isCancelled, isUnlocked {
            do {
                if needsSync {
                    try await runSync()
                    needsSync = false
                    if let state = syncStatus?.state, Self.waitsForOwner(state) { return }
                }
                if Task.isCancelled { return }
                needsSync = try await service.syncWait(timeout: timing.waitTimeout)
                backoff = timing.firstBackoff
            } catch {
                if Task.isCancelled { return }
                if let error = error as? VaultError {
                    if error.code == .locked { return }
                    if error.code == .busy {
                        needsSync = true
                        try? await Task.sleep(for: timing.firstBackoff)
                        continue
                    }
                }
                if let status = try? await service.syncStatus(), !Task.isCancelled { syncStatus = status }
                if Task.isCancelled { return }
                if let state = syncStatus?.state, Self.waitsForOwner(state) { return }
                try? await Task.sleep(for: backoff)
                backoff = min(backoff * 2, timing.maxBackoff)
                needsSync = true
            }
        }
    }

    /// A state that a sync cannot leave on its own: the owner acts in Settings.
    static func waitsForOwner(_ state: SyncStatus.State) -> Bool {
        switch state {
        case .needsPassphrase, .removed, .damaged, .staleCopy, .forkedCopy, .off: true
        // `waitsForDevice`: another device of the account syncs, then this iPhone goes on.
        case .never, .ok, .offline, .busy, .pending, .waitsForDevice, .error: false
        }
    }

    /// One sync, wrapped so iOS does not suspend the app inside the vault write. Reloads and
    /// publishes when the merge changed something.
    private func runSync() async throws {
        guard let target = vault, isUnlocked, !isSuspended, !isInBackground else { return }
        let targetID = target.id
        let epoch = sessionEpoch
        let end = hooks.beginBackgroundWork("Sync the vault")
        isSyncing = true
        defer {
            isSyncing = false
            end()
        }
        let before = syncStatus
        let status: SyncStatus
        do {
            status = try await service.sync()
        } catch {
            guard isCurrentSession(vaultID: targetID, epoch: epoch), !Task.isCancelled else { throw error }
            let code = (error as? VaultError)?.code
            if code != .busy, let fresh = try? await service.syncStatus(),
                isCurrentSession(vaultID: targetID, epoch: epoch) {
                syncStatus = fresh
            }
            // The iCloud merge can commit locally before the provider rejects publication.
            // Its error status need not include a merge count. Refresh the local rows and
            // AutoFill identities, but never after a lock, cancellation, or selection change.
            if target.isICloud, code != .busy, code != .locked, code != .cancelled, !Task.isCancelled,
                isCurrentSession(vaultID: targetID, epoch: epoch) {
                await reloadAndPublish(vaultID: targetID, epoch: epoch)
            }
            throw error
        }
        guard isCurrentSession(vaultID: targetID, epoch: epoch), !Task.isCancelled else { return }
        syncStatus = status
        if Self.merged(status, since: before) { await reloadAndPublish(vaultID: targetID, epoch: epoch) }
    }

    /// Whether a sync brought changes: the merge or the version moved.
    static func merged(_ status: SyncStatus, since before: SyncStatus?) -> Bool {
        guard let merged = status.merged else { return false }
        guard let before else { return true }
        return status.version != before.version || merged != before.merged
    }

    /// "Sync now" in Settings and on the status capsule.
    func syncNow() async {
        guard isUnlocked, vault?.syncs == true else { return }
        do {
            try await runSync()
        } catch let error as VaultError where error.code == .busy {
        } catch {
            if syncStatus == nil { alert = error.localizedDescription }
        }
        if syncTask == nil, let state = syncStatus?.state, !Self.waitsForOwner(state) { startSync() }
    }

    /// A sync 2 s after the last change, so several edits go in one push.
    func scheduleSync() {
        guard vault?.syncs == true else { return }
        debounceTask?.cancel()
        let delay = timing.saveDebounce
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, self.isUnlocked, !self.isSuspended else { return }
            try? await self.runSync()
        }
    }

    // MARK: Sync problems the owner solves

    /// The passphrase changed on a Mac: take the new one, and store it again for Face ID.
    func takeNewPassphrase(_ passphrase: String) async throws {
        guard let target = vault, isUnlocked, !isSuspended, !isInBackground else {
            throw VaultError(.locked, "Unlock the vault before you change its passphrase.")
        }
        let targetID = target.id
        let epoch = sessionEpoch
        let end = hooks.beginBackgroundWork("Take the new passphrase")
        defer { end() }
        let change = try await service.takeNewPassphrase(passphrase)
        // A rekey can finish before publication is cancelled by a selection change. Store the
        // new passphrase for its original vault, even when another vault is selected now.
        // Read the registry again so a removed vault cannot get a new keychain entry.
        if change.rekeyed, let fresh = try? await service.info(),
            fresh.vaults.contains(where: { $0.id == targetID }), settings.faceIDUnlock(vaultID: targetID) {
            try? passphraseStore.save(passphrase, vaultID: targetID)
        }
        guard isCurrentSession(vaultID: targetID, epoch: epoch) else { return }
        syncStatus = change.status
        await reloadAndPublish(vaultID: targetID, epoch: epoch)
        guard isCurrentSession(vaultID: targetID, epoch: epoch) else { return }
        startSync()
    }

    private func isCurrentSession(vaultID: String, epoch: Int) -> Bool {
        vault?.id == vaultID && sessionEpoch == epoch && isUnlocked && !isSuspended && !isInBackground && !Task.isCancelled
    }

    /// Each read belongs to the captured vault session.
    private func reloadAndPublish(vaultID: String, epoch: Int) async {
        do {
            let rows = try await service.items(archived: .all)
            guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
            items = rows
            itemsVersion += 1
        } catch {
            guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
            report(error)
            return
        }
        let folderResult: Result<[Folder], VaultError>?
        do {
            folderResult = .success(try await service.folders())
        } catch let error as VaultError where Self.lacksFolders(error) {
            folderResult = .failure(error)
        } catch {
            folderResult = nil
        }
        guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
        switch folderResult {
        case .success(let fresh)?:
            folders = fresh
            hasFolders = true
        case .failure?:
            folders = []
            hasFolders = false
        case nil: break
        }
        let report = try? await service.watchtower()
        guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
        if let report { watchtower = report }
        let identities = try? await service.identitySet()
        guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
        if let identities { await hooks.replaceIdentities(identities, vaultID) }
    }

    /// Keep the relay copy after a stale or forked copy.
    func useRelayCopy() async throws {
        let end = hooks.beginBackgroundWork("Use the relay copy")
        defer { end() }
        syncStatus = try await service.useRelayCopy()
        await reloadAndPublish()
        startSync()
    }

    func devices() async throws -> [RelayDevice] {
        try await service.devices()
    }

    // MARK: Face ID unlock

    /// Turn on "Unlock with Face ID": check the passphrase, then store it behind Face ID.
    func enableFaceIDUnlock(passphrase: String) async throws {
        guard let vault else { return }
        guard try await service.checkPassphrase(passphrase) else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        try passphraseStore.save(passphrase, vaultID: vault.id)
        settings.setFaceIDUnlock(true, vaultID: vault.id)
        faceIDNeedsRepair = false
    }

    func disableFaceIDUnlock() {
        guard let vault else { return }
        passphraseStore.remove(vaultID: vault.id)
        settings.setFaceIDUnlock(false, vaultID: vault.id)
    }

    // MARK: Removing the vault

    /// Remove the selected vault from this iPhone. Throws the core's error (`relay_unreachable`,
    /// `locked`) so the screen can offer "Remove anyway".
    func removeVault(force: Bool) async throws {
        guard let vault else { return }
        let end = hooks.beginBackgroundWork("Remove the vault")
        defer { end() }
        stopSync()
        debounceTask?.cancel()
        debounceTask = nil
        // A publish, a sync, or a reveal that runs now belongs to a vault that may be gone when it
        // ends: none of them may reach QuickType or the screen after the removal.
        endSession()
        revealEpoch += 1
        _ = try await service.removeVault(id: vault.id, force: force)
        // The core dropped the questions of every vault.
        questions?.vaultDidLock()
        agents?.vaultDidLock()
        passphraseStore.remove(vaultID: vault.id)
        settings.forget(vaultID: vault.id)
        isUnlocked = false
        items = []
        watchtower = nil
        folders = []
        syncStatus = nil
        endSession()
        revealEpoch += 1
        itemsVersion += 1
        // After the state is closed, so no publish of the removed vault can queue behind it.
        await hooks.removeAllIdentities()
        await start()
    }

    /// A join finished: the new vault is selected and unlocked.
    func didJoin() async {
        stopSync()
        await start()
    }
}

/// The messages of one `VaultModel.capturingAlert`. Only the main actor reads and writes them.
private final class CapturedAlerts: @unchecked Sendable {
    var messages: [String] = []
}

/// The capture of the current task, if it runs in `VaultModel.capturingAlert`.
private enum AlertCapture {
    @TaskLocal static var current: CapturedAlerts?
}

// MARK: - AutoFill identities

/// The AutoFill identities of iOS as one wanted state, written one call at a time.
///
/// Each `replace` and `removeAll` sets the state that iOS should hold, in the order of the calls.
/// One worker writes the newest wanted state: a request that a newer one overtook before its write
/// is never written, and a write that ran when a newer request came is followed by the newer one.
///
/// A removal is an obligation (`isClearPending`): iOS may still hold the identities of a vault
/// that left this iPhone. It ends only when the store answers that an empty state, or a full
/// replacement asked for after the removal, was written. A replacement that fails while the
/// obligation is open (busy, refused, no answer) is not given up: the empty state is written
/// instead, then the replacement once more. A busy store is tried again; a removal that is owed
/// is tried while the store is busy or refuses it, until it is written or a newer request
/// overtakes it.
///
/// The store of iOS can take long to answer, or not answer at all (seen in the Simulator). A write
/// without an answer after `Store.timeout` no longer holds up the next one, but it may still land
/// later: when it does, the newest state is written again, and a late replacement from before a
/// removal opens the obligation again. At most `maxStrays` such writes wait at a time.
@MainActor
final class AutoFillIdentityPublisher {
    /// The identity store of iOS (`CredentialIdentitySync`), so tests can pass their own.
    struct Store: Sendable {
        var replace: @Sendable (IdentitySet, String) async throws -> Void
        var removeAll: @Sendable () async throws -> Void
        /// Whether an error says that the store is busy, so the same write may be tried again.
        var isBusy: @Sendable (any Error) -> Bool
        /// The wait before try `attempt` + 1 of a busy or refused write: 0.2 s, doubled up to 3.2 s.
        var pause: @Sendable (_ attempt: Int) async -> Void = { attempt in
            try? await Task.sleep(for: .milliseconds(200 << min(max(attempt - 1, 0), 4)))
        }
        /// How long one write, and the wait of one `removeAll`, may take. Ends early when cancelled.
        var timeout: @Sendable () async -> Void = { try? await Task.sleep(for: .seconds(10)) }
    }

    enum Wanted: Equatable, Sendable {
        case identities(IdentitySet, vaultID: String)
        case empty
    }

    /// The failed tries after which a waiting `removeAll` hears that the store is not empty yet,
    /// and a busy replacement is given up.
    static let quickTries = 4
    /// The writes without an answer that may wait at a time. With as many, no write starts until
    /// one of them answers: a store that never answers does not gather calls.
    static let maxStrays = 3

    private enum Attempt {
        case written, refused, busy, timedOut
    }

    /// One call to the store: what it writes, and the generation that it was started for.
    private struct Write {
        let generation: Int
        let target: Wanted
    }

    private let store: Store
    private var wanted: Wanted?
    /// Bumped by each request, and by each write again after a late write landed.
    private(set) var generation = 0
    /// The newest generation that is done: its state was written, or given up.
    private var settled = 0
    /// The generation of the newest removal.
    private var removal = 0
    /// iOS may still hold identities that a removal took away: no empty state, and no full
    /// replacement asked for after the removal, was written since, or an older one landed late.
    private(set) var isClearPending = false
    /// The calls started so far, which numbers them.
    private var calls = 0
    /// The calls without an answer yet, by number; `strays` holds those that ran out of time.
    private var unanswered: [Int: Write] = [:]
    private var strays: Set<Int> = []
    private var worker: Task<Void, Never>?
    private var waiters: [FirstAnswer<Bool>] = []

    init(store: Store) {
        self.store = store
    }

    /// No write runs, waits, or may still land.
    var isIdle: Bool { worker == nil && strays.isEmpty }

    /// Replace every identity of Apassy with those of `vaultID`. Returns at once: the write runs
    /// in the order of the requests.
    func replace(_ identities: IdentitySet, vaultID: String) {
        submit(.identities(identities, vaultID: vaultID))
    }

    /// Remove every identity of Apassy. True once iOS holds none of the identities that were
    /// wanted before: this removal, or a newer full replacement, was written, and no older write
    /// can still land. False when the store refused or was busy `quickTries` times, or did not
    /// answer within `Store.timeout`; the removal stays owed and goes on in the background.
    @discardableResult
    func removeAll() async -> Bool {
        submit(.empty)
        let answer = FirstAnswer<Bool>()
        waiters.append(answer)
        let timeout = store.timeout
        let deadline = Task { [weak self, answer] in
            await timeout()
            guard !Task.isCancelled else { return }
            self?.answer(answer, false)
        }
        let removed = await answer.wait()
        deadline.cancel()
        return removed
    }

    private func submit(_ state: Wanted) {
        generation += 1
        wanted = state
        if state == .empty {
            removal = generation
            isClearPending = true
        }
        startWorker()
    }

    /// A state waits for its write, or a removal is owed.
    private var hasWork: Bool {
        wanted != nil && (settled < generation || isClearPending)
    }

    private func startWorker() {
        guard worker == nil, hasWork, strays.count < Self.maxStrays else { return }
        worker = Task { [weak self] in await self?.run() }
    }

    private func run() async {
        // The newest replacement failed while a removal is owed: the empty state goes first.
        var fallback = false
        while hasWork, strays.count < Self.maxStrays, let newest = wanted {
            let mine = generation
            let target: Wanted = isClearPending && fallback ? .empty : newest
            guard let attempt = await write(target, generation: mine) else {
                // A newer request overtook it while it waited to try again.
                fallback = false
                continue
            }
            switch attempt {
            case .written:
                fallback = false
                // After the empty state of a fallback, the replacement is tried once more.
                if target == newest { settled = max(settled, mine) }
            case .refused, .busy, .timedOut:
                if isClearPending {
                    // Never give up while a removal is owed: a failed replacement falls back to
                    // the empty state, a removal without an answer is written again.
                    fallback = target != .empty
                } else {
                    // A replacement is a hint list: the next change writes it again.
                    settled = max(settled, mine)
                }
            }
        }
        worker = nil
    }

    /// Write `target`. A replacement is tried again while the store is busy, up to `quickTries`
    /// times; a removal that is owed while the store is busy or refuses it, without end. nil when
    /// a newer request overtook it while it waited to try again.
    private func write(_ target: Wanted, generation mine: Int) async -> Attempt? {
        var tries = 0
        while true {
            let attempt = await call(target, generation: mine)
            guard attempt == .busy || attempt == .refused else { return attempt }
            tries += 1
            if target == .empty && isClearPending {
                // The caller hears it; the removal goes on.
                if tries == Self.quickTries { answerWaiters(false) }
            } else if attempt == .refused || tries >= Self.quickTries {
                return attempt
            }
            await store.pause(tries)
            if generation != mine { return nil }
        }
    }

    /// One call to the store, or `timedOut` when it does not answer in time. The call goes on
    /// then, and its answer still counts (`answered`).
    private func call(_ target: Wanted, generation mine: Int) async -> Attempt {
        calls += 1
        let number = calls
        unanswered[number] = Write(generation: mine, target: target)
        let store = store
        let answer = FirstAnswer<Attempt>()
        Task { [weak self] in
            let attempt: Attempt
            do {
                switch target {
                case .identities(let identities, let vaultID): try await store.replace(identities, vaultID)
                case .empty: try await store.removeAll()
                }
                attempt = .written
            } catch {
                attempt = store.isBusy(error) ? .busy : .refused
            }
            answer.give(attempt)
            self?.answered(number, attempt)
        }
        let timer = Task { [weak self] in
            await store.timeout()
            guard !Task.isCancelled, answer.give(.timedOut) else { return }
            self?.strays.insert(number)
        }
        let attempt = await answer.wait()
        timer.cancel()
        return attempt
    }

    /// The store answered call `number`, in time or late. What it wrote is what iOS holds now.
    private func answered(_ number: Int, _ attempt: Attempt) {
        guard let write = unanswered.removeValue(forKey: number) else { return }
        let late = strays.remove(number) != nil
        if attempt == .written {
            switch write.target {
            case .empty:
                isClearPending = false
            case .identities:
                // A full replacement: it clears a removal asked for before it, and brings back
                // the identities of a removal asked for after it.
                isClearPending = write.generation < removal
            }
            // A newer call started after this late one, which may have replaced what it wrote:
            // write the newest state again.
            if late, calls > number { generation += 1 }
        }
        answerIfClear()
        startWorker()
    }

    /// Answer the waiting removals once iOS holds none of the removed identities, and no older
    /// replacement can still land.
    private func answerIfClear() {
        guard !waiters.isEmpty, !isClearPending,
            !unanswered.values.contains(where: { $0.target != .empty && $0.generation < removal })
        else { return }
        answerWaiters(true)
    }

    private func answerWaiters(_ removed: Bool) {
        let all = waiters
        waiters = []
        for waiter in all { waiter.give(removed) }
    }

    private func answer(_ waiter: FirstAnswer<Bool>, _ removed: Bool) {
        waiters.removeAll { $0 === waiter }
        waiter.give(removed)
    }
}

/// The first of several answers; the later ones are dropped.
@MainActor
private final class FirstAnswer<Value: Sendable> {
    private var value: Value?
    private var continuation: CheckedContinuation<Value, Never>?

    /// True when this was the first answer.
    @discardableResult
    func give(_ answer: Value) -> Bool {
        guard value == nil else { return false }
        value = answer
        continuation?.resume(returning: answer)
        continuation = nil
        return true
    }

    func wait() async -> Value {
        if let value { return value }
        return await withCheckedContinuation { continuation = $0 }
    }
}
