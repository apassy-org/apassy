import ApassyVaultKit
import Foundation
import Observation

/// The vault on this iPhone: which vault is selected, the lock, the items, the relay sync, and the
/// actions on items. Everything goes through `VaultService`; secrets are never kept here, only
/// the rows (titles, usernames, websites) while the vault is unlocked.
///
/// More vaults can be open beside the active one (`openVault`), each with its own passphrase or
/// Face ID. `vault`, `items`, and `folders` are of the active vault, `others` holds the rest, and
/// `activateVault` changes places. An item ID is a number of its vault, so every call that waits
/// keeps the vault that it was made for (`Target`, `Reading`, `Session`). A lock, the background,
/// and the auto-lock close all of them; only the home vault opens again by itself.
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
    // The other open vaults.
    /// The home vault while another open one is active; nil while the home vault is active.
    private var awayFrom: String?
    /// The open vaults beside the active one, by ID: rows and folders only.
    private(set) var others: [String: LibraryVault] = [:]
    /// Which open vaults the library lists. It opens, closes, and activates nothing.
    var vaultFilter = VaultFilter.all
    /// The vaults that open now (`openVault`).
    private(set) var openingVaults: Set<String> = []
    /// Why the last sync of an open vault beside the active one failed, by vault ID.
    private(set) var otherSyncErrors: [String: String] = [:]
    /// The switch of the active vault that runs now.
    private var activation: Task<Bool, Never>?
    /// A credential moves between two vaults (`beginTransferSyncPause`): no automatic sync runs now.
    private(set) var isSyncPaused = false
    /// The source vaults that must not sync until the destination of their transfer did
    /// (`holdTransferSource`). In memory only, with vault IDs: a lock and the background keep them,
    /// the end of the app does not.
    private var transferHolds: [TransferHold] = []
    /// The vaults with a change that no finished sync has sent yet.
    private var unsentChanges: Set<String> = []
    /// The source of a transfer did not sync after its destination did. The next sync tries again.
    private var sourceSyncFailure: TransferSyncFailure?
    /// `retryTransferSync` runs.
    private(set) var isRetryingTransferSync = false
    /// The stored passphrase of these vaults did not open them: the next typed one is stored.
    @ObservationIgnored private var storedPassphraseFailed: Set<String> = []
    /// The core may hold vaults open that the model dropped when the app left (`dropOtherVaults`).
    @ObservationIgnored private var mustCloseOthers = false
    /// Bumped when the open vaults close: a lock, the background, a removal. `sessionEpoch` also
    /// ends with a switch of the active vault, which closes none.
    @ObservationIgnored private var openEpoch = 0
    /// Bumped when rows that were read before must not show any more.
    @ObservationIgnored private var contentEpoch = 0
    @ObservationIgnored private var syncsInFlight = 0
    @ObservationIgnored private var syncWaiters: [CheckedContinuation<Void, Never>] = []
    /// The open vaults that the pause of a transfer is for (`openEpoch`).
    @ObservationIgnored private var transferEpoch = 0
    @ObservationIgnored private var nextTransferHold = 0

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
    /// The service without a vault: the start, the lock, and which vaults are open.
    @ObservationIgnored private let base: any VaultService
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
    /// The vault locked: the steps and the answers of the requests through Apassy Connect end.
    @ObservationIgnored var onRequestsEnd: (@MainActor () -> Void)?
    /// The agents of the Macs (`AgentsModel`): a lock drops them, an open reads them again.
    @ObservationIgnored weak var agents: AgentsModel?
    /// The Face ID of a Face ID unlock, for the questions of the other vaults; it holds no
    /// passphrase, and ends when they are read.
    @ObservationIgnored private var pendingReads: (any PassphraseReads)?

    init(
        service: any VaultService, settings: VaultSettings, gate: OwnerGate, passphraseStore: any PassphraseStore,
        hooks: Hooks = Hooks(), timing: Timing = Timing()
    ) {
        base = service
        self.settings = settings
        self.gate = gate
        self.passphraseStore = passphraseStore
        self.hooks = hooks
        self.timing = timing
    }

    var vaults: [VaultEntry] { info?.vaults ?? [] }
    /// The active vault: the home vault until `activateVault` makes another open one active.
    var vault: VaultEntry? { info?.selectedVault }
    /// The vault of the lock screen and of AutoFill.
    var homeVaultID: String? { awayFrom ?? vault?.id }
    /// The active vault changes now: no secret is read and no sync starts until it is done.
    var isActivating: Bool { activation != nil }

    /// The service of the active vault. It stays with that vault: a call through a service that was
    /// taken before a switch never reaches the vault that is active then.
    var service: any VaultService {
        guard let vault else { return base }
        return base.bound(to: vault.id)
    }

    var hasVault: Bool { !vaults.isEmpty }
    var activeItems: [ItemRow] { VaultQuery.active(items) }
    var folderTree: FolderTree { FolderTree(folders) }

    func item(_ id: UInt64) -> ItemRow? { items.first { $0.id == id } }

    // MARK: Start and the lock

    /// Read which vaults are on this iPhone. Selects the first one when none is selected.
    func start() async {
        while let activation { _ = await activation.value }
        do {
            var fresh = try await base.info()
            if fresh.selected == nil, let first = fresh.vaults.first {
                try await base.select(vaultID: first.id)
                fresh = try await base.info()
            }
            dropOtherVaults()
            if mustCloseOthers {
                // A start shows one vault: the home vault.
                if fresh.unlocked {
                    try await base.closeAdditionalVaults(id: nil)
                    fresh = try await base.info()
                }
                mustCloseOthers = false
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
        guard var fresh = try? await base.info() else { return }
        // The answer can be from before or during a switch, or from before the core closed the
        // other vaults. The model says which of the open vaults is active.
        if isUnlocked, awayFrom != nil || !others.isEmpty || mustCloseOthers, let active = vault?.id,
            fresh.vaults.contains(where: { $0.id == active })
        {
            fresh.selected = active
        }
        info = fresh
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
            try await base.unlock(passphrase: passphrase, keep: settings.lockAfter != .immediately)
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
            try await base.suspend()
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

    /// Make `vaultID` the home vault: a lock, then its lock screen. An open vault that is the active
    /// one for now locks too, and becomes the home vault.
    func select(vaultID: String) async {
        guard vaultID != homeVaultID else {
            // The home vault already: only the active one can be another.
            if vaultID != vault?.id { await activateVault(vaultID) }
            return
        }
        // The new vault tries Face ID first too, once it is the selected one.
        isSelecting = true
        triesFaceIDFirst = true
        defer { isSelecting = false }
        await lock()
        do {
            try await base.select(vaultID: vaultID)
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
        onRequestsEnd?()
        agents?.vaultDidLock()
        stopSync()
        debounceTask?.cancel()
        debounceTask = nil
        gate.cancel()
        revealEpoch += 1
        endSession()
        // Before the first await, so the lock screen is that of the home vault at once.
        dropOtherVaults()
        contentEpoch += 1
        vaultFilter = .all
        forgetTransferMessages()
        isUnlocked = false
        isSuspended = false
        leftAt = nil
        items = []
        watchtower = nil
        folders = []
        itemsVersion += 1
        try? await base.lock()
        mustCloseOthers = false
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
        dropOtherVaults()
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
            try? await base.lock()
            return
        }
        leftAt = timing.now()
        if settings.lockAfter == .immediately {
            await lock()
            return
        }
        do {
            try await base.suspend()
            isSuspended = true
            mustCloseOthers = false
        } catch {
            await lock()
        }
    }

    /// Lock when the app was away longer than the setting, else open the vault again with the
    /// kept passphrase and sync.
    private func reopen() async {
        guard !isInBackground, isUnlocked else { return }
        guard isSuspended else {
            if mustCloseOthers {
                // Back before the background closed anything: the other vaults close all the same.
                do {
                    try await base.closeAdditionalVaults(id: nil)
                } catch {
                    await lock()
                    return
                }
                guard !isInBackground, isUnlocked else { return }
                mustCloseOthers = false
                questions?.vaultDidOpen()
                agents?.vaultDidOpen()
                await readSyncStatus()
                await reload()
            }
            startSync()
            return
        }
        if settings.lockAfter == .immediately || settings.lockAfter.locks(leftAt: leftAt, now: timing.now()) {
            await lock()
            return
        }
        guard (try? await base.resume()) == true else {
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
        await readSyncStatus()
        await reload()
        startSync()
    }

    /// The sync state of the active vault, when a switch or the background dropped it.
    private func readSyncStatus() async {
        guard syncStatus == nil, let vault else { return }
        let epoch = sessionEpoch
        let status = try? await base.bound(to: vault.id).syncStatus()
        if syncStatus == nil, isCurrentSession(vaultID: vault.id, epoch: epoch) { syncStatus = status }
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

    // MARK: Several open vaults

    /// No lock, no background, and no removal since `epoch`: what was read may still show.
    private func isStillOpen(_ epoch: Int) -> Bool {
        openEpoch == epoch && isUnlocked && !isSuspended && !isInBackground
    }

    /// The vaults beside the home vault close, or closed: drop what was read from them, and show the
    /// home vault. Synchronous, before anything awaits. The core closes them with its lock, its
    /// suspend, or `closeAdditionalVaults` (`mustCloseOthers`).
    private func dropOtherVaults() {
        otherSyncErrors = [:]
        guard awayFrom != nil || !others.isEmpty || !openingVaults.isEmpty else { return }
        forgetTransferMessages(keeping: homeVaultID)
        mustCloseOthers = true
        openEpoch += 1
        contentEpoch += 1
        others = [:]
        if let home = awayFrom {
            awayFrom = nil
            info?.selected = home
            items = []
            folders = []
            watchtower = nil
            syncStatus = nil
            itemsVersion += 1
        }
        dropStaleFilter()
    }

    private func dropStaleFilter() {
        if case .vault(let id) = vaultFilter, id != vault?.id, others[id] == nil { vaultFilter = .all }
    }

    /// Unlock another vault beside the open ones. With a passphrase that one is used. Without one
    /// Face ID reads the stored passphrase, and `needsPassphrase` says that there is none that
    /// opens the vault. The passphrase goes to the core and is not kept. The active vault, the
    /// filter, and AutoFill stay as they are.
    func openVault(_ vaultID: String, passphrase: String? = nil) async -> VaultOpening {
        guard isStillOpen(openEpoch) else { return .cancelled }
        guard let entry = vaults.first(where: { $0.id == vaultID }) else {
            return .failed("This vault is not on this iPhone.")
        }
        guard !isVaultOpen(vaultID) else { return .opened }
        guard openingVaults.insert(vaultID).inserted else { return .cancelled }
        defer { openingVaults.remove(vaultID) }
        let epoch = openEpoch
        if let passphrase {
            guard !passphrase.isEmpty else { return .failed("Type the passphrase.") }
            switch await open(entry, passphrase: passphrase, epoch: epoch) {
            case .opened:
                storeForFaceID(passphrase, vaultID: vaultID)
                return .opened
            case .needsPassphrase: return .failed("The passphrase does not open this vault.")
            case let other: return other
            }
        }
        guard settings.faceIDUnlock(vaultID: vaultID), gate.biometry != .none,
            passphraseStore.hasPassphrase(vaultID: vaultID)
        else { return .needsPassphrase }
        let stored: String
        do {
            stored = try await passphraseStore.read(vaultID: vaultID, reason: "Unlock “\(entry.name)”")
        } catch let error as VaultError where error.code == .cancelled {
            return .cancelled
        } catch let error as VaultError where error.code == .locked {
            storedPassphraseFailed.insert(vaultID)
            return .needsPassphrase
        } catch {
            return .failed(error.localizedDescription)
        }
        guard isStillOpen(epoch) else { return .cancelled }
        let opening = await open(entry, passphrase: stored, epoch: epoch)
        // The passphrase changed on another device: the owner types the new one, which is stored.
        if opening == .needsPassphrase { storedPassphraseFailed.insert(vaultID) }
        return opening
    }

    /// Open a vault in the core and read its rows. It counts as open only with its rows: when they
    /// cannot be read it closes again. `needsPassphrase`: this passphrase does not open it.
    private func open(_ entry: VaultEntry, passphrase: String, epoch: Int) async -> VaultOpening {
        let end = hooks.beginBackgroundWork("Open the vault")
        defer { end() }
        do {
            try await base.openAdditionalVault(id: entry.id, passphrase: passphrase)
        } catch {
            guard isStillOpen(epoch) else { return .cancelled }
            switch (error as? VaultError)?.code {
            case .locked:
                // The core closed the active vault without the model.
                await closedByCore()
                return .cancelled
            case .wrongPassphrase: return .needsPassphrase
            default: return .failed(error.localizedDescription)
            }
        }
        // After a lock or the background the core closes it with the others.
        guard isStillOpen(epoch) else { return .cancelled }
        let service = base.bound(to: entry.id)
        do {
            let rows = try await service.items(archived: .all)
            var folders: [Folder] = []
            do {
                folders = try await service.folders()
            } catch let error as VaultError where Self.lacksFolders(error) {}
            guard isStillOpen(epoch) else { return .cancelled }
            others[entry.id] = LibraryVault(id: entry.id, name: entry.name, items: rows, folders: folders)
        } catch {
            guard isStillOpen(epoch) else { return .cancelled }
            do {
                try await base.closeAdditionalVaults(id: entry.id)
            } catch {
                // It may still be open, and nothing shows it: close everything.
                await lock()
            }
            return .failed(error.localizedDescription)
        }
        // The unlock opened its questions and the feed of its Macs too.
        if let questions { Task { await questions.refresh() } }
        agents?.vaultDidOpen()
        Task { [weak self] in await self?.syncOther(entry.id) }
        return .opened
    }

    /// "Unlock with Face ID" is on for the vault, and its stored passphrase is gone or did not open
    /// it: store the one that did.
    private func storeForFaceID(_ passphrase: String, vaultID: String) {
        guard settings.faceIDUnlock(vaultID: vaultID), gate.biometry != .none,
            storedPassphraseFailed.contains(vaultID) || !passphraseStore.hasPassphrase(vaultID: vaultID)
        else { return }
        try? passphraseStore.save(passphrase, vaultID: vaultID)
        storedPassphraseFailed.remove(vaultID)
    }

    /// Make an open vault the active one: the vault of `items`, of the owner check, of the sync, and
    /// of the calls without a vault ID. Every open vault stays open, and AutoFill keeps the home
    /// vault. True when it is the active one. False when it is closed, while an owner check runs,
    /// while a credential moves, and when the core refused; the message is reported then.
    @discardableResult
    func activateVault(_ vaultID: String) async -> Bool {
        while let activation { _ = await activation.value }
        guard isStillOpen(openEpoch) else { return false }
        guard vault?.id != vaultID else { return true }
        guard others[vaultID] != nil, !gate.isChecking, !isSyncPaused else { return false }
        let task = Task { await switchActive(to: vaultID) }
        activation = task
        return await task.value
    }

    private func switchActive(to vaultID: String) async -> Bool {
        guard let leaving = vault else {
            activation = nil
            return false
        }
        // The session ends first: no secret of the vault that leaves arrives after this, and no
        // passphrase is checked against the wrong vault.
        hooks.endFaceIDWindow()
        let hasUnsent = debounceTask != nil || isSyncing
        stopSync()
        debounceTask?.cancel()
        debounceTask = nil
        gate.cancel()
        revealEpoch += 1
        endSession(closes: false)
        let epoch = openEpoch
        var failure: (any Error)?
        do {
            try await base.activateVault(id: vaultID)
        } catch {
            failure = error
        }
        // No await from here to the end of the switch.
        activation = nil
        guard isStillOpen(epoch) else { return false }
        if let failure {
            report(failure)
            startSync()
            if hasUnsent { scheduleSync() }
            return false
        }
        guard let next = others[vaultID] else { return false }
        let home = homeVaultID
        others[vaultID] = nil
        others[leaving.id] = LibraryVault(id: leaving.id, name: leaving.name, items: items, folders: folders)
        info?.selected = vaultID
        awayFrom = home == vaultID ? nil : home
        items = next.items
        folders = next.folders
        watchtower = nil
        syncStatus = nil
        otherSyncErrors[vaultID] = nil
        itemsVersion += 1
        // The core ended a prepared answer with the switch.
        questions?.vaultDidOpen()
        agents?.vaultDidOpen()
        startSync()
        Task { [weak self] in
            await self?.readSyncStatus()
            await self?.reload()
            if hasUnsent { await self?.syncOther(leaving.id) }
        }
        return true
    }

    /// Lock one vault and leave the others open. The home vault closes with `lock` only
    /// (`canCloseVault`); it gets active when the vault that closes was.
    func closeVault(_ vaultID: String) async {
        while let activation { _ = await activation.value }
        guard canCloseVault(vaultID), !isSyncPaused else { return }
        if vault?.id == vaultID {
            guard let home = homeVaultID, await activateVault(home) else { return }
        }
        guard others[vaultID] != nil else { return }
        others[vaultID] = nil
        otherSyncErrors[vaultID] = nil
        dropStaleFilter()
        let epoch = openEpoch
        do {
            try await base.closeAdditionalVaults(id: vaultID)
        } catch {
            // It may still be open, and nothing shows it: close everything.
            if isStillOpen(epoch) { await lock() }
        }
    }

    // MARK: The sync around a transfer

    /// Stop the automatic sync while a credential moves to another vault, so that the copy reaches
    /// the other devices before the delete of the source. Waits for a switch of the active vault and
    /// for each sync that runs, and refuses a switch until the pause ends. Throws `locked` when the
    /// vaults closed and `busy` while another transfer is not done; the caller has no pause then.
    /// After it returned, call `endTransferSyncPause` in every case.
    func beginTransferSyncPause() async throws {
        while let activation { _ = await activation.value }
        guard !isSyncPaused else {
            throw VaultError(.busy, "Another credential is moving now. Try again in a moment.")
        }
        guard isStillOpen(openEpoch) else { throw VaultError(.locked, "Unlock the vault first.") }
        let epoch = openEpoch
        isSyncPaused = true
        transferEpoch = epoch
        // First the syncs that run, with their rows; the pause lets no new one start.
        await syncsToEnd()
        debounceTask?.cancel()
        debounceTask = nil
        stopSync()
        guard isStillOpen(epoch) else {
            endTransferSyncPause()
            throw VaultError(.locked, "Apassy locked meanwhile. Unlock it, then try again.")
        }
    }

    /// Whether `syncForTransfer` can sync the vault now: a vault in iCloud Drive syncs only while it
    /// is the active one. True for a vault that does not sync. Ask before the transfer.
    func canSyncForTransfer(_ vaultID: String) -> Bool {
        guard isVaultOpen(vaultID), let entry = vaults.first(where: { $0.id == vaultID }) else { return false }
        return !entry.isICloud || vaultID == vault?.id
    }

    /// Sync one open vault during the pause: first the destination, then the source. Returns once
    /// its changes are on the relay or in iCloud Drive, or at once for a vault on this iPhone only.
    /// Throws in every other case, with the vault and the reason in the message
    /// (`transferSyncFailure`). A held source throws `busy`: its delete never goes ahead of a copy
    /// that did not leave this iPhone.
    func syncForTransfer(_ vaultID: String) async throws {
        guard isSyncPaused else { throw VaultError(.internal, "The sync is not paused.") }
        guard syncsInFlight == 0 else { throw VaultError(.busy, "The other vault still syncs.") }
        // Also after a lock and a new unlock: this transfer knows nothing of the vaults that are open now.
        guard isStillOpen(transferEpoch), isVaultOpen(vaultID),
            let entry = vaults.first(where: { $0.id == vaultID })
        else { throw VaultError(.locked, "Apassy locked meanwhile. Unlock both vaults to sync them.") }
        if isSyncHeld(vaultID) {
            throw VaultError(.busy, "“\(entry.name)” waits: the destination of its move is not synced yet.")
        }
        try await transferSync(entry)
    }

    /// Hold the source before the move is written: it does not sync until the destination did, also
    /// after the pause, a lock, or the background. Every other vault syncs as always. Call it in the
    /// pause. Call the answer when the move changed nothing; else the sync of the destination ends
    /// the hold (`didSync`). A destination that does not sync has nothing to wait for.
    ///
    /// Throws `busy` when an earlier move still waits in the other direction, or in a chain: two
    /// vaults must never wait for each other.
    func holdTransferSource(_ sourceID: String, until destinationID: String) throws -> @MainActor () -> Void {
        guard isSyncPaused else { throw VaultError(.internal, "The sync is not paused.") }
        guard isStillOpen(transferEpoch), isVaultOpen(sourceID), isVaultOpen(destinationID),
            let destination = vaults.first(where: { $0.id == destinationID })
        else { throw VaultError(.locked, "Apassy locked meanwhile. Unlock both vaults, then try again.") }
        guard !transferHolds.contains(where: { $0.destinationID == sourceID || $0.sourceID == destinationID }) else {
            throw VaultError(.busy, "An earlier move of these vaults is not synced yet. Sync it, then try again.")
        }
        guard destination.syncs else { return {} }
        nextTransferHold += 1
        let number = nextTransferHold
        transferHolds.append(TransferHold(number: number, sourceID: sourceID, destinationID: destinationID))
        return { [weak self] in self?.transferHolds.removeAll { $0.number == number } }
    }

    /// The vault is the source of a transfer whose destination is not synced yet.
    func isSyncHeld(_ vaultID: String) -> Bool {
        transferHolds.contains { $0.sourceID == vaultID }
    }

    /// End the pause: every open vault syncs as always, but not a held source. Nothing happens
    /// without a pause.
    func endTransferSyncPause() {
        guard isSyncPaused else { return }
        isSyncPaused = false
        startSync()
        for id in others.keys.sorted() {
            Task { [weak self] in await self?.syncOther(id) }
        }
    }

    /// The vault of a transfer that is not synced since; nil once it syncs, and while Apassy is
    /// locked. A held source stays held through a lock, so this shows again after the unlock.
    var transferSyncFailure: TransferSyncFailure? {
        guard isUnlocked else { return nil }
        for hold in transferHolds where !isSyncPaused || hold.reason != nil {
            guard let entry = vaults.first(where: { $0.id == hold.destinationID }) else { continue }
            return syncFailure(of: entry, reason: otherSyncErrors[entry.id] ?? hold.reason)
        }
        guard let failure = sourceSyncFailure, let entry = vaults.first(where: { $0.id == failure.vaultID }) else {
            return nil
        }
        // The source can have closed since.
        return syncFailure(of: entry, reason: failure.reason)
    }

    private func syncFailure(of entry: VaultEntry, reason: String?) -> TransferSyncFailure {
        let sources = transferHolds.filter { $0.destinationID == entry.id }.map(\.sourceID)
        return TransferSyncFailure(
            vaultID: entry.id, vaultName: entry.name,
            waitingVaultName: vaults.first { sources.contains($0.id) && $0.syncs }?.name,
            needsUnlock: !isVaultOpen(entry.id), reason: reason)
    }

    /// The owner tries the vault of `transferSyncFailure` again. The source follows once it synced.
    func retryTransferSync() async {
        while let activation { _ = await activation.value }
        guard !isRetryingTransferSync, !isSyncPaused, isStillOpen(openEpoch), let failure = transferSyncFailure,
            isVaultOpen(failure.vaultID), let entry = vaults.first(where: { $0.id == failure.vaultID })
        else { return }
        isRetryingTransferSync = true
        defer { isRetryingTransferSync = false }
        // `transferSyncFailure` has the result.
        try? await transferSync(entry)
    }

    /// Drop what a sync said about a vault that closed. The holds stay.
    private func forgetTransferMessages(keeping vaultID: String? = nil) {
        if sourceSyncFailure?.vaultID != vaultID { sourceSyncFailure = nil }
        for index in transferHolds.indices where transferHolds[index].destinationID != vaultID {
            transferHolds[index].reason = nil
        }
    }

    /// Sync a vault of a transfer, active or not, and keep why it did not sync.
    private func transferSync(_ entry: VaultEntry) async throws {
        guard entry.syncs else { return }
        let epoch = openEpoch
        do {
            if entry.id == vault?.id {
                guard let status = try await runSync(forTransfer: true) else {
                    throw VaultError(.io, "The sync did not finish.")
                }
                guard status.state == .ok else {
                    throw VaultError(.io, status.message.isEmpty ? "The sync did not finish." : status.message)
                }
            } else {
                try await transferSyncOther(entry)
            }
        } catch {
            let reason = error.localizedDescription
            let failure = syncFailure(of: entry, reason: reason)
            // A lock drops the messages: a late answer does not bring one back.
            if isStillOpen(epoch) {
                let held = transferHolds.indices.filter { transferHolds[$0].destinationID == entry.id }
                for index in held { transferHolds[index].reason = reason }
                if held.isEmpty { sourceSyncFailure = failure }
            }
            throw VaultError((error as? VaultError)?.code ?? .io, failure.message)
        }
    }

    private func transferSyncOther(_ entry: VaultEntry) async throws {
        let epoch = openEpoch
        let end = hooks.beginBackgroundWork("Sync the vault")
        syncsInFlight += 1
        defer {
            syncDidEnd()
            end()
        }
        let result = try await base.syncOpenVault(id: entry.id)
        guard result.synced else {
            throw VaultError(.unsupported, "It syncs with iCloud Drive only while it is the active vault.")
        }
        guard isStillOpen(epoch) else { return }
        didSync(entry.id)
        guard result.changed else { return }
        await reloadOther(entry.id)
        if entry.id == homeVaultID { await publishIdentities() }
    }

    /// Read every open vault again after a transfer, and give iOS the logins of the home vault.
    func reloadAfterTransfer() async {
        await reload()
        for id in others.keys.sorted() { await reloadOther(id) }
        await publishIdentities()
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
        guard let vault, isUnlocked, !isSuspended, !isInBackground, !isActivating else { return nil }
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

    /// Run `cancel` when `session` ends: a lock, the background, a removal, or a switch to another
    /// open vault. It runs at once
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
    /// fails, and the work bound to the session is cancelled. `closes`: the open vaults close too.
    private func endSession(closes: Bool = true) {
        sessionEpoch += 1
        if closes { openEpoch += 1 }
        let work = sessionWork
        sessionWork = [:]
        for cancel in work.values { cancel() }
    }

    // MARK: Items

    /// A read of rows, with the vault that it is for. Its answer belongs to that vault, also when
    /// another one is active by then, and to nothing after a lock.
    private struct Reading {
        let vaultID: String?
        let epoch: Int
        let service: any VaultService
    }

    private func reading(_ vaultID: String?) -> Reading {
        Reading(vaultID: vaultID, epoch: contentEpoch, service: vaultID.map { base.bound(to: $0) } ?? base)
    }

    private func isCurrent(_ reading: Reading) -> Bool {
        guard isUnlocked, contentEpoch == reading.epoch else { return false }
        return reading.vaultID == vault?.id || reading.vaultID.map { others[$0] != nil } == true
    }

    private func store(items rows: [ItemRow], of vaultID: String?) {
        if vaultID == vault?.id {
            items = rows
        } else if let vaultID, let other = others[vaultID] {
            others[vaultID] = LibraryVault(id: other.id, name: other.name, items: rows, folders: other.folders)
        }
        itemsVersion += 1
    }

    private func store(folders fresh: [Folder], of vaultID: String?) {
        if vaultID == vault?.id {
            folders = fresh
        } else if let vaultID, let other = others[vaultID] {
            others[vaultID] = LibraryVault(id: other.id, name: other.name, items: other.items, folders: fresh)
        }
    }

    /// Read the rows and the folders again, then Watchtower.
    func reload() async {
        guard isUnlocked else { return }
        guard await reload(reading(vault?.id)) else { return }
        await refreshWatchtower()
    }

    /// Read the rows and the folders of one vault again. False when the vault closed.
    private func reload(_ reading: Reading) async -> Bool {
        do {
            let rows = try await reading.service.items(archived: .all)
            guard isCurrent(reading) else { return false }
            store(items: rows, of: reading.vaultID)
        } catch let error as VaultError where error.code == .locked {
            if isCurrent(reading) { await closedByCore() }
            return false
        } catch {
            guard isCurrent(reading) else { return false }
            report(error)
        }
        await reloadFolders(reading)
        return isCurrent(reading)
    }

    /// Read the folders again. An older core has none; another error keeps what is shown.
    func reloadFolders() async {
        guard isUnlocked else { return }
        await reloadFolders(reading(vault?.id))
    }

    private func reloadFolders(_ reading: Reading) async {
        do {
            let fresh = try await reading.service.folders()
            guard isCurrent(reading) else { return }
            store(folders: fresh, of: reading.vaultID)
            hasFolders = true
        } catch let error as VaultError where Self.lacksFolders(error) {
            guard isCurrent(reading) else { return }
            store(folders: [], of: reading.vaultID)
            hasFolders = false
        } catch {}
    }

    /// Take the time of the last use of one item from the core, after a secret of it was shown or
    /// copied. One local read: no sync, and the screens do not load again. A vault that closed
    /// meanwhile keeps nothing.
    private func readUse(of itemID: UInt64, _ reading: Reading) async {
        guard let used = try? await reading.service.item(id: itemID).row.usedAt, isCurrent(reading) else { return }
        // A read of all rows can have ended first, so only this value changes, and only to a newer one.
        func note(_ rows: inout [ItemRow]) {
            guard let index = rows.firstIndex(where: { $0.id == itemID }), (rows[index].usedAt ?? 0) < used else { return }
            rows[index].usedAt = used
        }
        if reading.vaultID == vault?.id {
            note(&items)
        } else if let vaultID = reading.vaultID, let other = others[vaultID] {
            var rows = other.items
            note(&rows)
            others[vaultID] = LibraryVault(id: other.id, name: other.name, items: rows, folders: other.folders)
        }
    }

    /// Read an open vault that is not the active one again.
    private func reloadOther(_ vaultID: String) async {
        guard isUnlocked, others[vaultID] != nil else { return }
        _ = await reload(reading(vaultID))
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

    /// Give iOS the identities of the home vault, the one that AutoFill opens, also while another
    /// open vault is active. A lock, the background, a removal, or another home vault during the
    /// read drops them: a removed vault must never come back in QuickType.
    private func publishIdentities() async {
        guard isUnlocked, !isSuspended, let home = homeVaultID else { return }
        let epoch = openEpoch
        guard let identities = try? await base.bound(to: home).identitySet(),
            homeVaultID == home, openEpoch == epoch, isUnlocked, !isSuspended
        else { return }
        await hooks.replaceIdentities(identities, home)
    }

    func refreshWatchtower() async {
        guard isUnlocked else { return }
        let reading = reading(vault?.id)
        guard let report = try? await reading.service.watchtower() else { return }
        if isCurrent(reading), reading.vaultID == vault?.id { watchtower = report }
    }

    /// The vault of a change, fixed before anything waits. The change, the reload, and the sync are
    /// of this vault, whichever one is active by then.
    private struct Target {
        let vaultID: String?
        let service: any VaultService
    }

    /// `vaultID`, else the active vault. Throws for a vault that is not open: the caller's screen is
    /// out of date, and the open vaults stay open.
    private func target(_ vaultID: String?) throws -> Target {
        guard let vaultID else { return Target(vaultID: vault?.id, service: service) }
        guard isVaultOpen(vaultID) else {
            throw VaultError(.wrongVault, "This vault is locked. Unlock it, then try again.")
        }
        return Target(vaultID: vaultID, service: base.bound(to: vaultID))
    }

    /// `target` for the calls that show their message themselves.
    private func reportedTarget(_ vaultID: String?) -> Target? {
        do {
            return try target(vaultID)
        } catch {
            report(error)
            return nil
        }
    }

    private func reload(_ target: Target) async {
        if target.vaultID == vault?.id { await reload() } else if let id = target.vaultID { await reloadOther(id) }
    }

    /// Save a new or an edited item, then reload, publish, and sync in 2 s. Throws the core's
    /// message (a validation, a conflict). `vaultID`: an open vault; nil: the active one. An edit
    /// names the vault that the item was read from.
    @discardableResult
    func save(id: UInt64?, revision: UInt64?, draft: ItemDraft, in vaultID: String? = nil) async throws -> SavedItem {
        let target = try target(vaultID)
        let end = hooks.beginBackgroundWork("Save the item")
        defer { end() }
        let saved = try await target.service.save(id: id, revision: revision, draft: draft)
        await didChangeItems(target)
        return saved
    }

    func setArchived(_ item: ItemRow, _ archived: Bool, in vaultID: String? = nil) async {
        guard let target = reportedTarget(vaultID) else { return }
        let end = hooks.beginBackgroundWork("Archive the item")
        defer { end() }
        do {
            try await target.service.archive(id: item.id, archived: archived)
        } catch {
            report(error)
            return
        }
        await didChangeItems(target)
    }

    /// Delete with the revision that the owner saw. A changed item answers `conflict`.
    func delete(_ item: ItemRow, in vaultID: String? = nil) async -> Bool {
        guard let target = reportedTarget(vaultID) else { return false }
        let end = hooks.beginBackgroundWork("Delete the item")
        defer { end() }
        do {
            try await target.service.delete(id: item.id, revision: item.revision)
        } catch {
            report(error)
            await reload(target)
            return false
        }
        dropFavorite(item.id, of: target)
        await didChangeItems(target)
        return true
    }

    /// The item is gone, so it is no favorite of its vault any more.
    private func dropFavorite(_ id: UInt64, of target: Target) {
        guard let vaultID = target.vaultID, settings.isFavorite(id, vaultID: vaultID) else { return }
        settings.toggleFavorite(id, vaultID: vaultID)
    }

    private func didChangeItems(_ target: Target) async {
        if target.vaultID == vault?.id {
            await reload()
        } else if let vaultID = target.vaultID {
            await reloadOther(vaultID)
        }
        if target.vaultID == homeVaultID { await publishIdentities() }
        scheduleSync(of: target.vaultID)
    }

    /// Remove the passkey of a login after the owner check, on the revision that `plan` was made
    /// for. With a password the login stays with its other fields. Without one, the core deletes
    /// the whole item (`plan.deletesLogin`), so the owner check names that. True when the call
    /// succeeded.
    func removePasskey(_ plan: PasskeyRemovalPlan, in vaultID: String? = nil) async -> Bool {
        // Before the owner check, so the login is that of the vault the owner was asked about.
        guard let target = reportedTarget(vaultID), await gate.confirm(reason: plan.ownerReason) else { return false }
        let end = hooks.beginBackgroundWork(plan.deletesLogin ? "Delete the login" : "Remove the passkey")
        defer { end() }
        do {
            try await target.service.passkeyRemove(id: plan.itemID, revision: plan.revision)
        } catch {
            report(error)
            await reload(target)
            return false
        }
        if plan.deletesLogin { dropFavorite(plan.itemID, of: target) }
        await didChangeItems(target)
        return true
    }

    /// After an import from another app: reload, publish, and sync.
    func didImport(in vaultID: String? = nil) async {
        guard let target = reportedTarget(vaultID) else { return }
        await didChangeItems(target)
    }

    /// Merge a group of duplicates into `keep` at the revisions that the owner saw, then reload,
    /// publish, and sync in 2 s. The caller asked for the owner check. Throws the core's error
    /// (`conflict` when an item changed); the caller shows it.
    func mergeDuplicates(
        keep: DuplicateMember, in group: DuplicateGroup, vaultID: String? = nil
    ) async throws -> DuplicateMergeResult {
        let target = try target(vaultID)
        let end = hooks.beginBackgroundWork("Merge the duplicates")
        defer { end() }
        let merged = try await target.service.mergeDuplicates(
            keep: keep.id, keepRevision: keep.revision, others: group.others(keeping: keep.id))
        await didChangeItems(target)
        return merged
    }

    // MARK: Folders and options

    /// Run a change of the folders or of a credential's options, then reload and sync in 2 s. True
    /// when the call succeeded; the core's message goes to `alert`. `vaultID` as in `save`.
    private func change<T>(
        _ work: String, in vaultID: String?, _ call: (any VaultService) async throws -> T
    ) async -> T? {
        guard let target = reportedTarget(vaultID) else { return nil }
        let end = hooks.beginBackgroundWork(work)
        defer { end() }
        let result: T
        do {
            result = try await call(target.service)
        } catch {
            report(error)
            await reload(target)
            return nil
        }
        await didChangeItems(target)
        return result
    }

    /// The row of an item of an open vault; nil `vaultID`: the active one.
    private func row(_ id: UInt64, in vaultID: String?) -> ItemRow? {
        guard let vaultID else { return item(id) }
        return item(.item(id, in: vaultID))
    }

    /// A folder in `parent` (nil: the top level).
    @discardableResult
    func createFolder(parent: String?, name: String, in vaultID: String? = nil) async -> Folder? {
        await change("Make the folder", in: vaultID) { try await $0.createFolder(parent: parent, name: name) }
    }

    @discardableResult
    func renameFolder(_ folder: Folder, to name: String, in vaultID: String? = nil) async -> Bool {
        await change("Rename the folder", in: vaultID) {
            try await $0.renameFolder(uuid: folder.uuid, name: name)
        } != nil
    }

    /// Move a folder with its subfolders and credentials into `parent` (nil: the top level).
    @discardableResult
    func moveFolder(_ folder: Folder, to parent: String?, in vaultID: String? = nil) async -> Bool {
        guard folder.parent != parent else { return true }
        return await change("Move the folder", in: vaultID) {
            try await $0.moveFolder(uuid: folder.uuid, parent: parent)
        } != nil
    }

    /// Delete a folder. Its credentials and subfolders go to its parent: no credential is
    /// deleted. Returns how many credentials moved, nil when it failed.
    @discardableResult
    func deleteFolder(_ folder: Folder, in vaultID: String? = nil) async -> Int? {
        await change("Delete the folder", in: vaultID) { try await $0.deleteFolder(uuid: folder.uuid) }
    }

    /// "Move to Folder…" (ADR 0047 §2). In the list of the folder `from`, `folder` (nil: the top
    /// level) replaces the folder of that list, and the other folders stay, as on the Mac. From
    /// "All credentials" or "No folder" (`from` nil) the credential is in `folder` alone. Sharing,
    /// rules, and history stay.
    @discardableResult
    func moveItem(_ id: UInt64, from: String? = nil, to folder: String?, in vaultID: String? = nil) async -> Bool {
        guard let from else {
            guard (row(id, in: vaultID)?.folders ?? []) != (folder.map { [$0] } ?? []) else { return true }
            return await change("Move the item", in: vaultID) {
                try await $0.setItemFolder(id: id, folder: folder)
            } != nil
        }
        guard from != folder else { return true }
        return await change("Move the item", in: vaultID) {
            try await $0.moveItem(id: id, from: from, to: folder)
        } != nil
    }

    /// "Add to Folder…": the credential is also in `folder` and stays in its other folders.
    @discardableResult
    func addToFolder(_ id: UInt64, folder: String, in vaultID: String? = nil) async -> Bool {
        guard row(id, in: vaultID)?.folders.contains(folder) != true else { return true }
        return await change("Add to the folder", in: vaultID) {
            try await $0.addItemToFolder(id: id, folder: folder)
        } != nil
    }

    /// "Remove from This Folder": the credential stays in its other folders (none: the top level).
    @discardableResult
    func removeFromFolder(_ id: UInt64, folder: String, in vaultID: String? = nil) async -> Bool {
        if let row = row(id, in: vaultID), !row.folders.contains(folder) { return true }
        return await change("Remove from the folder", in: vaultID) {
            try await $0.removeItemFromFolder(id: id, folder: folder)
        } != nil
    }

    /// Save "Always ask me" or the environment. The owner check, when the change needs one, is
    /// the caller's (`ItemDetailModel`): the core does not check the owner.
    @discardableResult
    func setItemOptions(
        id: UInt64, alwaysAsk: Bool? = nil, environment: CredentialEnvironment? = nil, in vaultID: String? = nil
    ) async -> Bool {
        await change("Save the options", in: vaultID) {
            try await $0.setItemOptions(id: id, alwaysAsk: alwaysAsk, environment: environment)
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
        let reading = reading(session.vaultID)
        do {
            let value = try await reading.service.reveal(id: itemID, field: field)
            // The core noted the use, also when the value comes too late to show. The owner does not
            // wait for this read.
            Task { await readUse(of: itemID, reading) }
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
            detail = try await base.bound(to: session.vaultID).item(id: item.id)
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
        guard isUnlocked, !isSuspended, !isInBackground, !isActivating, !isSyncPaused, let vault, vault.syncs,
            !isSyncHeld(vault.id), syncTask == nil
        else { return }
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
        // One loop for one vault: a switch stops it and starts another.
        let service = service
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

    /// One sync of the active vault, wrapped so iOS does not suspend the app inside the vault write.
    /// Reloads and publishes when the merge changed something. nil when it did not run, or when the
    /// session ended before its answer. During the pause of a transfer only `forTransfer` runs, and
    /// a held source never does.
    @discardableResult
    private func runSync(forTransfer: Bool = false) async throws -> SyncStatus? {
        guard let target = vault, isUnlocked, !isSuspended, !isInBackground, !isActivating,
            forTransfer || !isSyncPaused, !isSyncHeld(target.id)
        else { return nil }
        let targetID = target.id
        let epoch = sessionEpoch
        let service = base.bound(to: targetID)
        let end = hooks.beginBackgroundWork("Sync the vault")
        isSyncing = true
        syncsInFlight += 1
        defer {
            isSyncing = false
            syncDidEnd()
            end()
        }
        let before = syncStatus
        // A change during the sync counts as a new one.
        unsentChanges.remove(targetID)
        var isSent = false
        defer { if !isSent { unsentChanges.insert(targetID) } }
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
        guard isCurrentSession(vaultID: targetID, epoch: epoch), !Task.isCancelled else { return nil }
        syncStatus = status
        isSent = status.state == .ok
        if isSent { didSync(targetID) }
        if Self.merged(status, since: before) { await reloadAndPublish(vaultID: targetID, epoch: epoch) }
        return status
    }

    /// The changes of the vault left this iPhone. A source that waited for it syncs now.
    private func didSync(_ vaultID: String) {
        otherSyncErrors[vaultID] = nil
        if sourceSyncFailure?.vaultID == vaultID { sourceSyncFailure = nil }
        let sources = Set(transferHolds.filter { $0.destinationID == vaultID }.map(\.sourceID))
        guard !sources.isEmpty else { return }
        transferHolds.removeAll { $0.destinationID == vaultID }
        // In a pause the transfer syncs the source itself, or the end of the pause does.
        guard !isSyncPaused else { return }
        for id in sources.sorted() where !isSyncHeld(id) {
            if id == vault?.id { startSync() } else { Task { [weak self] in await self?.syncOther(id) } }
        }
    }

    private func syncDidEnd() {
        syncsInFlight -= 1
        guard syncsInFlight == 0 else { return }
        let waiting = syncWaiters
        syncWaiters = []
        for waiter in waiting { waiter.resume() }
    }

    /// Wait until no sync of this model runs. A long poll is no sync: it changes nothing.
    private func syncsToEnd() async {
        while syncsInFlight > 0 {
            await withCheckedContinuation { syncWaiters.append($0) }
        }
    }

    /// Whether a sync brought changes: the merge or the version moved.
    static func merged(_ status: SyncStatus, since before: SyncStatus?) -> Bool {
        guard let merged = status.merged else { return false }
        guard let before else { return true }
        return status.version != before.version || merged != before.merged
    }

    /// "Sync now" in Settings and on the status capsule. For a held source it syncs the vault that
    /// it waits for.
    func syncNow() async {
        guard isUnlocked, !isActivating, !isSyncPaused, let vault, vault.syncs else { return }
        guard !isSyncHeld(vault.id) else {
            await retryTransferSync()
            return
        }
        do {
            try await runSync()
        } catch let error as VaultError where error.code == .busy {
        } catch {
            if syncStatus == nil { alert = error.localizedDescription }
        }
        if syncTask == nil, let state = syncStatus?.state, !Self.waitsForOwner(state) { startSync() }
    }

    /// The session that a record of the requests belongs to: nil while the vault is closed, away, or
    /// changing. Another vault, a lock, or a return gives another value.
    var requestsSession: RequestsSession? {
        guard let vault, isUnlocked, !isSuspended, !isInBackground, !isActivating else { return nil }
        return RequestsSession(vaultID: vault.id, epoch: sessionEpoch)
    }

    /// Send a record of the requests now. A sync that already runs can have read the vault before the
    /// record, so `busy` waits and tries again. False: the record stays here for the next sync.
    func syncRequests() async -> Bool {
        guard let session = requestsSession else { return false }
        for attempt in 0..<4 {
            if attempt > 0 { try? await Task.sleep(for: timing.saveDebounce) }
            guard !Task.isCancelled, requestsSession == session else { return false }
            do {
                return try await runSync()?.state == .ok
            } catch let error as VaultError where error.code == .busy {
                continue
            } catch {
                return false
            }
        }
        return false
    }

    /// A sync 2 s after the last change, so several edits go in one push.
    func scheduleSync() {
        scheduleSync(of: vault?.id)
    }

    /// The vault of the change syncs, active or not by then. For the active one the wait starts
    /// again with each change; another open vault syncs at once.
    private func scheduleSync(of vaultID: String?) {
        guard let vaultID, vaults.first(where: { $0.id == vaultID })?.syncs == true else { return }
        unsentChanges.insert(vaultID)
        guard vaultID == vault?.id else {
            Task { [weak self] in await self?.syncOther(vaultID) }
            return
        }
        debounceTask?.cancel()
        let delay = timing.saveDebounce
        debounceTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, self.isUnlocked, !self.isSuspended else { return }
            if self.vault?.id == vaultID { _ = try? await self.runSync() } else { await self.syncOther(vaultID) }
        }
    }

    /// Sync an open vault that is not the active one, and read it again when the sync changed it.
    /// A vault in iCloud Drive syncs once it is active: nothing happens here, and nothing says so.
    private func syncOther(_ vaultID: String) async {
        guard others[vaultID] != nil, isUnlocked, !isSuspended, !isInBackground, !isSyncPaused,
            !isSyncHeld(vaultID), vaults.first(where: { $0.id == vaultID })?.syncs == true
        else { return }
        let epoch = openEpoch
        let end = hooks.beginBackgroundWork("Sync the vault")
        syncsInFlight += 1
        defer {
            syncDidEnd()
            end()
        }
        do {
            let result = try await base.syncOpenVault(id: vaultID)
            guard isStillOpen(epoch), others[vaultID] != nil else { return }
            if result.synced { didSync(vaultID) }
            guard result.changed else { return }
        } catch {
            guard isStillOpen(epoch), others[vaultID] != nil else { return }
            // `busy`: another device syncs, and the next sync comes.
            if (error as? VaultError)?.code != .busy { otherSyncErrors[vaultID] = error.localizedDescription }
            return
        }
        await reloadOther(vaultID)
        if vaultID == homeVaultID { await publishIdentities() }
    }

    /// Refresh every open vault: a sync, and the rows of a vault that did not sync again.
    func refreshOpenVaults() async {
        guard isUnlocked else { return }
        let beside = others.keys.sorted()
        // The loop below syncs the vault that a held one waits for.
        if let vault, vault.syncs, !isSyncHeld(vault.id) { await syncNow() } else { await reload() }
        for id in beside {
            await syncOther(id)
            // The sync reads a vault again only when it changed it.
            if vaults.first(where: { $0.id == id })?.isRelay != true { await reloadOther(id) }
        }
    }

    // MARK: Sync problems the owner solves

    /// The passphrase changed on a Mac: take the new one, and store it again for Face ID.
    func takeNewPassphrase(_ passphrase: String) async throws {
        guard let target = vault, isUnlocked, !isSuspended, !isInBackground else {
            throw VaultError(.locked, "Unlock the vault before you change its passphrase.")
        }
        let targetID = target.id
        // It syncs too, so it would send the delete of a held source.
        guard !isSyncPaused, !isSyncHeld(targetID) else {
            throw VaultError(.busy, "“\(target.name)” waits for the sync of a moved item. Finish that sync first.")
        }
        let epoch = sessionEpoch
        let end = hooks.beginBackgroundWork("Take the new passphrase")
        defer { end() }
        let change = try await base.bound(to: targetID).takeNewPassphrase(passphrase)
        // A rekey can finish before publication is cancelled by a selection change. Store the
        // new passphrase for its original vault, even when another vault is selected now.
        // Read the registry again so a removed vault cannot get a new keychain entry.
        if change.rekeyed, let fresh = try? await base.info(),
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
        let service = base.bound(to: vaultID)
        do {
            let rows = try await service.items(archived: .all)
            guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
            store(items: rows, of: vaultID)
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
            store(folders: fresh, of: vaultID)
            hasFolders = true
        case .failure?:
            store(folders: [], of: vaultID)
            hasFolders = false
        case nil: break
        }
        let report = try? await service.watchtower()
        guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
        if let report { watchtower = report }
        // QuickType holds the logins of the home vault only.
        guard vaultID == homeVaultID else { return }
        let identities = try? await service.identitySet()
        guard isCurrentSession(vaultID: vaultID, epoch: epoch) else { return }
        if let identities { await hooks.replaceIdentities(identities, vaultID) }
    }

    /// Keep the relay copy after a stale or forked copy.
    func useRelayCopy() async throws {
        // It drops the changes that did not sync: the only copy of a moved item can be one of them.
        guard !isSyncPaused,
            !transferHolds.contains(where: { $0.sourceID == vault?.id || $0.destinationID == vault?.id })
        else {
            throw VaultError(
                .busy, "This vault has a moved item that is not synced yet. The synced copy would undo part of the move.")
        }
        let end = hooks.beginBackgroundWork("Use the synced copy")
        defer { end() }
        let targetID = vault?.id
        let status = try await service.useRelayCopy()
        guard isUnlocked, vault?.id == targetID else { return }
        syncStatus = status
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

    // MARK: The first iCloud file

    /// "Save to iCloud Drive" for a vault that is only on this iPhone. Nil: the folder of an
    /// earlier try. A failure leaves the vault as it was.
    func saveToICloudDrive(folder: URL?, passphrase: String) async throws {
        while let activation { _ = await activation.value }
        guard let vault, let session = currentSession else {
            throw VaultError(.locked, "Unlock the vault first.")
        }
        guard !isSyncPaused, !transferHolds.contains(where: { $0.sourceID == vault.id || $0.destinationID == vault.id })
        else { throw VaultError(.busy, "An item moves between your vaults now. Try again after it.") }
        let end = hooks.beginBackgroundWork("Save to iCloud Drive")
        defer { end() }
        let status = try await base.saveToICloudDrive(vaultID: vault.id, folder: folder, passphrase: passphrase)
        await refreshInfo()
        guard isOpen(session) else { return }
        syncStatus = status
        // The file of an earlier try can bring changes of another device.
        await reloadAndPublish()
        startSync()
    }

    // MARK: Removing the vault

    /// What a removal of the active vault can lose for good.
    var removalLoss: RemovalLoss {
        guard let vault else { return .nothing }
        if vault.isOnlyCopy { return .onlyCopy }
        guard vault.isICloud else { return .nothing }
        let isCurrent = syncStatus?.state == .ok && !isSyncing && !unsentChanges.contains(vault.id)
        return isCurrent ? .nothing : .newestChanges
    }

    /// The core removes the file without a sync, and with it the only copy of a moved item.
    private func requireNoTransfer(into vault: VaultEntry) throws {
        guard !isSyncPaused, !transferHolds.contains(where: { $0.destinationID == vault.id }) else {
            throw VaultError(
                .busy, "“\(vault.name)” has a moved item that is not synced yet. Sync it before you remove the vault.")
        }
    }

    /// Remove the selected vault from this iPhone. Throws the core's error (`relay_unreachable`,
    /// `locked`) so the screen can offer "Remove anyway".
    ///
    /// `accepting` is the loss that the screen showed and the owner accepted. When the removal can
    /// lose more by now, it throws `onlyCopy` and nothing goes. A loss needs a new owner check, for
    /// this vault in this session: an earlier Face ID match does not count.
    func removeVault(force: Bool, accepting: RemovalLoss = .nothing) async throws {
        while let activation { _ = await activation.value }
        guard let vault else { return }
        try requireNoTransfer(into: vault)
        if removalLoss != .nothing {
            guard removalLoss == accepting else {
                throw VaultError(.onlyCopy, removalLoss.message(name: vault.name))
            }
            guard let session = currentSession else { throw VaultError(.locked, "Unlock the vault first.") }
            hooks.endFaceIDWindow()
            let confirmed = await gate.confirm(reason: accepting.ownerReason(name: vault.name))
            guard confirmed, isOpen(session), !isActivating else {
                throw VaultError(.cancelled, "Nothing was removed.")
            }
            try requireNoTransfer(into: vault)
        }
        let end = hooks.beginBackgroundWork("Remove the vault")
        defer { end() }
        stopSync()
        debounceTask?.cancel()
        debounceTask = nil
        // A publish, a sync, or a reveal that runs now belongs to a vault that may be gone when it
        // ends: none of them may reach QuickType or the screen after the removal.
        endSession()
        revealEpoch += 1
        if vault.isOnlyCopy {
            do {
                try await base.deleteOnlyCopy(id: vault.id)
            } catch {
                // The core can have closed the vault before the failure: show what is there.
                await start()
                throw error
            }
        } else {
            _ = try await base.removeVault(id: vault.id, force: force)
        }
        unsentChanges.remove(vault.id)
        // The core closed every vault that was open and dropped the questions of all.
        dropOtherVaults()
        contentEpoch += 1
        vaultFilter = .all
        // The delete that the vault held back is gone with it.
        transferHolds.removeAll { $0.sourceID == vault.id }
        forgetTransferMessages()
        questions?.vaultDidLock()
        onRequestsEnd?()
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
