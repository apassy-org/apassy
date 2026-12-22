import Foundation
import Observation

@MainActor @Observable
public final class SessionModel {
    public private(set) var session: Session?
    public private(set) var vaults: [VaultRef] = []
    public private(set) var touchIDAvailable = false
    public private(set) var items: [ItemSummary] = []
    public private(set) var selection: Int64?
    public private(set) var selectedItem: ItemDetails?
    public private(set) var accessGrantsRevision = 0
    public var canInteractWithDetail: Bool {
        guard let selection else { return false }
        return session?.state == .unlocked && !isWorking && selectedItem?.id == selection
    }

    public private(set) var error: CoreError?
    public private(set) var touchIDUnlockUnavailable = false
    public private(set) var isWorking = false
    /// True from the owner's lock click until the core's lock reply or its error. Any view can read it:
    /// a view that shows secrets (sheets, Quick Access) closes them while it is true. Locks that the core
    /// starts itself (timer, sleep, CLI) do not set it; they arrive as a `session` event.
    public private(set) var isLocking = false
    public private(set) var isLoadingItems = false
    public var query = ""
    public var kind: CredentialKind?
    public var folder: FolderFilter?

    @ObservationIgnored public let core: MacCore
    /// The combined list of all unlocked vaults. It reads nothing before `multiVault.start()`.
    /// After that it owns the selection, and `selection` here has only an item of the active vault.
    @ObservationIgnored public let multiVault: MultiVaultModel
    // Each counter invalidates older replies from the same type of read.
    @ObservationIgnored private var sessionRead = 0
    @ObservationIgnored private var vaultsRead = 0
    @ObservationIgnored private var itemsRead = 0
    @ObservationIgnored private var detailRead = 0
    @ObservationIgnored private var pendingSessionEvent = false
    /// A switch between two unlocked vaults runs. Unlike other session changes, it can end unlocked
    /// after the owner asked for a lock, so `lock()` leaves its request in `locksAfterActivation`.
    @ObservationIgnored private var isActivating = false
    @ObservationIgnored private var locksAfterActivation = false
    @ObservationIgnored private var eventReader: Task<Void, Never>?
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private(set) var queryTask: Task<Void, Never>?
    @ObservationIgnored private var detailClearTask: Task<Void, Never>?
    @ObservationIgnored private var lastActivity: TimeInterval?
    @ObservationIgnored private var searchGeneration: UInt64 = 0

    public init(core: MacCore) {
        self.core = core
        multiVault = MultiVaultModel(core: core)
        multiVault.session = self
    }

    public func load() async {
        guard !isWorking else { return }
        sessionRead += 1
        let read = sessionRead
        do {
            let session = try await core.session()
            guard read == sessionRead, !Task.isCancelled else { return }
            apply(session)
            await loadVaults(read: read)
            if read == sessionRead, !Task.isCancelled { await search() }
            if read == sessionRead, !Task.isCancelled { await multiVault.reload() }
        } catch {
            if read == sessionRead, !Task.isCancelled, (error as? CoreError) != .cancelled {
                clearDetail()
                record(error)
            }
        }
    }

    public func open(path: String) async {
        await changeSession { try await core.vaultOpen(path: path) }
    }

    public func create(name: String, passphrase: VaultPassphrase, touchID: Bool) async {
        await changeSession { try await core.vaultCreate(name: name, passphrase: passphrase, touchID: touchID) }
    }

    public func unlock(passphrase: VaultPassphrase) async {
        await changeSession { try await core.unlock(passphrase: passphrase) }
    }

    public func unlockTouchID() async {
        await changeSession(touchIDUnlock: true) { try await core.unlockTouchID() }
    }

    /// Lock every vault. During a switch between two unlocked vaults, the data hides at once and the
    /// lock runs as soon as the switch ends.
    public func lock() async {
        if isActivating {
            locksAfterActivation = true
            isLocking = true
            hideVault()
            return
        }
        await changeSession(locking: true) { try await core.lock() }
    }

    /// Make an additional vault the active one while both stay unlocked. `unlockID` names the unlock
    /// that the owner saw. The core ends the session of the earlier vault as a lock does: its waiting
    /// requests, owner checks, and temporary access end.
    func activate(_ vault: String, unlockID: String) async {
        guard session?.state == .unlocked else { return }
        await changeSession(activating: true) { try await core.multiVaultActivate(vault, unlockID: unlockID) }
    }

    public func noteActivity() {
        guard session?.state == .unlocked, !isWorking else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if let lastActivity, now - lastActivity < 30 { return }
        lastActivity = now
        Task { [core] in try? await core.activity() }
    }

    public func setSearchQuery(_ query: String) {
        guard query != self.query else { return }
        self.query = query
        // Invalidate a read as soon as the query changes, including when a
        // later key returns the query to its previous value.
        itemsRead += 1
        queryTask?.cancel()
        queryTask = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            await self.search()
            if !Task.isCancelled { self.queryTask = nil }
        }
    }

    public func search() async {
        guard session?.state == .unlocked, !isWorking, !Task.isCancelled else { return }
        itemsRead += 1
        // A replacement model may reuse the same core.
        searchGeneration = max(searchGeneration + 1, DispatchTime.now().uptimeNanoseconds)
        let read = itemsRead
        let generation = searchGeneration
        let query = query
        let kind = kind
        let folder = folder
        isLoadingItems = true
        defer {
            if read == itemsRead { isLoadingItems = false }
        }
        do {
            let results = try await core.items(query: query, kind: kind, folder: folder, generation: generation)
            guard read == itemsRead, self.query == query, self.kind == kind, self.folder == folder, !Task.isCancelled else { return }
            if items != results { items = results }
            let selected = results.first { $0.id == selection }
            // The combined list selects its first row itself, in any vault.
            if multiVault.isStarted, selected == nil { return }
            let current = selected ?? results.first
            if selectedItem?.id != current?.id || selectedItem?.revision != current?.revision || selection != current?.id {
                await selectItem(current?.id)
            }
        } catch {
            guard read == itemsRead, self.query == query, self.kind == kind, self.folder == folder, !Task.isCancelled else { return }
            await handleReadError(error)
        }
    }

    /// Select an item of the active vault. For an item of any vault use `multiVault.select(_:)`.
    public func select(_ id: Int64?) async {
        if multiVault.isStarted {
            await multiVault.selectActive(id)
        } else {
            await selectItem(id)
        }
    }

    func selectItem(_ id: Int64?) async {
        guard session?.state == .unlocked, !isWorking else { return }
        selection = id
        guard let id else {
            clearDetail()
            return
        }
        detailRead += 1
        let read = detailRead
        if selectedItem?.id == id {
            cancelDetailClear()
        } else if selectedItem != nil, detailClearTask == nil {
            let deadline = ContinuousClock.now.advanced(by: .milliseconds(150))
            detailClearTask = Task { [weak self] in
                do { try await Task.sleep(until: deadline, clock: .continuous) }
                catch { return }
                guard let self, !Task.isCancelled else { return }
                self.detailClearTask = nil
                self.selectedItem = nil
            }
        }
        do {
            let details = try await core.item(id: id)
            guard read == detailRead, !Task.isCancelled else { return }
            cancelDetailClear()
            selectedItem = details
        } catch {
            guard read == detailRead, !Task.isCancelled else { return }
            await handleReadError(error)
        }
    }

    private func cancelDetailClear() {
        detailClearTask?.cancel()
        detailClearTask = nil
    }

    private func clearDetail() {
        detailRead += 1
        cancelDetailClear()
        selectedItem = nil
    }

    /// Start one reader for the lifetime of the app. It releases the model between events.
    @discardableResult
    public func startEventReader(onEvent: @escaping @MainActor (String) -> Void = { _ in }) -> Task<Void, Never> {
        if let eventReader { return eventReader }
        let reader = Task { [weak self, events = core.events] in
            for await event in events {
                guard let self, !Task.isCancelled else { return }
                onEvent(event)
                receiveEvent(event)
            }
        }
        eventReader = reader
        return reader
    }

    public func stopEventReader() {
        eventReader?.cancel()
        eventReader = nil
        sessionRead += 1
        pendingSessionEvent = false
        eventReload.cancel()
        cancelQuery()
        multiVault.invalidateReads()
    }

    @discardableResult
    public func receiveEvent(_ json: String) -> Task<Void, Never>? {
        guard let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8)) else { return nil }
        if event.topics.contains(where: { ["questions", "cards", "items", "agents", "session"].contains($0) }) {
            accessGrantsRevision &+= 1
        }
        guard event.topics.contains(where: { ["session", "settings", "items"].contains($0) }) else { return nil }
        if event.topics.contains("session") {
            if isWorking {
                pendingSessionEvent = true
                return nil
            }
            // A session event can report a lock or vault switch. Do not retain
            // another item's details while the session status is being read.
            if let selectedItem, selectedItem.id != selection { clearDetail() }
        }
        return eventReload.schedule(event) { [weak self] in await self?.reload($0) }
    }

    private func reload(_ event: CoreEvent) async {
        if event.topics.contains("session") {
            if isWorking {
                pendingSessionEvent = true
            } else {
                await load()
            }
        } else {
            if event.topics.contains("settings") {
                await loadVaults(read: sessionRead)
            }
            if event.topics.contains("items") {
                await search()
                await multiVault.reload()
            }
        }
    }

    public func clearError() {
        error = nil
        touchIDUnlockUnavailable = false
    }

    private func changeSession(
        touchIDUnlock: Bool = false,
        locking: Bool = false,
        activating: Bool = false,
        _ operation: () async throws -> Session
    ) async {
        guard !isWorking else { return }
        isWorking = true
        isLocking = locking
        isActivating = activating
        clearError()
        sessionRead += 1
        let read = sessionRead
        if locking, session?.state == .unlocked {
            hideVault()
        } else {
            invalidateCredentialReads()
            clearDetail()
        }
        let result: Result<Session, any Error>
        do {
            result = .success(try await operation())
        } catch {
            result = .failure(error)
        }
        if read == sessionRead {
            switch result {
            case .success(let value):
                applyResult(value)
            case .failure(let error):
                if locking || activating {
                    // Read the state again if the change failed after it started.
                    let real = await Task { [core] in try? await core.session() }.value
                    if read == sessionRead {
                        applyResult(real ?? Session(state: .unknown, vault: nil, touchIDUnlock: false))
                    }
                }
                if read == sessionRead {
                    touchIDUnlockUnavailable = touchIDUnlock && (error as? CoreError) == .unavailable
                    record(error)
                }
            }
        }
        let locksNow = locksAfterActivation
        locksAfterActivation = false
        isActivating = false
        isWorking = false
        isLocking = false
        if locksNow {
            // It starts before any other session change can, also when the caller was cancelled.
            await changeSession(locking: true) { try await Task { [core] in try await core.lock() }.value }
            return
        }
        guard read == sessionRead else { return }

        // Complete the refresh after a mutation even if its caller was cancelled.
        if Task.isCancelled {
            await Task { await refreshAfterChange(read: read) }.value
        } else {
            await refreshAfterChange(read: read)
        }
    }

    private func refreshAfterChange(read: Int) async {
        if pendingSessionEvent {
            pendingSessionEvent = false
            await load()
        } else {
            await loadVaults(read: read)
            if read == sessionRead, !Task.isCancelled { await search() }
            if read == sessionRead, !Task.isCancelled { await multiVault.reload() }
        }
    }

    private func loadVaults(read: Int) async {
        guard read == sessionRead else { return }
        vaultsRead += 1
        let vaultRead = vaultsRead
        do {
            let list = try await core.vaults()
            guard read == sessionRead, vaultRead == vaultsRead, !Task.isCancelled else { return }
            vaults = list.vaults
            touchIDAvailable = list.touchID
        } catch {
            if read == sessionRead, vaultRead == vaultsRead, !Task.isCancelled, self.error == nil { record(error) }
        }
    }

    /// Remove the data of the open vault before the core replies to a lock.
    private func hideVault() {
        guard let current = session, current.state == .unlocked else { return }
        query = ""
        kind = nil
        folder = nil
        apply(current.locked)
    }

    /// The end of a session change. A vault that is about to lock does not show again.
    private func applyResult(_ value: Session) {
        apply(locksAfterActivation && value.state == .unlocked ? value.locked : value)
    }

    private func apply(_ value: Session) {
        if value.state == .unknown {
            // Keep the last metadata visible. Discard replies that are still in flight.
            invalidateCredentialReads()
            session = Session(state: .unknown, vault: session?.vault, touchIDUnlock: false)
            return
        }
        if value.vault != session?.vault {
            query = ""
            kind = nil
            folder = nil
        }
        if value.state != .unlocked || value.vault != session?.vault {
            // After a switch between two unlocked vaults, the owner still looks at the same vaults.
            resetCredentials(keepsVaultFilter: isActivating && value.state == .unlocked)
        }
        session = value
    }

    private func resetCredentials(keepsVaultFilter: Bool = false) {
        invalidateCredentialReads()
        items = []
        selection = nil
        clearDetail()
        multiVault.reset(keepsVaultFilter: keepsVaultFilter)
    }

    private func invalidateCredentialReads() {
        cancelQuery()
        itemsRead += 1
        detailRead += 1
        isLoadingItems = false
        multiVault.invalidateReads()
    }

    private func cancelQuery() {
        queryTask?.cancel()
        queryTask = nil
    }

    private func handleReadError(_ error: any Error) async {
        guard (error as? CoreError) != .cancelled else { return }
        clearDetail()
        switch error as? CoreError {
        case .locked, .noVault:
            resetCredentials()
            // A read can see an auto-lock before the session event arrives.
            // Read only the session here so the error cannot cause a retry loop.
            sessionRead += 1
            let read = sessionRead
            do {
                let session = try await core.session()
                if read == sessionRead, !Task.isCancelled { apply(session) }
            } catch {
                if read == sessionRead, !Task.isCancelled { record(error) }
            }
        default:
            record(error)
        }
    }

    private func record(_ error: any Error) {
        let coreError = error as? CoreError ?? .internal("The core operation failed.")
        if coreError != .cancelled { self.error = coreError }
    }
}

private extension Session {
    var locked: Session { Session(state: .locked, vault: vault, touchIDUnlock: touchIDUnlock) }
}
