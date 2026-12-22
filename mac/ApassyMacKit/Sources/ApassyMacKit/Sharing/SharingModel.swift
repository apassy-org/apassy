import Foundation
import Observation

@MainActor @Observable
public final class SharingModel: OwnerCheckHandling {
    public private(set) var tree: FolderTree?
    public private(set) var itemFolders: [ItemFolder] = []
    public private(set) var itemLinks: [LinkRow] = []
    public private(set) var folderLinks: [LinkRow] = []
    public private(set) var sheetLinks: LinksSnapshot?
    public private(set) var target: LinkTarget?
    public private(set) var attempt: LinkAttempt?
    public private(set) var error: String?
    public private(set) var sheetError: String?
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var message: String?
    public private(set) var isSending = false
    public private(set) var isStarting = false
    public private(set) var inspectedItem: Int64?
    public private(set) var membershipRevision = 0
    /// Who has synced access to the open vault. Nil until the first read.
    public private(set) var people: VaultPeople?
    public private(set) var peopleStep: PeopleStep?
    public private(set) var peopleError: String?
    public private(set) var vaultName: String?
    /// False: a read of the links failed, or Connect has an open link that this vault does not know.
    public private(set) var linksAreComplete = false
    /// The only transfer service of this core. The core runs one transfer at a time.
    public let transfer: VaultTransferService

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private weak var session: SessionModel?
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var earlyCheck: OwnerCheck?
    @ObservationIgnored private var undoManagers: [WeakUndoManager] = []
    @ObservationIgnored private(set) var vaultPath: String?
    @ObservationIgnored private var peopleRead = 0
    @ObservationIgnored private var closedStep: UInt64 = 0
    private var isStartingStep = false
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var treeRead = 0
    @ObservationIgnored private var sheetRead = 0
    @ObservationIgnored private var itemRead = 0
    @ObservationIgnored private var sessionRead = 0
    @ObservationIgnored private let eventReload = CoreEventReload()

    private struct WeakUndoManager { weak var manager: UndoManager? }

    /// `session` has the lists that change after a move between vaults.
    public init(core: MacCore, session: SessionModel? = nil) {
        self.core = core
        self.session = session
        transfer = VaultTransferService(core: core)
    }

    /// The transfer to another vault. Nil while no other vault is unlocked.
    public var crossVault: VaultTransferService? {
        session?.multiVault.additionalVaults.isEmpty == false ? transfer : nil
    }

    /// The unlock of the vault on the screen. A sheet reads it when it opens and gives it to its action, and
    /// a row reads it at the click. The core refuses the action after that unlock ended. An action that gets
    /// no `unlockID` uses the unlock of the vault on the screen when it starts.
    public var unlockID: String? { session?.shownUnlockID }

    public var isWorking: Bool { isStarting || attempt?.runs == true || isPeopleWorking }

    /// A step with a person runs, or waits for an answer.
    public var isPeopleWorking: Bool { isStartingStep || peopleStep?.runs == true }

    public func start() {
        guard ownerReader == nil else { return }
        let events = core.ownerChecks
        ownerReader = Task { [weak self] in
            for await event in events {
                guard let self, !Task.isCancelled else { return }
                self.receiveOwnerEvent(event)
            }
        }
        Task { await receive(CoreEvent(topics: ["session"])) }
    }

    public func stop() {
        eventReload.cancel()
        ownerReader?.cancel()
        ownerReader = nil
        sessionRead += 1
        reset()
    }

    @discardableResult
    public func receive(_ event: CoreEvent) async -> Task<Void, Never>? {
        guard event.topics.contains(where: { ["session", "items", "settings", "sync", "connect"].contains($0) }) else { return nil }
        return eventReload.schedule(event) { [weak self] in await self?.reload($0) }
    }

    private func reload(_ event: CoreEvent) async {
        // Also while the vault is locked: the core still holds the source of a move then.
        await transfer.syncs.refresh()
        if event.topics.contains("session") {
            sessionRead += 1
            let read = sessionRead
            guard let session = try? await core.session(), read == sessionRead else { return }
            if session.state != .unlocked || vaultPath != session.vault?.path {
                reset()
                vaultPath = session.state == .unlocked ? session.vault?.path : nil
            }
            vaultName = session.state == .unlocked ? session.vault?.name : nil
            guard session.state == .unlocked else { return }
        }
        guard !Task.isCancelled else { return }
        await reloadPeople()
        // A `connect` event changes no folder and no link.
        guard event.topics.contains(where: { $0 != "connect" }) else { return }
        membershipRevision += 1
        await refreshAttempt()
        await reloadFolders()
        await reloadSheet()
        if let inspectedItem { await inspect(inspectedItem) }
    }

    public func reloadFolders() async {
        treeRead += 1
        let read = treeRead
        let before = generation
        guard let next = try? await core.folders(), read == treeRead, before == generation else { return }
        tree = next
    }

    public func inspect(_ id: Int64) async {
        if inspectedItem != id {
            inspectedItem = id
            itemFolders = []
            itemLinks = []
            folderLinks = []
            linksAreComplete = false
        }
        itemRead += 1
        let read = itemRead
        let before = generation
        let folders = try? await core.itemFolders(id)
        let direct = try? await core.links(target: .item(id))
        let all = try? await core.links()
        guard inspectedItem == id, read == itemRead, before == generation, !Task.isCancelled else { return }
        itemFolders = folders ?? []
        itemLinks = direct?.links ?? []
        linksAreComplete = folders != nil && direct != nil
            && all.map { !$0.unknown.contains { $0.state == .live } } ?? false
        let roots = Set(itemFolders.flatMap { folder in
            (tree?.path(to: folder.uuid).map(\.uuid) ?? []) + [folder.uuid]
        })
        folderLinks = all?.links.filter { $0.root.kind == .folder && roots.contains($0.root.uuid) } ?? []
    }

    public func openSheet(target: LinkTarget) async {
        guard !isWorking else { return }
        if let previous = attempt, previous.retry {
            try? await core.cancelLink(previous.attempt)
        }
        self.target = target
        attempt = nil
        sheetError = nil
        sheetLinks = nil
        await reloadSheet()
        if self.target == target, sheetLinks?.account == .open {
            try? await core.refreshLinks()
        }
    }

    public func closeSheet() {
        if let attempt, attempt.runs || attempt.retry {
            Task { [core] in try? await core.cancelLink(attempt.attempt) }
        }
        target = nil
        sheetLinks = nil
        sheetError = nil
        attempt = nil
        earlyCheck = nil
        isStarting = false
        setCheck(nil)
        sheetRead += 1
    }

    public func clearError() { error = nil }

    // MARK: - People

    public func reloadPeople() async {
        peopleRead += 1
        let read = peopleRead
        let before = generation
        guard let next = try? await core.people(), read == peopleRead, before == generation else { return }
        people = next
        if let step = next.step { apply(step) }
    }

    /// Show the people at once, then ask Connect for their lists.
    public func openPeople() async {
        peopleError = nil
        let before = generation
        await reloadPeople()
        guard before == generation, people?.account == .open else { return }
        try? await core.refreshPeople()
        if before == generation { await reloadPeople() }
    }

    /// Stop a step that still waits, and forget the result of the last one.
    public func closePeople() {
        if let step = peopleStep {
            closedStep = step.attempt
            if step.runs { Task { [core] in try? await core.cancelPeopleStep(step.attempt) } }
            setCheck(nil)
        }
        isStartingStep = false
        peopleStep = nil
        peopleError = nil
    }

    public func shareVault(with person: VaultInvitee, in unlockID: String? = nil) async {
        await runStep(in: unlockID) { try await core.shareVault(with: person.accountID) }
    }

    /// Compare words again, or finish an invitation, with a person who has a row already.
    public func shareVaultAgain(with person: VaultPerson, in unlockID: String? = nil) async {
        await runStep(in: unlockID) { try await core.shareVault(with: person.accountID) }
    }

    public func stopSharingVault(with person: VaultPerson, in unlockID: String? = nil) async {
        await runStep(in: unlockID) { try await core.stopSharingVault(with: person.accountID) }
    }

    public func acceptShareCode(_ code: String, in unlockID: String? = nil) async {
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else { return }
        await runStep(in: unlockID) { try await core.acceptShareCode(code) }
    }

    public func joinVault(_ offer: VaultOffer, in unlockID: String? = nil) async {
        await runStep(in: unlockID) { try await core.joinVault(offer) }
    }

    public func confirmWords(matches: Bool) async {
        guard let step = peopleStep, step.state == .words else { return }
        do {
            try await core.confirmWords(step.attempt, matches: matches)
            await reloadPeople()
        } catch {
            if peopleStep?.attempt == step.attempt { peopleError = error.localizedDescription }
        }
    }

    public func copyShareCode() async -> Bool {
        guard let step = peopleStep, step.state == .code else { return false }
        do {
            _ = try await core.copyShareCode(step.attempt)
            return true
        } catch {
            peopleError = error.localizedDescription
            return false
        }
    }

    private func runStep(in unlockID: String?, _ operation: () async throws -> PeopleStep) async {
        guard !isWorking else { return }
        let unlock = unlockID ?? self.unlockID
        let before = generation
        isStartingStep = true
        peopleStep = nil
        peopleError = nil
        do {
            let step = try await VaultFence.$unlockID.withValue(unlock) { try await operation() }
            guard before == generation, isStartingStep else {
                closedStep = max(closedStep, step.attempt)
                try? await core.cancelPeopleStep(step.attempt)
                return
            }
            isStartingStep = false
            let check = earlyCheck
            earlyCheck = nil
            apply(step)
            if let check, check.attempt == step.attempt { setCheck(check) }
            await reloadPeople()
        } catch {
            guard before == generation else { return }
            isStartingStep = false
            earlyCheck = nil
            peopleError = error.localizedDescription
        }
    }

    private func apply(_ step: PeopleStep) {
        // A read that started before this step can still bring the one before it.
        guard step.attempt > closedStep, step.attempt >= peopleStep?.attempt ?? 0, !isStartingStep else { return }
        peopleStep = step
        if ownerCheck?.attempt == step.attempt, step.state != .working, step.state != .checking { setCheck(nil) }
        if step.state == .failed, step.code != "cancelled" { peopleError = step.message }
    }

    // MARK: - Summary

    /// Who has access to the inspected item, in a few words. "Not shared" needs complete lists of the
    /// people and of the links. Without them it says what was not checked.
    public var accessSummary: String {
        let others = people?.others.count ?? 0
        let links = (itemLinks + folderLinks).count(where: { $0.state == .live })
        // Without `checkedAt` the people are only those of the account file.
        let knowsPeople = people.map { $0.account == .open && $0.checkedAt != nil && $0.error == nil } ?? false
        guard others > 0 || links > 0 else {
            return switch (knowsPeople, linksAreComplete) {
            case (true, true): "Not shared"
            case (false, true): "No links · People not checked"
            case (true, false): "No other people · Links not checked"
            case (false, false): "Not checked"
            }
        }
        let parts: [String?] = [
            others > 0 ? (others == 1 ? "1 person" : "\(others) people") : knowsPeople ? nil : "People not checked",
            links > 0 ? (links == 1 ? "1 link" : "\(links) links") : linksAreComplete ? nil : "Links not checked",
        ]
        return parts.compactMap(\.self).joined(separator: " · ")
    }

    // MARK: - Facts for a move

    func vaultStatuses() async throws -> [VaultStatus] { try await core.multiVaultStatus().vaults }

    /// The item of exactly this unlock of its vault.
    func itemDetails(_ id: VaultItemID, unlockID: String) async throws -> ItemDetails {
        try await core.multiVaultItem(id, unlockID: unlockID).item
    }

    func moveDestination(_ vault: String) async throws -> MultiVaultSnapshot {
        try await core.moveDestination(vault)
    }

    /// Read both lists again after a move between vaults, also when its result is not known.
    func reloadLists() async {
        await session?.search()
        await session?.multiVault.reload()
        await reloadFolders()
    }

    func memberships(of id: Int64) async throws -> [ItemFolder] { try await core.itemFolders(id) }

    /// The access of the other people, read now. It throws when Apassy cannot tell.
    func vaultGrants() async throws -> [AccessGrant] {
        let before = generation
        let people = try await core.people()
        guard before == generation else { throw CoreError.cancelled }
        return people.grants(vaultName: vaultName ?? "this")
    }

    func hasLiveLinks(item: Int64, folders: [String]) async throws -> Bool {
        if try await core.links(target: .item(item)).links.contains(where: { $0.state == .live }) { return true }
        let roots = Set(folders.flatMap { uuid in (tree?.path(to: uuid).map(\.uuid) ?? []) + [uuid] })
        guard !roots.isEmpty else { return false }
        return try await core.links().links.contains {
            $0.state == .live && $0.root.kind == .folder && roots.contains($0.root.uuid)
        }
    }

    // MARK: - Links and folders

    public func createLink(target: LinkTarget, options: LinkOptions, in unlockID: String? = nil) async {
        guard self.target == target else { return }
        await run(in: unlockID) { try await core.createLink(target: target, options: options) }
    }

    public func revoke(_ uuid: String, in unlockID: String? = nil) async {
        await run(in: unlockID) { try await core.revokeLink(uuid: uuid) }
    }

    public func retry(in unlockID: String? = nil) async {
        guard let attempt, attempt.retry else { return }
        await run(in: unlockID) { try await core.retryLink(attempt.attempt) }
    }

    public func copy(_ uuid: String, in unlockID: String? = nil) async -> Bool {
        do {
            _ = try await VaultFence.$unlockID.withValue(unlockID ?? self.unlockID) { try await core.copyLink(uuid) }
            return true
        } catch {
            report(error)
            return false
        }
    }

    public func change(_ changes: [FolderChange], undoManager: UndoManager?, in unlockID: String? = nil) async {
        let before = generation
        do {
            try await applyFolderChanges(changes, undoManager: undoManager, in: unlockID)
        } catch {
            if before == generation { self.error = error.localizedDescription }
        }
    }

    public func applyFolderChanges(
        _ changes: [FolderChange], undoManager: UndoManager?, in unlockID: String? = nil
    ) async throws {
        let before = generation
        // The undo needs the same unlock, so it is known before the change.
        let unlock = await core.unlockToKeep(unlockID ?? self.unlockID)
        let result = try await VaultFence.$unlockID.withValue(unlock) { try await core.changeItemFolders(changes) }
        guard before == generation else { return }
        if let receipt = result.undo, let undoManager {
            registerUndo(receipt, manager: undoManager, in: unlock)
        }
    }

    public func moveSource(id: Int64, within folder: String?) async throws -> String? {
        guard let folder else { return nil }
        let before = generation
        let folders = try await core.itemFolders(id)
        guard generation == before, !Task.isCancelled else { throw CoreError.cancelled }
        if folders.contains(where: { $0.uuid == folder }) { return folder }
        if let source = folders.first(where: { membership in
            tree?.path(to: membership.uuid).contains { $0.uuid == folder } == true
        }) {
            return source.uuid
        }
        throw SharingFailure(code: "conflict", message: "The folders changed elsewhere. Try again.")
    }

    public func reportFolderError(_ error: any Error) {
        if (error as? CoreError) != .cancelled { self.error = error.localizedDescription }
    }

    public func moveItems(
        _ ids: [Int64], from: String?, to: String, undoManager: UndoManager?, in unlockID: String? = nil
    ) async {
        let before = generation
        let unlock = await core.unlockToKeep(unlockID ?? self.unlockID)
        var changes: [FolderChange] = []
        do {
            for id in ids {
                if let source = try await moveSource(id: id, within: from) {
                    changes.append(.move(id: id, from: source, to: to))
                    continue
                }
                // Without a folder on the screen, only an item in one folder has a clear source.
                let folders = try await core.itemFolders(id)
                guard folders.count < 2 else {
                    throw SharingFailure(
                        code: "conflict",
                        message: "An item is in more than one folder. Use “Move…” to choose which one it leaves."
                    )
                }
                if let only = folders.first {
                    changes.append(.move(id: id, from: only.uuid, to: to))
                } else {
                    changes.append(.add(id: id, to: to))
                }
            }
            guard before == generation else { return }
            try await applyFolderChanges(changes, undoManager: undoManager, in: unlock)
        } catch {
            if before == generation { self.error = error.localizedDescription }
        }
    }

    private func registerUndo(_ receipt: UInt64, manager: UndoManager, in unlock: String?) {
        undoManagers.removeAll { $0.manager == nil }
        if !undoManagers.contains(where: { $0.manager === manager }) {
            undoManagers.append(WeakUndoManager(manager: manager))
        }
        let before = generation
        manager.registerUndo(withTarget: self) { model in
            MainActor.assumeIsolated {
                _ = Task {
                    guard before == model.generation else { return }
                    do {
                        try await VaultFence.$unlockID.withValue(unlock) {
                            try await model.core.undoFolderChange(receipt)
                        }
                    } catch {
                        if before == model.generation { model.error = error.localizedDescription }
                    }
                }
            }
        }
        manager.setActionName("Change Folders")
    }

    public func createFolder(name: String, parent: String?, in unlockID: String? = nil) async throws -> String {
        let uuid = try await VaultFence.$unlockID.withValue(unlockID ?? self.unlockID) {
            try await core.createFolder(name: name, parent: parent)
        }
        await reloadFolders()
        return uuid
    }

    public func renameFolder(_ uuid: String, name: String, in unlockID: String? = nil) async throws {
        try await VaultFence.$unlockID.withValue(unlockID ?? self.unlockID) {
            try await core.renameFolder(uuid, name: name)
        }
        await reloadFolders()
    }

    public func moveFolder(_ uuid: String, to parent: String?, in unlockID: String? = nil) async throws {
        try await VaultFence.$unlockID.withValue(unlockID ?? self.unlockID) {
            try await core.moveFolder(uuid, to: parent)
        }
        await reloadFolders()
    }

    public func deleteFolder(_ uuid: String, in unlockID: String? = nil) async throws {
        _ = try await VaultFence.$unlockID.withValue(unlockID ?? self.unlockID) {
            try await core.deleteFolder(uuid)
        }
        await reloadFolders()
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.method == .touchID else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard checkID == nil || ownerCheck?.checkID == checkID else { return }
        if let step = peopleStep, step.runs {
            do {
                try await core.cancelPeopleStep(step.attempt)
                if ownerCheck?.attempt == step.attempt { setCheck(nil) }
                await reloadPeople()
            } catch { peopleError = error.localizedDescription }
        } else if let attempt {
            do {
                try await core.cancelLink(attempt.attempt)
                setCheck(nil)
                await refreshAttempt()
            } catch { report(error) }
        } else if let checkID {
            await finish(checkID, outcome: .cancelled)
        }
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if lease !== touchLease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id, !isSending else { return }
        touchLease?.invalidate()
        touchLease = nil
        isSending = true
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
            if ownerCheck?.checkID == id { setCheck(nil) }
            await refreshAttempt()
            if peopleStep?.runs == true { await reloadPeople() }
        } catch {
            if ownerCheck?.checkID == id {
                isSending = false
                message = error.localizedDescription
            }
        }
    }

    private func reloadSheet() async {
        guard let target else { return }
        sheetRead += 1
        let read = sheetRead
        do {
            let links = try await core.links(target: target)
            if read == sheetRead, self.target == target { sheetLinks = links }
        } catch {
            if read == sheetRead, self.target == target { sheetError = error.localizedDescription }
        }
    }

    private func run(in unlockID: String?, _ operation: () async throws -> LinkAttempt) async {
        guard !isWorking else { return }
        let unlock = unlockID ?? self.unlockID
        let before = generation
        isStarting = true
        attempt = nil
        sheetError = nil
        error = nil
        do {
            let result = try await VaultFence.$unlockID.withValue(unlock) { try await operation() }
            guard before == generation, isStarting else {
                if result.state == .checking { try? await core.cancelLink(result.attempt) }
                return
            }
            isStarting = false
            if let earlyCheck, earlyCheck.attempt == result.attempt { setCheck(earlyCheck) }
            earlyCheck = nil
            apply(result)
            await refreshAttempt()
        } catch {
            guard before == generation else { return }
            isStarting = false
            earlyCheck = nil
            report(error)
        }
    }

    private func refreshAttempt() async {
        guard let attempt, attempt.runs else { return }
        let before = generation
        do {
            let result = try await core.linkAttempt(attempt.attempt)
            if before == generation, self.attempt == attempt { apply(result) }
        } catch {
            if before == generation, self.attempt == attempt {
                self.attempt = nil
                setCheck(nil)
                report(error)
            }
        }
    }

    private func apply(_ attempt: LinkAttempt) {
        self.attempt = attempt
        if attempt.state != .checking { setCheck(nil) }
        if attempt.state == .failed, attempt.code != "cancelled", let message = attempt.message {
            report(SharingFailure(code: attempt.code ?? "internal", message: message))
        }
    }

    private func report(_ error: any Error) {
        if target != nil { sheetError = error.localizedDescription }
        else { self.error = error.localizedDescription }
    }

    private func receiveOwnerEvent(_ json: String) {
        guard let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) else { return }
        switch event {
        case .check(let check):
            guard check.subject == "sharing" else { return }
            if check.item == nil, isPeopleWorking {
                if check.attempt == peopleStep?.attempt { setCheck(check) } else if isStartingStep { earlyCheck = check }
                return
            }
            guard let target else { return }
            if case .item(let id) = target, check.item != UInt64(exactly: id) { return }
            if case .folder = target, check.item != nil { return }
            if check.attempt == attempt?.attempt, attempt?.state == .checking { setCheck(check) }
            else if isStarting { earlyCheck = check }
        case .cancel(let id):
            if earlyCheck?.checkID == id { earlyCheck = nil }
            if ownerCheck?.checkID == id { setCheck(nil) }
        }
    }

    private func setCheck(_ check: OwnerCheck?) {
        guard ownerCheck != check else { return }
        touchLease?.invalidate()
        touchLease = nil
        ownerCheck = check
        isSending = false
        message = nil
    }

    private func reset() {
        generation += 1
        closeSheet()
        closePeople()
        people = nil
        vaultName = nil
        tree = nil
        itemFolders = []
        itemLinks = []
        folderLinks = []
        linksAreComplete = false
        inspectedItem = nil
        error = nil
        for undo in undoManagers { undo.manager?.removeAllActions(withTarget: self) }
        undoManagers = []
    }
}
