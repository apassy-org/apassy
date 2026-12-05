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

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var earlyCheck: OwnerCheck?
    @ObservationIgnored private var undoManagers: [WeakUndoManager] = []
    @ObservationIgnored private var vaultPath: String?
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var treeRead = 0
    @ObservationIgnored private var sheetRead = 0
    @ObservationIgnored private var itemRead = 0
    @ObservationIgnored private var sessionRead = 0
    @ObservationIgnored private let eventReload = CoreEventReload()

    private struct WeakUndoManager { weak var manager: UndoManager? }

    public init(core: MacCore) { self.core = core }

    public var isWorking: Bool { isStarting || attempt?.runs == true }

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
        guard event.topics.contains(where: { ["session", "items", "settings", "sync"].contains($0) }) else { return nil }
        return eventReload.schedule(event) { [weak self] in await self?.reload($0) }
    }

    private func reload(_ event: CoreEvent) async {
        if event.topics.contains("session") {
            sessionRead += 1
            let read = sessionRead
            guard let session = try? await core.session(), read == sessionRead else { return }
            if session.state != .unlocked || vaultPath != session.vault?.path {
                reset()
                vaultPath = session.state == .unlocked ? session.vault?.path : nil
            }
            guard session.state == .unlocked else { return }
        }
        guard !Task.isCancelled else { return }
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

    public func createLink(target: LinkTarget, options: LinkOptions) async {
        guard self.target == target else { return }
        await run { try await core.createLink(target: target, options: options) }
    }

    public func revoke(_ uuid: String) async {
        await run { try await core.revokeLink(uuid: uuid) }
    }

    public func retry() async {
        guard let attempt, attempt.retry else { return }
        await run { try await core.retryLink(attempt.attempt) }
    }

    public func copy(_ uuid: String) async -> Bool {
        do {
            _ = try await core.copyLink(uuid)
            return true
        } catch {
            report(error)
            return false
        }
    }

    public func change(_ changes: [FolderChange], undoManager: UndoManager?) async {
        let before = generation
        do {
            try await applyFolderChanges(changes, undoManager: undoManager)
        } catch {
            if before == generation { self.error = error.localizedDescription }
        }
    }

    public func applyFolderChanges(_ changes: [FolderChange], undoManager: UndoManager?) async throws {
        let before = generation
        let result = try await core.changeItemFolders(changes)
        guard before == generation else { return }
        if let receipt = result.undo, let undoManager {
            registerUndo(receipt, manager: undoManager)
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

    public func moveItems(_ ids: [Int64], from: String?, to: String, undoManager: UndoManager?) async {
        let before = generation
        var changes: [FolderChange] = []
        do {
            for id in ids {
                let source = try await moveSource(id: id, within: from)
                changes.append(.move(id: id, from: source, to: to))
            }
            guard before == generation else { return }
            try await applyFolderChanges(changes, undoManager: undoManager)
        } catch {
            if before == generation { self.error = error.localizedDescription }
        }
    }

    private func registerUndo(_ receipt: UInt64, manager: UndoManager) {
        undoManagers.removeAll { $0.manager == nil }
        if !undoManagers.contains(where: { $0.manager === manager }) {
            undoManagers.append(WeakUndoManager(manager: manager))
        }
        let before = generation
        manager.registerUndo(withTarget: self) { model in
            MainActor.assumeIsolated {
                _ = Task {
                    guard before == model.generation else { return }
                    do { try await model.core.undoFolderChange(receipt) }
                    catch { model.error = error.localizedDescription }
                }
            }
        }
        manager.setActionName("Change Folders")
    }

    public func createFolder(name: String, parent: String?) async throws -> String {
        let uuid = try await core.createFolder(name: name, parent: parent)
        await reloadFolders()
        return uuid
    }

    public func renameFolder(_ uuid: String, name: String) async throws {
        try await core.renameFolder(uuid, name: name)
        await reloadFolders()
    }

    public func moveFolder(_ uuid: String, to parent: String?) async throws {
        try await core.moveFolder(uuid, to: parent)
        await reloadFolders()
    }

    public func deleteFolder(_ uuid: String) async throws {
        _ = try await core.deleteFolder(uuid)
        await reloadFolders()
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.method == .touchID else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard checkID == nil || ownerCheck?.checkID == checkID else { return }
        if let attempt {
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

    private func run(_ operation: () async throws -> LinkAttempt) async {
        guard !isWorking else { return }
        let before = generation
        isStarting = true
        attempt = nil
        sheetError = nil
        error = nil
        do {
            let result = try await operation()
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
            guard check.subject == "sharing", let target else { return }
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
        tree = nil
        itemFolders = []
        itemLinks = []
        folderLinks = []
        inspectedItem = nil
        error = nil
        for undo in undoManagers { undo.manager?.removeAllActions(withTarget: self) }
        undoManagers = []
    }
}
