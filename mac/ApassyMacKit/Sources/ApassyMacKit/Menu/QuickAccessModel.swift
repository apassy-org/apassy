import Foundation
import Observation

@MainActor @Observable
public final class QuickAccessModel {
    public enum State: Equatable, Sendable {
        case idle, searching, results, locked, noVault
        case copying(UInt64?), checking(OwnerCheck), copied(UInt64?), failed(CoreError)
    }

    public private(set) var query = ""
    public private(set) var activeIndex = 0
    public private(set) var isOpen = false
    public let itemEdit: ItemEditModel

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let waitForDebounce: @Sendable () async throws -> Void
    @ObservationIgnored private(set) var searchTask: Task<Void, Never>?
    private var baseState: State = .idle
    private var snapshot: QuickSearch?
    private var searchID = UUID()
    private var copyID: UUID?

    public convenience init(core: MacCore) {
        self.init(core: core, waitForDebounce: { try await Task.sleep(nanoseconds: 80_000_000) })
    }

    init(core: MacCore, waitForDebounce: @escaping @Sendable () async throws -> Void) {
        self.core = core
        self.waitForDebounce = waitForDebounce
        itemEdit = ItemEditModel(core: core)
    }

    public var state: State {
        guard copyID != nil else { return baseState }
        if let check = itemEdit.ownerCheck { return .checking(check) }
        switch itemEdit.status {
        case .idle: return baseState
        case .starting: return .copying(nil)
        case .checking(let attempt): return .copying(attempt)
        case .done(let attempt): return .copied(attempt.clearIn)
        case .failed(let message): return .failed(.internal(message))
        }
    }

    public var vault: String? { snapshot?.vault }
    public var results: [QuickResult] { snapshot?.results ?? [] }
    public var activeResult: QuickResult? { results.indices.contains(activeIndex) ? results[activeIndex] : nil }
    public var clipboardNote: String? { snapshot?.clipboardNote }

    public var isCopying: Bool {
        switch state {
        case .copying, .checking: true
        default: false
        }
    }

    public func start() { itemEdit.start() }

    public func stop() {
        close()
        itemEdit.stop()
    }

    public func open() {
        guard !isOpen else { return }
        isOpen = true
        query = ""
        search(debounce: false)
    }

    public func close() {
        isOpen = false
        searchTask?.cancel()
        searchTask = nil
        searchID = UUID()
        resetCopy()
        snapshot = nil
        activeIndex = 0
        baseState = .idle
    }

    public func setQuery(_ query: String) {
        guard isOpen, !isCopying, self.query != query else { return }
        self.query = query
        snapshot = nil
        activeIndex = 0
        search(debounce: true)
    }

    public func moveSelection(by offset: Int) {
        guard !isCopying, !results.isEmpty else { return }
        select(max(0, min(results.count - 1, activeIndex + offset)))
    }

    public func select(_ index: Int) {
        guard !isCopying, results.indices.contains(index), index != activeIndex else { return }
        clearCopyStatus()
        activeIndex = index
    }

    public func receive(_ event: CoreEvent) async {
        guard isOpen else { return }
        let sessionChanged = event.topics.contains("session")
        if sessionChanged { search(debounce: false, refreshSession: true) }
        guard event.topics.contains("items") else { return }
        if isCopying {
            await itemEdit.receive(CoreEvent(topics: ["items"]))
        } else if !sessionChanged, copyID == nil || itemEdit.status == .idle, baseState != .searching {
            search(debounce: false)
        }
    }

    public func reload() { if isOpen { search(debounce: false) } }

    public func copyPrimary() async {
        guard let result = activeResult, let snapshot, clipboardNote == nil,
              baseState != .searching, !isCopying else { return }
        clearCopyStatus()
        let id = UUID()
        copyID = id
        baseState = .copying(nil)
        await itemEdit.select(id: result.id, revision: result.revision)
        guard copyID == id else { return }
        if let note = itemEdit.actions?.clipboardNote {
            copyID = nil
            baseState = .failed(.unavailable.reported(note))
            return
        }
        guard let actions = itemEdit.actions, let field = result.primaryField(in: actions) else {
            copyID = nil
            baseState = .failed(.notOffered)
            return
        }
        baseState = .results
        await itemEdit.copy(id: result.id, revision: result.revision, field: field, session: snapshot.session)
    }

    /// The caller writes the visible username as ordinary text. Recheck the
    /// result first so a replaced, archived, or changed login cannot be copied.
    public func copyUsername(write: (String) -> Bool) async {
        guard let result = activeResult, result.kind == .login, result.username != nil,
              let snapshot, baseState != .searching, !isCopying else { return }
        clearCopyStatus()
        let id = UUID()
        copyID = id
        baseState = .copying(nil)
        do {
            let current = try await core.quickSearch(query: query)
            guard copyID == id else { return }
            copyID = nil
            guard current.session == snapshot.session,
                  let row = current.results.first(where: { $0.id == result.id && $0.revision == result.revision }),
                  let username = row.username else {
                baseState = .failed(.changed)
                return
            }
            baseState = write(username) ? .copied(nil) : .failed(.unavailable)
        } catch {
            guard copyID == id else { return }
            copyID = nil
            apply(error)
        }
    }

    private func search(debounce: Bool, refreshSession: Bool = false) {
        if !refreshSession {
            resetCopy()
            baseState = .searching
        }
        searchTask?.cancel()
        let id = UUID()
        searchID = id
        let query = query
        searchTask = Task { [weak self, waitForDebounce, core] in
            do {
                if debounce { try await waitForDebounce() }
                try Task.checkCancellation()
                let result = try await core.quickSearch(query: query)
                guard let self, searchID == id, !Task.isCancelled else { return }
                let sameSession = snapshot?.session == result.session
                let selected = sameSession ? activeResult?.id : nil
                if refreshSession, !sameSession {
                    resetCopy()
                    activeIndex = 0
                }
                snapshot = result
                activeIndex = result.results.firstIndex(where: { $0.id == selected })
                    ?? min(activeIndex, max(0, result.results.count - 1))
                if !refreshSession || !sameSession || baseState == .searching {
                    baseState = .results
                }
            } catch {
                guard let self, searchID == id, !Task.isCancelled else { return }
                if refreshSession {
                    let coreError = error as? CoreError
                    if coreError == .locked || coreError == .noVault {
                        resetCopy()
                    } else if snapshot != nil {
                        if baseState == .searching { baseState = .results }
                        return
                    }
                }
                apply(error)
            }
        }
    }

    private func apply(_ error: any Error) {
        let error = error as? CoreError ?? .internal("Apassy could not search for credentials.")
        snapshot = nil
        activeIndex = 0
        switch error {
        case .locked: baseState = .locked
        case .noVault: baseState = .noVault
        default: baseState = .failed(error)
        }
    }

    private func clearCopyStatus() {
        resetCopy()
        baseState = .results
    }

    private func resetCopy() {
        copyID = nil
        itemEdit.deselect()
    }
}

private extension QuickResult {
    func primaryField(in actions: ItemActions) -> String? {
        guard actions.clipboard, !actions.archived else { return nil }
        let field: String
        switch kind {
        case .login, .database: field = "password"
        case .apiKey: field = "token"
        case .sshKey: field = "private_key"
        case .custom: return actions.copyable.first { !$0.hasPrefix("x_") }
        }
        if actions.copyable.contains(field) { return field }
        // Older items can have one generic secret field.
        return actions.copyable.contains("secret") ? "secret" : nil
    }
}
