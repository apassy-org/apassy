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
    @ObservationIgnored private(set) var searchTask: Task<Void, Never>?
    private var baseState: State = .idle
    private var snapshot: QuickSearch?
    private var searchID = UUID()
    private var copyID: UUID?

    public init(core: MacCore) {
        self.core = core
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
    /// The vault and the unlock that `results` came from.
    public var scope: VaultScope? { snapshot?.scope }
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
        search()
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
        search()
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
        if sessionChanged { search(refreshSession: true) }
        guard event.topics.contains("items") else { return }
        if isCopying {
            await itemEdit.receive(CoreEvent(topics: ["items"]))
        } else if !sessionChanged, copyID == nil || itemEdit.status == .idle, baseState != .searching {
            search()
        }
    }

    public func reload() { if isOpen { search() } }

    public func copyPrimary() async {
        guard let result = activeResult, let snapshot, clipboardNote == nil,
              baseState != .searching, !isCopying else { return }
        clearCopyStatus()
        guard result.copyLabel != nil else {
            baseState = .failed(Self.fileNotCopied)
            return
        }
        let id = UUID()
        copyID = id
        baseState = .copying(nil)
        if result.kind == .custom {
            // The search result of an older core offers a copy for a file too.
            do {
                let details = try await core.item(id: result.id)
                guard copyID == id else { return }
                guard details.id == result.id, details.revision == result.revision else {
                    copyID = nil
                    baseState = .failed(.changed)
                    return
                }
                if details.isStoredFile {
                    copyID = nil
                    baseState = .failed(Self.fileNotCopied)
                    return
                }
            } catch {
                guard copyID == id else { return }
                copyID = nil
                apply(error)
                return
            }
        }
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
            let current = try await core.scopedQuickSearch(query: query)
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

    private static let fileNotCopied = CoreError.notOffered
        .reported("Open the file in Apassy. Quick Access cannot copy it.")

    private func search(refreshSession: Bool = false) {
        if !refreshSession {
            resetCopy()
            baseState = .searching
        }
        searchTask?.cancel()
        let id = UUID()
        searchID = id
        let query = query
        searchTask = Task { [weak self, core] in
            do {
                try Task.checkCancellation()
                let result = try await core.scopedQuickSearch(query: query)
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

private extension ItemDetails {
    /// Whether the item holds a file. The marker and the secret contents must both be there: a free
    /// item with only one of them stays copyable. Unlike `template`, the order of the fields does not
    /// matter, so another secret before the contents is not copied in their place.
    var isStoredFile: Bool {
        R9Template.inList(isCustom: kind == .custom, service: service) == .file
            && secretFields.contains { $0.name == R9Template.file.mainName }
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
