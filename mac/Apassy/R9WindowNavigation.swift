import ApassyMacKit
import Observation
import SwiftUI

/// The sections of the main window, in the order of the tabs in its toolbar.
enum R9WindowTab: Int, CaseIterable, Identifiable {
    case vault = 1, requests, agents

    var id: Self { self }

    var title: String {
        switch self {
        case .vault: "Vault"
        case .requests: "Requests"
        case .agents: "Agents"
        }
    }

    var icon: String {
        switch self {
        case .vault: "key-round"
        case .requests: "circle-check"
        case .agents: "bot"
        }
    }

    var shortcut: KeyEquivalent { KeyEquivalent(Character("\(rawValue)")) }

    @MainActor static var available: [R9WindowTab] {
        allCases.filter {
            switch $0 {
            case .vault: true
            case .requests: HistoryRoot.isAvailable
            case .agents: AgentsRoot.isAvailable
            }
        }
    }
}

/// Where the main window is, and what another part of the app asked it to show.
///
/// The window puts it in the environment. A view that can answer a request reads the request with
/// `onChange(of:initial:)`, because the window can mount that view after the request.
@MainActor @Observable
final class R9WindowNavigation {
    private(set) var tab = R9WindowTab.vault

    /// The `HistoryRoute` that opened Requests. Nil when the owner opened the tab.
    private(set) var requestsFilter: String?
    /// Changes with each routed request, so the same route can open again.
    private(set) var requestsSequence: UInt64 = 0

    /// The item whose details the vault must open. The vault list calls `didOpenItem` after that.
    private(set) var itemToOpen: Int64?
    /// True until the vault list moves the focus to its search field.
    private(set) var wantsVaultSearch = false

    @ObservationIgnored private var delivery: Task<Void, Never>?

    /// Shows what another part of the app asked for. A route that names a record opens only while the
    /// vault that it came from is still unlocked. Otherwise it is dropped and never waits for an unlock:
    /// the same number can name another record in the vault that opens next.
    func open(_ request: RouteRequest, in model: SessionModel) {
        delivery?.cancel()
        delivery = Task { [weak self] in
            if request.route.namesRecord {
                guard let scope = request.scope, await model.isCurrent(scope) else { return }
            }
            guard let self, !Task.isCancelled, model.session?.state == .unlocked else { return }
            switch request.route {
            case .item(let id):
                if let id = Int64(exactly: id) { openItem(id, in: model) }
            case .history(let filter):
                if HistoryRoot.isAvailable { openRequests(filter) }
            case .settings:
                break
            }
        }
    }

    func select(_ tab: R9WindowTab) {
        guard tab != self.tab else { return }
        // An old route must not come back when the owner opens the tab.
        if tab == .requests { requestsFilter = nil }
        self.tab = tab
    }

    func openRequests(_ filter: String?) {
        requestsFilter = filter
        requestsSequence &+= 1
        tab = .requests
    }

    /// Opens the details of an item in the active vault. The filters of the list end, because the details
    /// are part of the list and the item can be behind any of them.
    func openItem(_ id: Int64, in model: SessionModel) {
        tab = .vault
        itemToOpen = id
        model.multiVault.filter = MultiVaultFilter()
        Task { await model.select(id) }
    }

    func didOpenItem(_ id: Int64) {
        if itemToOpen == id { itemToOpen = nil }
    }

    func searchVault() {
        tab = .vault
        wantsVaultSearch = true
    }

    /// Whether the search field must take the focus now. It answers true once for each request.
    func takeVaultSearch() -> Bool {
        guard wantsVaultSearch else { return false }
        wantsVaultSearch = false
        return true
    }

    /// Goes back to the vault and drops all requests: they belong to the session that ended.
    func reset() {
        delivery?.cancel()
        delivery = nil
        tab = .vault
        requestsFilter = nil
        itemToOpen = nil
        wantsVaultSearch = false
    }
}

extension FocusedValues {
    /// Nil when the main window cannot navigate: without focus, locked, or during a session change.
    @Entry var r9WindowNavigation: R9WindowNavigation? = nil
}

struct R9WindowCommands: Commands {
    @FocusedValue(\.r9WindowNavigation) private var navigation

    var body: some Commands {
        CommandGroup(before: .toolbar) {
            ForEach(R9WindowTab.available) { tab in
                Button(tab.title) { navigation?.select(tab) }
                    .keyboardShortcut(tab.shortcut, modifiers: .command)
            }
            .disabled(navigation == nil)
            Button("Search Vault") { navigation?.searchVault() }
                .keyboardShortcut("k", modifiers: .command)
                .disabled(navigation == nil)
            Divider()
        }
    }
}
