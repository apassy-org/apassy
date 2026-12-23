import Foundation

struct MenuRequest: Codable, Sendable {
    private(set) var op = "menu"
    let since: UInt64
    /// Nil: a reply without `scope`.
    var scope: Bool? = nil
}

struct QuickSearchRequest: Codable, Sendable {
    private(set) var op = "quick_search"
    let query: String
    let limit: Int?
    var scope: Bool? = nil
}

struct PanelPresenceRequest: Codable, Sendable {
    private(set) var op = "panel_presence"
    let state: MenuPanelState
}

extension MacCore {
    public func menu(since: UInt64) async throws -> MenuSnapshot {
        try await send(MenuRequest(since: since))
    }

    /// The menu with the vault and the unlock that it came from.
    func scopedMenu(since: UInt64) async throws -> MenuSnapshot {
        try await send(MenuRequest(since: since, scope: true))
    }

    /// The vault that is unlocked in the core now. Nil while it is locked.
    func vaultScope() async throws -> VaultScope? {
        // No decision is this new, so the reply has no entry.
        try await scopedMenu(since: UInt64(Int64.max)).scope
    }

    public func quickSearch(query: String, limit: Int? = nil) async throws -> QuickSearch {
        try await send(QuickSearchRequest(query: query, limit: limit))
    }

    func scopedQuickSearch(query: String) async throws -> QuickSearch {
        try await send(QuickSearchRequest(query: query, limit: nil, scope: true))
    }

    public func panelPresence(_ state: MenuPanelState) async throws {
        let _: EmptyResult = try await send(PanelPresenceRequest(state: state))
    }
}
