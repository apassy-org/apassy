import Foundation

struct MenuRequest: Codable, Sendable {
    private(set) var op = "menu"
    let since: UInt64
}

struct PanelPresenceRequest: Codable, Sendable {
    private(set) var op = "panel_presence"
    let state: MenuPanelState
}

extension MacCore {
    public func menu(since: UInt64) async throws -> MenuSnapshot {
        try await send(MenuRequest(since: since))
    }

    public func panelPresence(_ state: MenuPanelState) async throws {
        let _: EmptyResult = try await send(PanelPresenceRequest(state: state))
    }
}
