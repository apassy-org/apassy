import Foundation

extension FakeTransport {
    static var menuBarHandlers: [String: Handler] {
        [
            "menu": { transport, data in
                guard (try? JSONDecoder().decode(MenuRequest.self, from: data)) != nil else {
                    return try transport.failure("invalid_input", "Invalid request.")
                }
                let session = transport.session
                let vault = session.vault.map { MenuSnapshot.Vault(name: $0.name, state: session.state) }
                let count = session.state == .unlocked ? transport.activeItems.filter { !$0.archived }.count : nil
                return try transport.success(MenuSnapshot(vault: vault, credentials: count))
            },
            "panel_presence": { transport, data in
                guard (try? JSONDecoder().decode(PanelPresenceRequest.self, from: data)) != nil else {
                    return try transport.failure("invalid_input", "Invalid request.")
                }
                return try transport.success(EmptyResult())
            },
        ]
    }
}
