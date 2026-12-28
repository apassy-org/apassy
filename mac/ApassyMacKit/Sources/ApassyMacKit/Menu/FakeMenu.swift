// Measurement only: a changed source file.
import Foundation

extension FakeTransport {
    /// Each lock, unlock, and switch changes the revision, as each unlock changes `unlock_id`.
    private var menuScope: VaultScope? {
        guard session.state == .unlocked, let path = session.vault?.path else { return nil }
        return VaultScope(path: path, unlockID: "synthetic-unlock-\(syntheticSessionRevision)")
    }

    static var menuBarHandlers: [String: Handler] {
        [
            "menu": { transport, data in
                guard let request = try? JSONDecoder().decode(MenuRequest.self, from: data) else {
                    return try transport.failure("invalid_input", "Invalid request.")
                }
                let session = transport.session
                let vault = session.vault.map { MenuSnapshot.Vault(name: $0.name, state: session.state) }
                let count = session.state == .unlocked ? transport.activeItems.filter { !$0.archived }.count : nil
                let now = Date.now.timeIntervalSince1970
                let today: [TodayEntry] = count == nil || transport.activeItems.isEmpty ? [] : [
                    TodayEntry(id: 812, at: now, agent: "Codex", credentials: ["Resend"],
                               outcome: .allowedByYou, device: nil, production: false),
                    TodayEntry(id: 811, at: now - 180, agent: "Claude Code", credentials: ["Stripe test"],
                               outcome: .allowedByBouncer, device: nil, production: false),
                ].filter { $0.at >= Double(request.since) }
                return try transport.success(MenuSnapshot(
                    vault: vault, credentials: count, today: today,
                    scope: request.scope == true ? transport.menuScope : nil
                ))
            },
            "quick_search": { transport, data in
                guard let request = try? JSONDecoder().decode(QuickSearchRequest.self, from: data),
                      (1...20).contains(request.limit ?? 8) else {
                    return try transport.failure("invalid_input", "Use a limit from 1 to 20.")
                }
                let session = transport.session
                guard let vault = session.vault else {
                    return try transport.failure("no_vault", "Open a vault first.")
                }
                guard session.state == .unlocked else {
                    return try transport.failure("locked", "Unlock the vault first.")
                }
                let query = request.query
                let items = transport.activeItems.filter { item in
                    !item.archived && (query.isEmpty || [item.name, item.username, item.website, item.host]
                        .contains { $0.localizedCaseInsensitiveContains(query) })
                }
                let results = items.prefix(request.limit ?? 8).map { item in
                    QuickResult(
                        id: item.id, name: item.name, kind: item.kind,
                        variable: item.details.first { $0.name == "var" && !$0.hidden }?.value,
                        username: item.kind == .login && !item.username.isEmpty ? item.username : nil,
                        production: item.name == "Stripe live", revision: item.revision,
                        copyLabel: item.kind == .login ? "Copy Password" : "Copy Secret"
                    )
                }
                return try transport.success(QuickSearch(
                    vault: vault.name, session: vault.path, results: results,
                    scope: request.scope == true ? transport.menuScope : nil
                ))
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
