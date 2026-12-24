import ApassyVaultKit
import SwiftUI

struct RequestsHistoryView: View {
    let model: QuestionsModel
    @Binding var query: String
    @Binding var filter: RequestHistoryPresentation.Filter
    /// The vaults that the list can be narrowed to; Waiting uses the same choice.
    let scopes: [RequestsVaultScope]
    @Binding var scopeID: String?
    @State private var clearVaultID: String?
    @State private var showsClearConfirmation = false
    @State private var showsSearch = false

    private var scope: RequestsVaultScope? { scopes.first { $0.id == scopeID } }
    private var isFiltered: Bool { !query.isEmpty || filter != .all || scope != nil }

    private var filters: [RequestsFilterStrip.Filter] {
        var active: [RequestsFilterStrip.Filter] = []
        if let scope { active.append(.init(name: scope.name) { scopeID = nil }) }
        if filter != .all { active.append(.init(name: filter.rawValue) { filter = .all }) }
        if !query.isEmpty { active.append(.init(name: "“\(query)”") { query = "" }) }
        return active
    }

    private var filterText: String {
        isFiltered ? "Filtered: " + filters.map(\.name).joined(separator: ", ") : "All requests"
    }

    private var clearableVaults: [RequestHistoryVault] {
        guard !model.historyLoading, model.historyError == nil else { return [] }
        let now = Int64(Date().timeIntervalSince1970)
        return model.historyVaults.filter { vault in
            vault.availability == .available && !vault.entries.isEmpty
                && !vault.entries.contains { entry in
                    entry.attemptedAt != nil && entry.outcome == nil && entry.expiresAt > now
                }
        }
    }

    private var clearVaultName: String {
        model.historyVaults.first { $0.vaultID == clearVaultID }?.vaultName ?? "this vault’s"
    }

    var body: some View {
        RequestsHistoryList(model: model, query: query, filter: filter, scope: scope, filters: filters)
        .task { await model.refreshHistory() }
        .onChange(of: model.historyVaults.filter { $0.availability == .available }.map(\.vaultID)) { old, current in
            if !Set(old).isSubset(of: Set(current)) { query = "" }
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu("History options", systemImage: isFiltered ? "line.3.horizontal.decrease" : "ellipsis") {
                    Button("Search History", systemImage: "magnifyingglass") { showsSearch = true }
                    if !query.isEmpty {
                        Button("Clear Search", systemImage: "xmark.circle") { query = "" }
                    }
                    Picker("History filter", selection: $filter) {
                        ForEach(RequestHistoryPresentation.Filter.allCases) { Text($0.rawValue).tag($0) }
                    }
                    RequestsScopePicker(scopes: scopes, scopeID: $scopeID)
                    if !clearableVaults.isEmpty {
                        Section {
                            ForEach(clearableVaults, id: \.vaultID) { vault in
                                Button("Clear \(vault.vaultName) History", role: .destructive) {
                                    clearVaultID = vault.vaultID
                                    showsClearConfirmation = true
                                }
                            }
                        }
                    }
                }
                .tint(R9.fg)
                .accessibilityValue(filterText)
            }
        }
        .sheet(isPresented: $showsSearch) {
            RequestsHistorySearchSheet(model: model, query: $query, filter: $filter, scope: scope)
        }
        .confirmationDialog("Clear \(clearVaultName) history on this iPhone?", isPresented: $showsClearConfirmation, titleVisibility: .visible) {
            Button("Clear History", role: .destructive, action: clearHistory)
            Button("Cancel", role: .cancel) { clearVaultID = nil }
        } message: {
            Text("This deletes saved request metadata from this iPhone. It does not change any permissions or Mac records.")
        }
    }

    private func clearHistory() {
        guard let clearVaultID,
            clearableVaults.contains(where: { $0.vaultID == clearVaultID }) else {
            self.clearVaultID = nil
            return
        }
        Task { await model.clearLocalHistory(vaultID: clearVaultID) }
        self.clearVaultID = nil
    }
}

/// The vault filter of both menus: a submenu, and nothing while there is one vault.
struct RequestsScopePicker: View {
    let scopes: [RequestsVaultScope]
    @Binding var scopeID: String?

    var body: some View {
        if scopes.count > 1 {
            Picker("Vault", systemImage: "square.stack", selection: $scopeID) {
                Text("All vaults").tag(String?.none)
                ForEach(scopes) { Text(verbatim: $0.name).tag(String?.some($0.id)) }
            }
            .pickerStyle(.menu)
        }
    }
}
