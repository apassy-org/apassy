import ApassyVaultKit
import SwiftUI

/// The same read-only results are used in History and its contextual search sheet.
struct RequestsHistoryList: View {
    let model: QuestionsModel
    let query: String
    let filter: RequestHistoryPresentation.Filter
    /// The vault that the list is narrowed to, or nil for all.
    var scope: RequestsVaultScope?
    /// The active filters with a way to remove them; empty in the search sheet.
    var filters: [RequestsFilterStrip.Filter] = []

    private var items: [RequestHistoryItem] {
        let all = model.history.map(RequestHistoryItem.question)
            + model.access.history.map(RequestHistoryItem.access)
        return all.filter { item in
            (scope == nil || item.vaultID == scope?.id) && item.matches(filter)
                && item.matches(query: query, vaultName: vaultName(item.vaultID))
        }
        .sorted { $0.date == $1.date ? $0.id < $1.id : $0.date > $1.date }
    }

    private func vaultName(_ id: String) -> String? {
        model.historyVaults.first { $0.vaultID == id }?.vaultName
    }

    private var isFiltered: Bool { !query.isEmpty || filter != .all || scope != nil }

    var body: some View {
        let items = self.items
        let days = Dictionary(grouping: items) { Calendar.current.startOfDay(for: $0.date) }
        let unavailable = model.historyVaults.filter {
            $0.availability != .available && (scope == nil || $0.vaultID == scope?.id)
        }
        RequestsList(isLazy: true) {
            RequestsFilterStrip(filters: filters)
            if model.historyLoading && items.isEmpty && !isFiltered {
                ProgressView("Loading history…")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 48)
            } else if items.isEmpty && model.historyError == nil && unavailable.isEmpty {
                ContentUnavailableView {
                    Label(isFiltered ? "No matching requests" : "No history yet", systemImage: "clock")
                } description: {
                    if !query.isEmpty { Text("Try another name.") }
                }
                .padding(.vertical, 48)
            }
            VStack(spacing: 12) {
                if let error = model.historyError {
                    RequestsStatusCard(
                        symbol: "exclamationmark.triangle", title: "Couldn’t refresh", text: historyMessage(for: error)
                    ) {
                        Button("Retry") { Task { await model.refreshHistory() } }
                            .buttonStyle(RequestsLinkButtonStyle())
                    }
                }
                ForEach(unavailable, id: \.vaultID) { vault in unavailableRow(vault) }
            }
            ForEach(days.keys.sorted(by: >), id: \.self) { day in
                Section {
                    ForEach(days[day] ?? []) { item in
                        RequestsHistoryRow(item: item, vaultName: vaultName(item.vaultID))
                    }
                } header: {
                    R9SectionHeader(RequestHistoryPresentation.dayTitle(day))
                        .padding(.top, 20)
                        .padding(.bottom, 4)
                }
            }
            DecisionNote(
                text: "Vault requests seen on this iPhone · Last 30 days · Up to 1,000 per vault. Wi-Fi requests are not saved here."
            )
            .padding(.top, 20)
        }
        .refreshable { await model.refreshHistory() }
    }

    /// A vault whose history does not show. Unlock opens its questions as in Waiting (Face ID, else
    /// the passphrase sheet), then History reads again.
    @ViewBuilder
    private func unavailableRow(_ vault: RequestHistoryVault) -> some View {
        let problem = vault.error.map { historyMessage(for: $0) }
        switch model.historyAvailability(vault) {
        case .off:
            RequestsStatusCard(
                symbol: "bell.slash", title: "Requests are off for \(vault.vaultName)",
                text: "This iPhone doesn’t approve this vault’s requests, so it has no history. Connect a Mac in Waiting."
            )
        case .locked:
            RequestsStatusCard(symbol: "lock", title: "\(vault.vaultName) is locked", text: problem) {
                if let locked = model.lockedVaults.first(where: { $0.id == vault.vaultID }) {
                    if model.opening.contains(locked.id) {
                        ProgressView().accessibilityLabel("Opening \(locked.name)")
                    } else {
                        Button("Unlock") {
                            Task {
                                await model.unlockTapped(locked)
                                await model.refreshHistory()
                            }
                        }
                        .buttonStyle(RequestsLinkButtonStyle())
                        .accessibilityLabel("Unlock \(locked.name)")
                    }
                }
            }
        default:
            RequestsStatusCard(
                symbol: "exclamationmark.triangle", title: "\(vault.vaultName) is unavailable", text: problem)
        }
    }

    private func historyMessage(for error: String) -> String {
        if error.contains("history_migration_blocked") {
            return "History needs its previous key. Encrypted history is preserved."
        }
        if error.contains("history_key_missing") {
            return "The history key is unavailable. Encrypted history is preserved."
        }
        if error.contains("history_storage_unavailable") {
            return "History storage is unavailable. Encrypted history is preserved."
        }
        return "History couldn’t be read. Encrypted history is preserved."
    }
}
