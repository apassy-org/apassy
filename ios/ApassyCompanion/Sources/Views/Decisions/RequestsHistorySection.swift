import ApassyVaultKit
import SwiftUI

/// The history under the cards: read-only rows by day. The clock of the cards ticks each second, so
/// this view compares its input and stays as it is until the history or the filter changes.
struct RequestsHistorySection: View, Equatable {
    let model: QuestionsModel
    let index: RequestsHistoryIndex
    let filter: RequestsFilter
    /// The requests that a card shows, or that wait outside the filter.
    let cardKeys: Set<RequestKey>
    /// The vaults that already have a row above.
    let shownAbove: Set<String>
    let hasCards: Bool
    /// The start of today: "Today" becomes "Yesterday" at midnight.
    let today: Date

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.index === rhs.index && lhs.filter == rhs.filter && lhs.cardKeys == rhs.cardKeys
            && lhs.shownAbove == rhs.shownAbove && lhs.hasCards == rhs.hasCards && lhs.today == rhs.today
    }

    var body: some View {
        let days = index.days(filter, without: cardKeys)
        let unavailable = RequestsVaultRows.fromHistory(model.historyVaults, shownAbove: shownAbove, filter: filter)
        // A failed read of the list has its own row above.
        let error = model.refreshError == nil && filter.showsHistory ? model.historyError : nil
        LazyVStack(alignment: .leading, spacing: 0) {
            if error != nil || !unavailable.isEmpty {
                VStack(spacing: 12) {
                    if let error {
                        RequestsStatusCard(
                            symbol: "exclamationmark.triangle", title: "Couldn’t refresh",
                            text: Self.message(for: error)
                        ) {
                            Button("Retry") { Task { await model.refreshHistory() } }
                                .buttonStyle(RequestsLinkButtonStyle())
                        }
                    }
                    ForEach(unavailable, id: \.vaultID) { vault in unavailableRow(vault) }
                }
                .padding(.top, 12)
            } else if days.isEmpty, !hasCards, !filter.search.isEmpty || filter.kind.isOutcome {
                Text("No matching requests")
                    .font(.headline)
                    .foregroundStyle(R9.fg)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
            }
            ForEach(days) { day in
                Section {
                    ForEach(day.items) { item in
                        RequestsHistoryRow(item: item, vaultName: index.vaultName(item.vaultID))
                    }
                } header: {
                    R9SectionHeader(RequestHistoryPresentation.dayTitle(day.id))
                        .padding(.top, 20)
                        .padding(.bottom, 4)
                }
            }
            if !days.isEmpty {
                DecisionNote(
                    text: "Vault requests seen on this iPhone · Last 30 days · Up to 1,000 per vault. Wi-Fi requests are not saved here."
                )
                .padding(.top, 20)
            }
        }
    }

    /// A vault whose history does not show and that has no row above.
    @ViewBuilder
    private func unavailableRow(_ vault: RequestHistoryVault) -> some View {
        let problem = vault.error.map(Self.message)
        switch model.historyAvailability(vault) {
        case .off:
            RequestsStatusCard(
                symbol: "bell.slash", title: "Requests are off for \(vault.vaultName)",
                text: model.wifiOnlyVaultNames.contains(vault.vaultName)
                    ? Decisions.wifiOnlyLine(vault: vault.vaultName) : nil)
        case .locked:
            RequestsStatusCard(symbol: "lock", title: "\(vault.vaultName) is locked", text: problem)
        default:
            RequestsStatusCard(
                symbol: "exclamationmark.triangle", title: "\(vault.vaultName) is unavailable", text: problem)
        }
    }

    static func message(for error: String) -> String {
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
