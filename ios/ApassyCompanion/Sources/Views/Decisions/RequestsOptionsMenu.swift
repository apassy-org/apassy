import ApassyVaultKit
import SwiftUI

/// The one menu of the Requests tab: search, filters, the history of each vault, and the connections.
struct RequestsOptionsMenu: View {
    let model: QuestionsModel?
    @Binding var filter: RequestsFilter
    let scopes: [RequestsVaultScope]
    /// The names of the active filters.
    let active: [String]
    /// The Mac on Wi-Fi, while one is paired.
    let macName: String?
    let search: () -> Void
    let connect: () -> Void
    let showMac: () -> Void
    let clear: (RequestHistoryVault) -> Void

    var body: some View {
        Menu {
            Button("Search Requests", systemImage: "magnifyingglass", action: search)
            Picker("Show", selection: $filter.kind) {
                ForEach(RequestHistoryPresentation.Filter.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.inline)
            if scopes.count > 1 {
                Picker("Vault", systemImage: "square.stack", selection: $filter.vaultID) {
                    Text("All vaults").tag(String?.none)
                    ForEach(scopes) { Text(verbatim: $0.name).tag(String?.some($0.id)) }
                }
                .pickerStyle(.menu)
            }
            // The Mac makes no new Wi-Fi pairing codes (ADR 0028): "Mac on Wi-Fi" shows only while
            // one is paired.
            Section {
                if model?.canConnect == true {
                    Button("Connect this iPhone", systemImage: "qrcode.viewfinder", action: connect)
                }
                if let macName {
                    Button("\(macName) on Wi-Fi", systemImage: "wifi", action: showMac)
                }
            }
            Section {
                ForEach(model?.clearableHistoryVaults ?? [], id: \.vaultID) { vault in
                    Button("Clear \(vault.vaultName) History", systemImage: "trash", role: .destructive) { clear(vault) }
                }
            }
        } label: {
            Label("Request options", systemImage: active.isEmpty ? "ellipsis" : "line.3.horizontal.decrease")
        }
        .tint(R9.fg)
        .accessibilityValue(active.isEmpty ? "" : "Filtered: " + active.joined(separator: ", "))
    }
}
