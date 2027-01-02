import ApassyVaultKit
import SwiftUI

/// Weak, reused, and old passwords, and conflict copies. The core checks the passwords in memory
/// and answers item IDs only. The Vault tab pushes it; its items open through the destinations of
/// that stack.
struct WatchtowerView: View {
    @Environment(VaultModel.self) private var vault

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
            .navigationTitle("Weak and reused passwords")
            .navigationSubtitle(vault.openVaults.count > 1 ? vault.vault?.name ?? "" : "")
            .navigationBarTitleDisplayMode(.inline)
            .refreshable { await vault.refreshWatchtower() }
            .task { await vault.refreshWatchtower() }
    }

    @ViewBuilder
    private var content: some View {
        if let report = vault.watchtower {
            switch WatchtowerLook(report) {
            case .issues: list(report)
            case .clear: message(report, symbol: "checkmark.shield.fill", color: R9.ok)
            case .nothingChecked: message(report, symbol: "shield", color: R9.mut)
            }
        } else {
            ProgressView()
        }
    }

    private func message(_ report: WatchtowerReport, symbol: String, color: Color) -> some View {
        ContentUnavailableView {
            Label {
                Text(WatchtowerLook.title(report))
            } icon: {
                Image(systemName: symbol).foregroundStyle(color)
            }
        } description: {
            Text(WatchtowerLook.detail(report))
        }
    }

    private func list(_ report: WatchtowerReport) -> some View {
        R9Form {
            Section {
                R9Identity(
                    symbol: "exclamationmark.shield.fill",
                    title: WatchtowerLook.title(report), subtitle: WatchtowerLook.detail(report))
                    .listRowBackground(R9.panel)
            }
            rows("Weak passwords", report.weak, footer: "Short or easy to guess. Change them on the website, then here.")
            ForEach(Array(report.reused.enumerated()), id: \.offset) { index, group in
                rows(
                    index == 0 ? "Reused passwords" : nil, group,
                    footer: "These \(group.count) items use the same password. Give each its own.")
            }
            rows("Old passwords", report.old, footer: "Not changed for more than a year.")
            rows(
                "Conflict copies", report.conflicts,
                footer: "A sync kept two versions of an item. Open one to see what differs.")
        }
        .environment(\.defaultMinListRowHeight, R9.rowHeight)
        .scrollContentBackground(.hidden)
    }

    @ViewBuilder
    private func rows(_ title: String?, _ ids: [UInt64], footer: String) -> some View {
        let items = ids.compactMap { vault.item($0) }
        if !items.isEmpty {
            Section {
                ForEach(items) { item in
                    ItemListRow(item: item)
                }
                .listRowBackground(R9.panel)
                .listRowSeparatorTint(R9.stroke)
            } header: {
                if let title { R9SectionHeader(title).textCase(nil) }
            } footer: {
                Text(footer).foregroundStyle(R9.mut)
            }
        }
    }
}
