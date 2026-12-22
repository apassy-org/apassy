import ApassyMacKit
import SwiftUI

/// The details of an item in an additional vault. They are read only: every action uses the active
/// vault, so the card offers to make this vault the active one.
struct R9LibraryVaultDetail: View {
    let item: ItemDetails
    let vault: VaultStatus
    /// The name of the active vault.
    let active: String?
    let paths: [String]
    let isEnabled: Bool
    let makeActive: () -> Void
    let onCollapse: () -> Void

    @Environment(QuestionsModel.self) private var questions: QuestionsModel?

    var body: some View {
        R9Card {
            R9DetailHeader(item: item, vault: vault.name, production: false, onCollapse: onCollapse)
            switchRow
            ForEach(R9DetailSecret.all(of: item)) { secret in
                R9DetailValueRow(label: secret.label, value: "Protected")
            }
            value("Username", item.username)
            value("Website", item.website)
            value("Hosts", item.host)
            if item.service != item.host { value("Service", item.service) }
            value("Project", item.project)
            ForEach(item.details.filter { !$0.hidden && !$0.totp }) { detail in
                value(R9DetailSecret.name(detail.label, fallback: "Detail"), detail.value ?? "")
            }
            value("Folders", paths.joined(separator: ", "))
            if !item.notes.isEmpty { R9DetailValueRow(label: "Notes", value: item.notes, multiline: true) }
        }
    }

    @ViewBuilder private func value(_ label: String, _ value: String) -> some View {
        if !value.isEmpty { R9DetailValueRow(label: label, value: value) }
    }

    private var switchRow: some View {
        R9DetailRow {
            HStack(spacing: DS.s3) {
                Text(notice)
                    .font(.system(size: 14))
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: DS.s3)
                Button("Switch to \(vault.name)", action: makeActive)
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(!isEnabled)
            }
        }
    }

    private var notice: String {
        var text = "Read only. To reveal, copy, or change this item, make \(vault.name) the active vault. "
            + "Agents then use only \(vault.name)."
        if questions?.waiting.isEmpty == false {
            text += " The waiting requests of \(active ?? "the active vault") are denied."
        }
        return text
    }
}
