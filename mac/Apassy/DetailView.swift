import ApassyMacKit
import SwiftUI

struct DetailView: View {
    let item: ItemDetails
    let session: SessionModel
    @Environment(SharingModel.self) private var sharing: SharingModel?

    private var hiddenDetails: [Detail] { item.details.filter { $0.hidden || $0.totp } }
    private var visibleDetails: [Detail] { item.details.filter { !$0.hidden && !$0.totp } }

    var body: some View {
        Form {
            Section {
                ForEach(item.secretFields.filter { field in !hiddenDetails.contains { $0.name == field.name } }) { field in
                    maskedRow(field.name, label: field.label)
                }
                ForEach(hiddenDetails) { detail in maskedRow(detail.name, label: detail.label) }
                visibleRow("Username", item.username)
                visibleRow("Website", item.website)
            } header: {
                HStack(spacing: DS.s3) {
                    Tile(icon: item.kind.icon, size: DS.lead)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(item.name).font(.system(size: 20, weight: .bold)).foregroundStyle(.primary)
                        ItemSubtitle(item: item)
                    }
                    Spacer()
                    ItemHeaderActions(item: item, folder: session.folder)
                }
                .padding(.bottom, DS.s2)
                .textCase(nil)
            }
            Section {
                ForEach(visibleDetails) { detail in
                    if let value = detail.value { fieldRow(detail.label, value, mono: detail.name == "var") }
                }
                visibleRow("Hosts", item.host)
                if item.service != item.host { visibleRow("Service", item.service) }
                visibleRow("Project", item.project)
                visibleRow("Notes", item.notes)
                ItemProductionRow(item: item)
                if item.archived { LabeledContent("Status", value: "Archived") }
            }
            AccessSection(item: item)
            ItemActions(session: session, item: item)
        }
        .formStyle(.grouped)
        .task(id: item.id) { await sharing?.inspect(item.id) }
        .modifier(ItemActionsSheets(item: item))
    }

    private func maskedRow(_ name: String, label: String) -> some View {
        ItemSecretRow(item: item, field: name, label: label)
    }

    @ViewBuilder private func visibleRow(_ label: String, _ value: String) -> some View {
        if !value.isEmpty { fieldRow(label, value) }
    }

    private func fieldRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(label).font(.callout).foregroundStyle(.secondary)
                Text(value).font(mono ? .system(size: 12, design: .monospaced) : .body)
            }
            Spacer()
        }
    }
}

#if DEBUG
#Preview("Credential detail · Light") {
    FixturePreview { model in
        if let item = model.selectedItem { DetailView(item: item, session: model) }
    }
    .frame(width: 386, height: 360)
    .preferredColorScheme(.light)
}

#Preview("Credential detail · Dark") {
    FixturePreview { model in
        if let item = model.selectedItem { DetailView(item: item, session: model) }
    }
    .frame(width: 386, height: 360)
    .preferredColorScheme(.dark)
}
#endif
