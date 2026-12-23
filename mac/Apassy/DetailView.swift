import ApassyMacKit
import SwiftUI

/// The details of an item as one card, in the expanded row of the vault list.
///
/// The card takes the full width and its natural height. It has no scroll view: the list scrolls it.
/// It also draws the identity of the item, so it replaces the collapsed row.
struct DetailView: View {
    let item: ItemDetails
    let session: SessionModel
    /// Closes the expanded row. Without it the card has no close control.
    var onCollapse: (() -> Void)?

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(ItemEditModel.self) private var edit: ItemEditModel?

    private var actions: ApassyMacKit.ItemActions? {
        guard let actions = edit?.actions, actions.id == item.id, actions.revision == item.revision else { return nil }
        return actions
    }

    private var visibleDetails: [Detail] { item.details.filter { !$0.hidden && !$0.totp } }
    private var variable: Detail? { visibleDetails.first { $0.name == "var" && $0.value?.isEmpty == false } }

    var body: some View {
        let template = item.template
        let secrets = R9DetailSecret.all(of: item)
        // With one secret the variable belongs to it. With more, the core does not say to which. The
        // main secret of a file has no row of its own.
        let noted = template != .file && secrets.count(where: { !$0.isCode }) == 1 ? variable : nil
        R9Card {
            R9DetailHeader(
                item: item, vault: session.session?.vault?.name, production: actions?.production == true,
                onCollapse: onCollapse
            )
            if let actions, let review = actions.review, let edit {
                ItemReviewSection(actions: actions, settings: review, model: edit)
            }
            if let template {
                ForEach(R9DetailEntry.all(of: item, template: template)) { entry($0, noted: noted) }
                if template == .file { R9DetailFileActions(item: item) }
            } else {
                ForEach(secrets) { secretRow($0, noted: noted) }
            }
            ItemActions(session: session, item: item)
            fields(noted: noted, template: template)
            R9DetailFolders(item: item)
            R9DetailSharing(item: item)
            R9DetailAgentAccess(item: item, session: session)
            footer
        }
        .task(id: item.id) { await sharing?.inspect(item.id) }
        .modifier(ItemActionsSheets(item: item))
    }

    private func secretRow(_ secret: R9DetailSecret, noted: Detail?) -> some View {
        ItemSecretRow(
            item: item, field: secret.id, label: secret.label,
            note: secret.isCode ? secret.note : noted?.value ?? secret.note
        )
    }

    @ViewBuilder private func entry(_ entry: R9DetailEntry, noted: Detail?) -> some View {
        switch entry.content {
        case .secret(let secret):
            secretRow(secret, noted: noted)
        case .value(let label, let text, let expiry):
            R9DetailValueRow(label: label, value: text, expiry: expiry)
        case .custom(let detail):
            if detail.name != noted?.name { detailRow(detail) }
        }
    }

    @ViewBuilder private func detailRow(_ detail: Detail) -> some View {
        if let value = detail.value, !value.isEmpty {
            R9DetailValueRow(
                label: R9DetailSecret.name(detail.label, fallback: "Detail"), value: value,
                mono: detail.name == "var"
            )
        }
    }

    /// The fields that every kind has. The rows of a structured type already have its details, and its
    /// service is only the marker of the type.
    @ViewBuilder private func fields(noted: Detail?, template: R9Template?) -> some View {
        valueRow("Username", item.username)
        valueRow("Website", item.website)
        valueRow("Hosts", item.host)
        if template == nil, item.service != item.host { valueRow("Service", item.service) }
        valueRow("Project", item.project)
        if template == nil {
            ForEach(visibleDetails.filter { $0.name != noted?.name }) { detailRow($0) }
            ItemProductionRow(item: item)
        }
        if !item.notes.isEmpty { R9DetailValueRow(label: "Notes", value: item.notes, multiline: true) }
    }

    @ViewBuilder private func valueRow(_ label: String, _ value: String) -> some View {
        if !value.isEmpty { R9DetailValueRow(label: label, value: value) }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 0) {
            R9DetailDivider()
            HStack(spacing: DS.s1) {
                ItemHeaderActions(item: item)
                Spacer(minLength: DS.s2)
                R9DetailMoveButton(item: item, session: session)
            }
            .buttonStyle(R9DetailQuietButtonStyle())
            // The text of the first and last action is on the margin of the card.
            .padding(.horizontal, R9.inset - DS.s2)
            .padding(.vertical, DS.s2)
        }
    }
}

#if DEBUG
private struct ItemRulesPreview: View {
    let session: SessionModel
    let id: Int64
    @State private var edit: ItemEditModel?

    var body: some View {
        Group {
            if let item = session.selectedItem, let edit {
                ScrollView { DetailView(item: item, session: session).padding(R9.inset) }
                    .background(R9.bg)
                    .environment(edit)
            }
        }
        .task(id: session.session?.state) {
            guard session.session?.state == .unlocked else { return }
            let model = ItemEditModel(core: session.core)
            model.start()
            edit = model
            await session.select(id)
            for await event in session.core.events {
                if let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(event.utf8)) {
                    await model.receive(event)
                }
            }
        }
    }
}

#Preview("Answers · Light") {
    FixturePreview { ItemRulesPreview(session: $0, id: 12) }
        .frame(width: DS.detailMin, height: 640)
        .preferredColorScheme(.light)
}

#Preview("Answers · Dark") {
    FixturePreview { ItemRulesPreview(session: $0, id: 12) }
        .frame(width: DS.detailMin, height: 640)
        .preferredColorScheme(.dark)
}

#Preview("Review · Light") {
    FixturePreview { ItemRulesPreview(session: $0, id: 13) }
        .frame(width: DS.detailMin, height: 640)
        .preferredColorScheme(.light)
}

#Preview("Review · Dark") {
    FixturePreview { ItemRulesPreview(session: $0, id: 13) }
        .frame(width: DS.detailMin, height: 640)
        .preferredColorScheme(.dark)
}
#endif
