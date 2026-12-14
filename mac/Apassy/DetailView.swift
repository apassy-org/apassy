import AppKit
import ApassyMacKit
import SwiftUI

struct DetailView: View {
    let item: ItemDetails
    let session: SessionModel
    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(ItemEditModel.self) private var edit: ItemEditModel?

    private var actions: ApassyMacKit.ItemActions? {
        guard let actions = edit?.actions, actions.id == item.id, actions.revision == item.revision else { return nil }
        return actions
    }

    private var hiddenDetails: [Detail] { item.details.filter { $0.hidden || $0.totp } }
    private var visibleDetails: [Detail] { item.details.filter { !$0.hidden && !$0.totp } }

    var body: some View {
        ScrollViewReader { reader in
            detailForm
                .onChange(of: edit?.ownerCheck?.checkID) {
                    if edit?.isConfirmingReview == true, edit?.ownerCheck != nil {
                        reader.scrollTo(ItemReviewSection.checkAnchor, anchor: .bottom)
                    }
                }
        }
        .task(id: item.id) { await sharing?.inspect(item.id) }
        .modifier(ItemActionsSheets(item: item))
    }

    private var detailForm: some View {
        Form {
            Section {
                ForEach(item.secretFields.filter { field in !hiddenDetails.contains { $0.name == field.name } }) { field in
                    maskedRow(field.name, label: field.label)
                }
                ForEach(hiddenDetails) { detail in maskedRow(detail.name, label: detail.label) }
                visibleRow("Username", item.username)
                visibleRow("Website", item.website)
            } header: {
                CredentialHeader(item: item, folder: session.folder)
                    .padding(.bottom, DS.s2)
                    .textCase(nil)
            }
            if let actions, let review = actions.review, let edit {
                ItemReviewSection(actions: actions, settings: review, model: edit)
            }
            Section {
                ForEach(visibleDetails) { detail in
                    if let value = detail.value { fieldRow(detail.label, value, mono: detail.name == "var") }
                }
                visibleRow("Hosts", item.host)
                if item.service != item.host { visibleRow("Service", item.service) }
                visibleRow("Project", item.project)
                visibleRow("Notes", item.notes, multiline: true)
                ItemProductionRow(item: item)
                if item.archived { LabeledContent("Status", value: "Archived") }
            }
            if let actions, let edit { ItemAnswersSection(actions: actions, model: edit) }
            if session.canInteractWithDetail, let vault = session.session?.vault {
                let context = ScopedAgentAccessSection.Context(vault: vault.path, item: item.id)
                ScopedAgentAccessSection(context: context, session: session)
                    .id(context)
            }
            AccessSection(item: item)
            ItemActions(session: session, item: item)
        }
        .formStyle(.grouped)
    }

    private func maskedRow(_ name: String, label: String) -> some View {
        ItemSecretRow(item: item, field: name, label: label)
    }

    @ViewBuilder private func visibleRow(_ label: String, _ value: String, multiline: Bool = false) -> some View {
        if !value.isEmpty { fieldRow(label, value, multiline: multiline) }
    }

    private func fieldRow(_ label: String, _ value: String, mono: Bool = false, multiline: Bool = false) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(label).font(.callout).foregroundStyle(.secondary)
                Text(value).font(mono ? .system(size: 12, design: .monospaced) : .body)
                    .lineLimit(multiline ? nil : 1)
                    .help(value)
                    .textSelection(.enabled)
            }
            Spacer()
        }
    }
}

private struct CredentialHeader: View {
    let item: ItemDetails
    let folder: FolderFilter?
    @State private var titleWidth: CGFloat = 0

    private static let titleSize: CGFloat = 20
    private static let titleFont = NSFont.systemFont(ofSize: titleSize, weight: .bold)

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: DS.s3) {
                identity(titleLine(item.name).fixedSize(horizontal: true, vertical: false))
                Spacer(minLength: 0)
                actions
            }
            VStack(alignment: .trailing, spacing: DS.s2) {
                identity(wrappedTitle)
                actions
            }
        }
    }

    private func identity(_ title: some View) -> some View {
        HStack(alignment: .top, spacing: DS.s3) {
            Tile(icon: item.kind.icon, size: DS.lead)
            VStack(alignment: .leading, spacing: 1) {
                title
                ItemSubtitle(item: item).lineLimit(1)
            }
            .accessibilityElement(children: .combine)
        }
    }

    private var actions: some View {
        HStack(spacing: DS.s2) {
            ItemHeaderActions(item: item, folder: folder)
        }
        .fixedSize()
    }

    private var wrappedTitle: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let split = titleBreak {
                titleLine(String(item.name[..<split]))
                titleLine(String(item.name[split...].drop(while: \.isWhitespace)))
            } else {
                titleLine(item.name)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityLabel(item.name)
        .help(item.name)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { titleWidth = $0 }
    }

    // Measure the first line at word boundaries. Each rendered line uses native
    // tail truncation, including when a single word is wider than the column.
    private var titleBreak: String.Index? {
        guard titleWidth > 0, width(of: item.name[...]) > titleWidth else { return nil }
        var lastFit: String.Index?
        for index in item.name.indices where index != item.name.startIndex && item.name[index].isWhitespace {
            guard width(of: item.name[..<index]) <= titleWidth else { break }
            lastFit = index
        }
        return lastFit
    }

    private func width(of text: Substring) -> CGFloat {
        ceil(String(text).size(withAttributes: [.font: Self.titleFont]).width)
    }

    private func titleLine(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.system(size: Self.titleSize, weight: .bold))
            .foregroundStyle(.primary)
            .lineLimit(1)
            .truncationMode(.tail)
            .help(item.name)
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
                DetailView(item: item, session: session).environment(edit)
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
