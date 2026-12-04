import ApassyMacKit
import SwiftUI

struct CredentialList: View {
    let model: SessionModel

    var body: some View {
        List(selection: selection) {
            ForEach(model.items) { item in
                CredRow(item: item)
                    .tag(item.id)
                    .draggable("apassy-item:\(item.id)")
                    .contextMenu {
                        ItemFolderMenu(id: item.id, folder: model.folder)
                        ShareButton(item: item)
                    }
            }
        }
    }

    private var selection: Binding<Int64?> {
        Binding {
            model.selection
        } set: { id in
            guard id != model.selection else { return }
            Task { await model.select(id) }
        }
    }
}

struct CredRow: View {
    let item: ItemSummary

    private var subtitle: String {
        [item.kind.title, item.project, item.service]
            .filter { !$0.isEmpty }
            .joined(separator: " · ")
    }

    var body: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: item.kind.icon)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
                Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(1).help(subtitle)
            }
            .layoutPriority(1)
            Spacer(minLength: DS.s1)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

#if DEBUG
#Preview("Credential list · Light") {
    FixturePreview { CredentialList(model: $0) }
        .frame(width: DS.list, height: 300)
        .preferredColorScheme(.light)
}

#Preview("Credential list · Dark") {
    FixturePreview { CredentialList(model: $0) }
        .frame(width: DS.list, height: 300)
        .preferredColorScheme(.dark)
}

#Preview("Credential row · Light") {
    FixturePreview { model in
        if let item = model.items.first { CredRow(item: item) }
    }
    .frame(width: DS.list)
    .padding()
    .preferredColorScheme(.light)
}

#Preview("Credential row · Dark") {
    FixturePreview { model in
        if let item = model.items.first { CredRow(item: item) }
    }
    .frame(width: DS.list)
    .padding()
    .preferredColorScheme(.dark)
}
#endif
