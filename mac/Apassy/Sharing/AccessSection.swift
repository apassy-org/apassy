import ApassyMacKit
import SwiftUI

struct AccessSection: View {
    let item: ItemDetails

    @Environment(SharingModel.self) private var model: SharingModel?

    var body: some View {
        if let model {
            let direct = model.inspectedItem == item.id ? model.itemLinks.filter { $0.state == .live } : []
            let inherited = model.inspectedItem == item.id ? model.folderLinks.filter { $0.state == .live } : []
            Section("Access") {
                if direct.isEmpty && inherited.isEmpty {
                    HStack {
                        Text("Not shared").foregroundStyle(.secondary)
                        Spacer()
                        ShareButton(item: item)
                    }
                }
                ForEach(direct) { row in
                    PublicLinkAccessRow(row: row, model: model)
                }
                ForEach(inherited) { row in
                    let name = model.tree?.folders.first { $0.uuid == row.root.uuid }?.name ?? row.name
                    VStack(alignment: .leading, spacing: DS.s2) {
                        Text("Access through the folder \(name)").font(.callout).foregroundStyle(.secondary)
                        PublicLinkAccessRow(row: row, model: model)
                    }
                }
            }
            .task(id: item.id) { await model.inspect(item.id) }
        }
    }
}

struct PublicLinkAccessRow: View {
    let row: LinkRow
    let model: SharingModel
    @State private var copied = false

    private var expiry: String {
        "Until \(EffectSentence.date(Date(timeIntervalSince1970: TimeInterval(row.expiresAt))))"
    }

    private var opens: String {
        "opened \(row.opens) \(row.opens == 1 ? "time" : "times")"
    }

    private var audience: String {
        row.addresses.isEmpty ? "Anyone with the link" : row.addresses.joined(separator: ", ")
    }

    var body: some View {
        HStack(spacing: DS.s2) {
            Tile(icon: "link").accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(audience).lineLimit(1).help(audience)
                Text(copied ? "Link copied. Clears in 2 minutes." : "\(expiry) · \(opens)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: DS.s1)
            IconButton(icon: "copy", label: "Copy link") {
                Task { copied = await copyPublicLink(row.uuid, model: model) }
            }
            if row.mine {
                Button("Revoke Link", role: .destructive) {
                    Task { await model.revoke(row.uuid) }
                }
                .accessibilityLabel("Revoke link, \(expiry.lowercased())")
            }
        }
        .disabled(model.isWorking)
    }
}

@MainActor
func copyPublicLink(_ uuid: String, model: SharingModel) async -> Bool {
    guard await model.copy(uuid) else { return false }
    AccessibilityNotification.Announcement("Link copied. Clears in 2 minutes.").post()
    return true
}

#if DEBUG
#Preview("Access · Light") {
    SharingPreview { session, _ in
        if let item = session.selectedItem { Form { AccessSection(item: item) }.formStyle(.grouped) }
    }
    .frame(width: 380, height: 180)
    .preferredColorScheme(.light)
}

#Preview("Access · Dark") {
    SharingPreview { session, _ in
        if let item = session.selectedItem { Form { AccessSection(item: item) }.formStyle(.grouped) }
    }
    .frame(width: 380, height: 180)
    .preferredColorScheme(.dark)
}
#endif
