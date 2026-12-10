import ApassyMacKit
import SwiftUI

struct CredentialList: View {
    let model: SessionModel

    @Environment(DevicesModel.self) private var devices: DevicesModel?
    @State private var reviewsConflicts: Bool

    /// `reviewing` starts in the conflict filter. Previews and renders use it.
    init(model: SessionModel, reviewing: Bool = false) {
        self.model = model
        _reviewsConflicts = State(initialValue: reviewing)
    }

    var body: some View {
        let conflicts = devices?.syncControls.conflicts ?? ConflictReview([])
        VStack(spacing: 0) {
            if conflicts.count > 0 {
                notice(count: conflicts.count)
                Divider()
            }
            if reviewsConflicts, conflicts.count > 0 {
                List(selection: selection) {
                    ForEach(conflicts.rows) { row in
                        conflictRow(row).tag(row.id)
                    }
                }
            } else {
                credentialList(conflicts: conflicts)
            }
        }
        .onChange(of: model.session?.vault?.path) { reviewsConflicts = false }
        .onChange(of: conflicts.count) { if conflicts.count == 0 { reviewsConflicts = false } }
    }

    private func notice(count: Int) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
            Icon(name: "triangle-alert").foregroundStyle(Color.warningText).accessibilityHidden(true)
            Text(count == 1
                 ? "One credential was changed on two devices."
                 : "\(count) credentials were changed on two devices.")
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button(reviewsConflicts ? "Show All" : "Review") {
                reviewsConflicts.toggle()
                if reviewsConflicts, let row = devices?.syncControls.conflicts.rows.first {
                    Task { await model.select(row.id) }
                } else if let item = model.items.first {
                    Task { await model.select(item.id) }
                }
            }
            .fixedSize()
        }
        .padding(DS.s2)
        .accessibilityElement(children: .contain)
    }

    private func conflictRow(_ row: ConflictReview.Row) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: row.isCopy ? "copy" : "key-round")
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(deviceDisplayText(row.name)).fontWeight(.medium)
                if let original = row.originalName {
                    Text("Other version of “\(deviceDisplayText(original))”")
                        .font(.callout).foregroundStyle(.secondary)
                } else if row.isCopy {
                    Text("Other version").font(.callout).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: DS.s1)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }

    private func credentialList(conflicts: ConflictReview) -> some View {
        let folder = model.folder
        let items = model.items
        return List(selection: selection) {
            ForEach(items) { item in
                if let folder {
                    FolderCredentialRow(item: item, folder: folder, core: model.core)
                        .tag(item.id)
                } else {
                    CredRow(item: item, conflict: conflicts.copies[item.id])
                        .draggable("apassy-item:\(item.id)")
                        .tag(item.id)
                }
            }
        }
        .transaction(value: items) {
            $0.animation = nil
            $0.disablesAnimations = true
        }
        .contextMenu(forSelectionType: Int64.self) { ids in
            if folder == nil, ids.count == 1, let id = ids.first,
               let item = items.first(where: { $0.id == id }) {
                ItemFolderMenu(id: id)
                ShareButton(item: item)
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

private struct FolderCredentialRow: View {
    let item: ItemSummary
    let folder: FolderFilter
    let core: MacCore

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @State private var directFolder: String?

    private struct MembershipRead: Hashable {
        let folder: String
        let revision: Int
    }

    var body: some View {
        CredRow(item: item)
            .draggable("apassy-item:\(item.id)")
            .contextMenu {
                ItemFolderMenu(id: item.id, folder: folder, isDirectMember: directFolder == folder.uuid)
                ShareButton(item: item)
            }
            .task(id: MembershipRead(folder: folder.uuid, revision: sharing?.membershipRevision ?? 0)) {
                directFolder = nil
                guard let memberships = try? await core.itemFolders(item.id), !Task.isCancelled else { return }
                if memberships.contains(where: { $0.uuid == folder.uuid }) { directFolder = folder.uuid }
            }
    }
}

struct CredRow: View {
    let item: ItemSummary
    var conflict: ConflictReview.Row?

    private var subtitle: String {
        if let conflict {
            return conflict.originalName.map { "Other version of “\(deviceDisplayText($0))”" } ?? "Other version"
        }
        return [item.kind.title, item.project, item.service]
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
