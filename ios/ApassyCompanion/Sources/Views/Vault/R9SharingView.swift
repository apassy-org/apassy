import ApassyVaultKit
import SwiftUI

/// "Sharing" of the vault, a folder, or an item, as a sheet: the people who have it, and the public
/// links that show it. People have the whole vault and see its current version. A public link shows a
/// copy. This iPhone adds nobody and makes no link: both need the owner check of a computer.
struct R9SharingView: View {
    enum Page: Hashable {
        case people
        case links
    }

    @State private var model: SharingModel
    @State private var page: Page
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss

    init(vault: VaultModel, target: SharingTarget, page: Page = .people) {
        _model = State(initialValue: SharingModel(vault: vault, target: target))
        _page = State(initialValue: page)
    }

    var body: some View {
        NavigationStack {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .r9BarLine(inset: 0)
                .r9SurfaceBackground()
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { R9CloseButton { dismiss() } }
                .r9Footer { Button("Done") { dismiss() }.buttonStyle(R9SecondaryButtonStyle()) }
                .navigationDestination(for: SharedLink.ID.self) { uuid in
                    R9SharingLinkView(model: model, uuid: uuid)
                }
                .navigationDestination(for: SharingPerson.self) { person in
                    R9SharingPersonView(
                        person: person,
                        source: SharingText.source(
                            person, target: model.target, vaultName: model.info?.vaultName ?? ""))
                }
        }
        // On the stack: a link that is open keeps its load, too.
        .task(id: vault.itemsVersion) { await model.load() }
        .interactiveDismissDisabled(model.revoking != nil)
        .alert(
            "Apassy could not finish",
            isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.alert ?? "")
        }
    }

    private var title: String {
        switch model.target {
        case .vault: "Share vault"
        case .folder: "Share folder"
        case .item: "Share item"
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.phase {
        case .loading:
            ProgressView("Loading…")
        case .unsupported:
            ContentUnavailableView(
                "Sharing is not available", systemImage: "person.2.slash",
                description: Text("This version of Apassy cannot show it. Use Apassy on your Mac."))
        case .failed(let message):
            ContentUnavailableView {
                Label("Apassy could not show sharing", systemImage: "exclamationmark.triangle")
            } description: {
                Text(message)
            } actions: {
                Button("Try again") { Task { await model.load() } }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        case .loaded:
            if let info = model.info { list(info) }
        }
    }

    private func list(_ info: SharingInfo) -> some View {
        List {
            Group {
                R9SharingIdentity(target: model.target, info: info)
                    .listRowSeparator(.hidden, edges: .top)
                R9Segments(
                    options: [
                        .init(value: Page.people, title: "People", symbol: "person.2"),
                        .init(
                            value: Page.links, title: info.links.isEmpty ? "Link" : "Links (\(info.links.count))",
                            symbol: "link"),
                    ], selection: page
                ) { page = $0 }
                .listRowSeparator(.hidden, edges: .bottom)
                switch page {
                case .people: R9SharingPeople(model: model, info: info)
                case .links: R9SharingLinks(model: model, info: info)
                }
            }
            .r9DetailRow()
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .environment(\.defaultMinListRowHeight, R9.rowHeight)
        .refreshable { await model.load() }
    }
}

extension SharingTarget {
    /// For the `id` of a sheet that shows it.
    var sheetID: String {
        switch self {
        case .vault: "sharing-vault"
        case .folder(let uuid): "sharing-folder-\(uuid)"
        case .item(let id): "sharing-item-\(id)"
        }
    }
}

/// The people of the vault, or why this iPhone cannot show them.
private struct R9SharingPeople: View {
    let model: SharingModel
    let info: SharingInfo

    var body: some View {
        switch model.people {
        case .checking:
            R9SharingProgress(title: "Asking Apassy Connect…")
        case .people(let people, let complete):
            ForEach(people) { person in
                NavigationLink(value: person) {
                    R9LinkLabel {
                        R9SharingPersonRow(
                            person: person,
                            source: SharingText.source(person, target: model.target, vaultName: info.vaultName))
                    }
                }
                .navigationLinkIndicatorVisibility(.hidden)
            }
            R9SharingNote([SharingText.peopleNote(target: model.target, complete: complete), SharingText.managePeople])
        case .notShared:
            R9SharingState(
                symbol: "person", title: "Not shared with people",
                message: "No other person has this vault through Apassy Connect.")
            R9SharingNote([SharingText.managePeople])
        case .unknown(let title, let message):
            R9SharingState(symbol: "questionmark.circle", title: title, message: message)
            if model.isChecking {
                R9SharingProgress(title: "Asking Apassy Connect…")
            } else if canRetry {
                Button("Try again") { Task { await model.load() } }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .listRowSeparator(.hidden, edges: .bottom)
            }
        }
    }

    /// A new question can only help when Connect did not answer.
    private var canRetry: Bool {
        switch info.connect.state {
        case .offline, .unavailable, .account: true
        case .notAsked, .none, .removed, .joinAgain: false
        }
    }
}

/// The public links that show the target: its own, those of the folders above it, and those inside it.
private struct R9SharingLinks: View {
    let model: SharingModel
    let info: SharingInfo

    var body: some View {
        if info.links.isEmpty {
            R9SharingState(
                symbol: "link", title: "No public links",
                message: "A public link shows a copy to people who do not have the vault.")
        } else {
            ForEach([SharedLink.Relation.direct, .inherited, .inside], id: \.self) { relation in
                let links = model.links(relation)
                if !links.isEmpty {
                    R9SectionHeader(SharingText.relationTitle(relation, target: model.target))
                        .listRowSeparator(.hidden, edges: .bottom)
                    ForEach(links) { link in
                        NavigationLink(value: link.id) { R9LinkLabel { R9SharingLinkRow(link: link) } }
                            .navigationLinkIndicatorVisibility(.hidden)
                    }
                    if let note = SharingText.relationNote(relation) { R9SharingNote([note]) }
                }
            }
            if model.isChecking, info.connect.linksCheckedAt == nil {
                R9SharingProgress(title: "Checking the links…")
            } else if let unchecked {
                R9SharingState(symbol: "exclamationmark.triangle", title: "Links are not checked", message: unchecked)
            }
        }
        R9SharingNote([SharingText.createLink])
    }

    /// Why the states come from the vault alone; nil when Apassy Connect gave them.
    private var unchecked: String? {
        guard info.connect.state != .notAsked, info.connect.linksCheckedAt == nil else { return nil }
        return info.connect.linksMessage ?? info.connect.message
            ?? "Apassy Connect did not say if they still work. The list comes from your vault."
    }
}

#if DEBUG
#Preview("Sharing · Vault") {
    R9SharingPreview(target: .vault)
}

#Preview("Sharing · Item links") {
    R9SharingPreview(target: .item(100), page: .links)
}

#Preview("Sharing · Folder, dark") {
    R9SharingPreview(target: .folder(PreviewOrganize.FolderID.billing), page: .links)
        .preferredColorScheme(.dark)
}

/// The screen over the preview vault, with synthetic people and links.
private struct R9SharingPreview: View {
    let target: SharingTarget
    var page = R9SharingView.Page.people
    @State private var vault: VaultModel?

    var body: some View {
        Group {
            if let vault {
                R9SharingView(vault: vault, target: target, page: page).environment(vault)
            } else {
                ProgressView()
            }
        }
        .task {
            let service = PreviewVaultService(empty: false, unlocked: true)
            await service.setSharing(links: R9SharingSamples.links, connect: R9SharingSamples.connect)
            let model = R9SharingSamples.vault(service)
            await model.start()
            vault = model
        }
    }
}
#endif
