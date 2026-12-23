import ApassyVaultKit
import SwiftUI

/// What the sharing screen is about: the vault, a folder, or an item, and where it is.
struct R9SharingIdentity: View {
    let target: SharingTarget
    let info: SharingInfo
    @Environment(VaultModel.self) private var vault

    var body: some View {
        switch target {
        case .vault:
            R9SharingArtIdentity(title: info.name, detail: "Entire vault · \(count)") { R9VaultTile() }
        case .folder:
            R9SharingArtIdentity(title: info.name, detail: "Folder · \(count) in \(info.vaultName)") { R9FolderArt(width: 40) }
        case .item(let id):
            let place = info.places.isEmpty ? FolderTree.noFolder : info.places.map(\.label).joined(separator: ", ")
            if let row = vault.item(id) {
                R9SharingItemIdentity(row: row, detail: "\(info.vaultName) · \(place)")
            } else {
                R9Identity(symbol: "key.horizontal.fill", title: info.name, subtitle: "\(info.vaultName) · \(place)")
            }
        }
    }

    private var count: String { info.count == 1 ? "1 item" : "\(info.count) items" }
}

/// A vault or a folder with its picture, as `R9SharingItemIdentity`.
struct R9SharingArtIdentity<Art: View>: View {
    let title: String
    let detail: String
    @ViewBuilder let art: Art
    @ScaledMetric(relativeTo: .headline) private var titleSize: CGFloat = 16
    @ScaledMetric(relativeTo: .subheadline) private var detailSize: CGFloat = 14

    var body: some View {
        HStack(spacing: 12) {
            art
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title).font(.system(size: titleSize, weight: .semibold)).foregroundStyle(R9.fg)
                Text(verbatim: detail).font(.system(size: detailSize)).foregroundStyle(R9.mut)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// The tile of a vault.
struct R9VaultTile: View {
    @ScaledMetric(relativeTo: .headline) private var size: CGFloat = 40

    var body: some View {
        Image("icon-vault-box")
            .resizable()
            .scaledToFit()
            .frame(width: size * 0.6, height: size * 0.6)
            .foregroundStyle(R9.link)
            .frame(width: size, height: size)
            .background(R9.selection, in: .rect(cornerRadius: size / 4, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// An item with its own tile, as `R9Identity` shows a symbol.
struct R9SharingItemIdentity: View {
    let row: ItemRow
    let detail: String
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .headline) private var titleSize: CGFloat = 16
    @ScaledMetric(relativeTo: .subheadline) private var detailSize: CGFloat = 14

    var body: some View {
        let layout =
            typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        layout {
            ProviderTile(row, size: 40)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: row.title)
                    .font(.system(size: titleSize, weight: .semibold))
                    .foregroundStyle(R9.fg)
                Text(verbatim: detail)
                    .font(.system(size: detailSize))
                    .foregroundStyle(R9.mut)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 12)
        .accessibilityElement(children: .combine)
    }
}

/// A person: the initials, the name, where the access comes from, and what the person can do.
struct R9SharingPersonRow: View {
    let person: SharingPerson
    let source: String
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        HStack(spacing: 12) {
            R9Avatar(name: person.name)
            let layout =
                typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
                : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
            layout {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: SharingText.name(person)).foregroundStyle(R9.fg)
                    Text(verbatim: source)
                        .font(.subheadline)
                        .foregroundStyle(person.ending ? R9.warn : R9.mut)
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                Text(person.role == .owner ? SharingText.role(person) : SharingText.permission)
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
        }
        .frame(minHeight: 48)
        .accessibilityElement(children: .combine)
    }
}

/// One person: the access, its source, and the key that the signed list of the account names.
struct R9SharingPersonView: View {
    let person: SharingPerson
    let source: String

    var body: some View {
        List {
            Group {
                R9SharingFact("Access", SharingText.permission)
                    .listRowSeparator(.hidden, edges: .top)
                R9SharingFact("Comes from", source)
                R9SharingFact("Account", person.accountID, code: true)
                if let fingerprint = person.fingerprint {
                    R9SharingFact("Key fingerprint", fingerprint, code: true)
                }
                R9SharingNote(
                    [
                        person.ending ? "Access is ending. A computer of the owner must be online to finish it." : nil,
                        "The name comes from Apassy Connect. Compare the key fingerprint with the person to be sure.",
                        SharingText.managePeople,
                    ].compactMap { $0 })
            }
            .r9DetailRow()
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .environment(\.defaultMinListRowHeight, R9.rowHeight)
        .r9SurfaceBackground()
        .navigationTitle(SharingText.name(person))
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// A public link in the list: what it shows, for whom, and until when.
struct R9SharingLinkRow: View {
    let link: SharedLink
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: link.root == .folder ? "folder" : "link")
                .foregroundStyle(R9.mut)
                .frame(minWidth: 24)
                .accessibilityHidden(true)
            let layout =
                typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
                : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
            layout {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: link.name).foregroundStyle(R9.fg)
                    Text("Copy from \(SharingText.day(link.createdAt)) · \(SharingText.audience(link))")
                        .font(.subheadline)
                        .foregroundStyle(R9.mut)
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                Text(SharingText.state(link))
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
        }
        .frame(minHeight: 40)
        .accessibilityElement(children: .combine)
    }
}

/// A name and its value; with large text the value goes below.
struct R9SharingFact: View {
    let title: String
    let value: String
    let code: Bool
    @Environment(\.dynamicTypeSize) private var typeSize

    init(_ title: String, _ value: String, code: Bool = false) {
        self.title = title
        self.value = value
        self.code = code
    }

    var body: some View {
        let below = code || typeSize.isAccessibilitySize
        let layout =
            below
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 12))
        layout {
            Text(title).foregroundStyle(below ? R9.mut : R9.fg)
            if !below { Spacer(minLength: 0) }
            Text(verbatim: value)
                .font(code ? .subheadline.monospaced() : .body)
                .foregroundStyle(below ? R9.fg : R9.mut)
                .multilineTextAlignment(below ? .leading : .trailing)
                .textSelection(.enabled)
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// An empty or an unknown state inside the list. The words carry the meaning, not the symbol.
struct R9SharingState: View {
    let symbol: String
    let title: String
    let message: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(R9.mut)
                .frame(minWidth: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).foregroundStyle(R9.fg)
                Text(message).font(.subheadline).foregroundStyle(R9.mut)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}

struct R9SharingProgress: View {
    let title: String

    var body: some View {
        HStack(spacing: 12) {
            ProgressView().frame(minWidth: 24)
            Text(title).foregroundStyle(R9.mut)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The explanation below the rows.
struct R9SharingNote: View {
    let lines: [String]

    init(_ lines: [String]) {
        self.lines = lines
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(lines, id: \.self) { Text($0) }
        }
        .font(.footnote)
        .foregroundStyle(R9.mut)
        .fixedSize(horizontal: false, vertical: true)
        .padding(.vertical, 4)
        .listRowSeparator(.hidden, edges: .bottom)
    }
}
