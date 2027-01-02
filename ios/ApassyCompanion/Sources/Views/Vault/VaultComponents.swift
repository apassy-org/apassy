import ApassyVaultKit
import SwiftUI

/// The tabs of the unlocked vault (ADR 0026 §8).
enum VaultTab: Hashable {
    case vault
    case decisions
    case agents
    case search
}

/// A screen pushed in a tab. An item ID and a folder UUID are unique in their vault only, so a route
/// names the vault too; nil means the vault that is active when the screen opens.
enum VaultRoute: Hashable {
    case item(UInt64, vault: String? = nil)
    case category(ItemCategory)
    /// A folder by its UUID.
    case folder(String, vault: String? = nil)
    case allCredentials
    case folders
    /// The favorites, from the Vault root.
    case favorites
    case watchtower(vault: String? = nil)
    case duplicates(vault: String? = nil)

    /// The record that the screen shows, when the route names its vault.
    var record: LibraryID? {
        switch self {
        case .item(let id, let vault?): .item(id, in: vault)
        case .folder(let uuid, let vault?): .folder(uuid, in: vault)
        default: nil
        }
    }

    /// Whether the screen can stay, after a vault closed or a folder went away.
    func isValid(in library: VaultLibrary) -> Bool {
        if let record { return library.canShow(record) }
        switch self {
        case .watchtower(let id?), .duplicates(let id?): return library.vaults.contains { $0.id == id }
        default: return true
        }
    }
}

/// A sheet of the vault tabs. A sheet for an item or a folder works with the active vault: a list of
/// several vaults opens it with `VaultUI.present`, which activates the right one first.
enum VaultSheet: Identifiable {
    case settings
    case agentAccess
    case syncSettings
    case new(ItemKind)
    case edit(ItemDetail)
    case generator
    /// An import from another app (Apple's credential exchange).
    case exchange
    /// "New Credential" (ADR 0026 §4): paste, then Add, into the folder on the screen (nil at the
    /// root and in "All credentials"). `vault` nil: the owner chooses it first, when several are open.
    case newCredential(folder: String?, vault: String?)
    /// "Move…" for a credential, from the folder of the list (nil: the list shows no single folder;
    /// the move asks which one it leaves, when that matters), or to another open vault.
    case moveItem(ItemRow, from: String?)
    /// "Add to Folder" for a credential: it stays in its other folders.
    case addItemToFolder(ItemRow)
    /// "Move" for a folder.
    case moveFolder(Folder)
    /// The look of the library: folder rows, and how a folder opens.
    case libraryOptions
    /// The vaults: the filter of the library, Unlock, and Lock.
    case vaults
    /// The people and the public links of the active vault, or of its folder or item.
    case sharing(SharingTarget)

    var id: String {
        switch self {
        case .settings: "settings"
        case .agentAccess: "agent-access"
        case .syncSettings: "sync-settings"
        case .new(let kind): "new-\(kind.rawValue)"
        case .edit(let detail): "edit-\(detail.id)"
        case .generator: "generator"
        case .exchange: "exchange"
        case .newCredential(let folder, let vault): "new-credential-\(vault ?? "")-\(folder ?? "")"
        case .moveItem(let item, let from): "move-item-\(item.id)-\(from ?? "")"
        case .addItemToFolder(let item): "add-item-folder-\(item.id)"
        case .moveFolder(let folder): "move-folder-\(folder.uuid)"
        case .libraryOptions: "library-options"
        case .vaults: "vaults"
        case .sharing(let target): target.sheetID
        }
    }
}

/// What the vault tabs show: the tab, the sheet, and the stack of each tab.
@MainActor
@Observable
final class VaultUI {
    var tab = VaultTab.vault
    var sheet: VaultSheet?
    /// New folder, Rename, or Delete of a folder, as an alert over the tabs.
    var folderPrompt: FolderPrompt?
    /// The prompt that a sheet asked for: an alert of the tabs can show only after the sheet closed.
    var nextFolderPrompt: FolderPrompt?
    var homePath: [VaultRoute] = []
    var searchPath: [VaultRoute] = []
    var searchText = ""
    /// How the lists look. `VaultTabView` keeps it on this iPhone, except in the demo.
    var libraryOptions = LibraryOptions()
    /// The plain details that rows show at their end, and who has each vault.
    let extras = RowExtras()
    let audiences = VaultAudiences()
    /// The refresh that a long pull started runs.
    var isRefreshing = false
    /// A completed save clears transient list filters before revealing its result.
    var libraryRevealEpoch = 0
    #if targetEnvironment(simulator)
        /// A development aid: the item screen reveals its first secret once, or shows it in large
        /// type (after the owner check).
        var demoReveal = false
        var demoLargeType = false
        /// The item screen scrolls to its options once.
        var demoOptions = false
    #endif

    /// Open a sheet that works with the active vault, for a record of `vaultID`: that vault becomes
    /// active first. When it cannot, no sheet opens, so none ever shows another vault.
    func present(_ sheet: VaultSheet, in vaultID: String, of vault: VaultModel) {
        Task {
            guard await vault.activateVault(vaultID), self.sheet == nil else { return }
            self.sheet = sheet
        }
    }

    /// Drop the screens of a vault that closed and of a folder that went away.
    func prunePaths(_ library: VaultLibrary) {
        if let gone = homePath.firstIndex(where: { !$0.isValid(in: library) }) { homePath.removeSubrange(gone...) }
        if let gone = searchPath.firstIndex(where: { !$0.isValid(in: library) }) { searchPath.removeSubrange(gone...) }
        let open = library.vaults.map(\.id)
        extras.keep(open)
        audiences.keep(open)
    }
}

/// The tile of a credential: the mark of its provider on the color of the provider, a letter for a
/// provider without a mark, or the symbol of the type on the color of the type.
struct ProviderTile: View {
    let style: ProviderTileStyle
    /// The structured type; nil: the kind of `style`.
    private var type: R9TemplateType?
    @ScaledMetric private var size: CGFloat

    init(_ row: ItemRow, size: CGFloat = 39) {
        self.init(style: ProviderTileStyle.of(row), size: size)
        type = R9TemplateType(row)
    }

    init(style: ProviderTileStyle, size: CGFloat = 39) {
        self.style = style
        _size = ScaledMetric(wrappedValue: size, relativeTo: .body)
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size / 4, style: .continuous)
        mark
            .foregroundStyle(ink)
            .frame(width: size, height: size)
            .background(fill, in: shape)
            .overlay { shape.strokeBorder(Color(rgb: 0x808080).opacity(0.24), lineWidth: 1) }
            .accessibilityHidden(true)
    }

    @ViewBuilder
    private var mark: some View {
        switch style.mark {
        case .brand(let name):
            // The wide marks need more room to look as large as the others.
            let side = size * (name == "mark-github" || name == "mark-cloudflare" ? 0.72 : 0.6)
            Image(name).resizable().scaledToFit().frame(width: side, height: side)
        case .letter(let letter):
            Text(verbatim: letter).font(.system(size: size * 0.45, weight: .bold))
        case .kind(let kind):
            if type == .template(.identity) {
                Image("icon-passport").resizable().scaledToFit().frame(width: size * 0.6, height: size * 0.6)
            } else {
                Image(systemName: type?.template?.symbol ?? kind.symbol)
                    .font(.system(size: size * 0.44, weight: .medium))
            }
        }
    }

    private var ink: Color {
        if case .kind(let kind) = style.mark { return TypeColors.of(type, kind: kind).ink }
        return Color(rgb: style.ink)
    }

    private var fill: AnyShapeStyle {
        if case .kind(let kind) = style.mark { return AnyShapeStyle(TypeColors.of(type, kind: kind).fill) }
        let color = Color(rgb: style.rgb ?? 0x808080)
        guard let end = style.endRGB else { return AnyShapeStyle(color) }
        return AnyShapeStyle(
            LinearGradient(colors: [color, Color(rgb: end)], startPoint: .topLeading, endPoint: .bottomTrailing))
    }
}

/// The colors of the tile of a type.
private struct TypeColors {
    let fill: Color
    let ink: Color

    private static let blue = TypeColors(fill: R9.dynamic(0xE2EEFF, 0x112E55), ink: R9.dynamic(0x185BCC, 0x99CAFF))
    private static let amber = TypeColors(fill: R9.dynamic(0xFFF1CF, 0x3A2A12), ink: R9.dynamic(0x975500, 0xFFD27B))
    private static let red = TypeColors(fill: R9.dynamic(0xFFEAEB, 0x411C1F), ink: R9.dynamic(0xCC4043, 0xFF9190))
    private static let passport = TypeColors(fill: R9.dynamic(0xE9EEF6, 0x232F43), ink: R9.dynamic(0x7A5410, 0xFFDC95))
    private static let green = TypeColors(fill: R9.dynamic(0xDCF7EE, 0x12352C), ink: R9.dynamic(0x066754, 0x6BDFBD))
    private static let cyan = TypeColors(fill: R9.dynamic(0xE0F6FF, 0x0B3642), ink: R9.dynamic(0x086581, 0x8CE5F8))
    private static let gray = TypeColors(fill: R9.dynamic(0xECEEF1, 0x292C32), ink: R9.dynamic(0x424751, 0xD9DFEA))

    static func of(_ type: R9TemplateType?, kind: ItemKind) -> TypeColors {
        switch type?.template {
        case .card?: return blue
        case .note?: return amber
        case .file?: return red
        case .identity?: return passport
        case .bank?: return green
        case .wifi?: return cyan
        case nil: break
        }
        switch kind {
        case .apiKey: return blue
        case .database: return green
        case .login: return cyan
        case .sshKey, .custom: return gray
        }
    }
}

extension Color {
    /// A color from 0xRRGGBB.
    init(rgb: UInt32) {
        self.init(
            red: Double((rgb >> 16) & 0xFF) / 255, green: Double((rgb >> 8) & 0xFF) / 255,
            blue: Double(rgb & 0xFF) / 255)
    }

}

/// A small tag of the credential header: "Production" in red, the others in gray.
struct CapView: View {
    let label: String
    var red = false
    var symbol: String?

    var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.caption2.weight(.semibold))
                    .accessibilityHidden(true)
            }
            Text(label)
        }
        .font(.caption.weight(.semibold))
        .foregroundStyle(red ? R9.warn : R9.mut)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(
            red ? R9.warningBg : R9.raised,
            in: .rect(cornerRadius: 7, style: .continuous))
    }
}

/// The environment in a list: the word with its dot, so it does not depend on the color.
struct EnvironmentMark: View {
    let label: String
    var isProduction = false
    @ScaledMetric private var size: CGFloat

    init(label: String, isProduction: Bool = false, size: CGFloat = 12) {
        self.label = label
        self.isProduction = isProduction
        _size = ScaledMetric(wrappedValue: size, relativeTo: .footnote)
    }

    var body: some View {
        HStack(spacing: 5) {
            Circle()
                .fill(isProduction ? R9.warn : R9.mut)
                .frame(width: 6, height: 6)
                .accessibilityHidden(true)
            Text(verbatim: label)
                .font(.system(size: size))
                .foregroundStyle(isProduction ? R9.warn : R9.mut)
                .lineLimit(1)
        }
    }
}

/// Where a record is, for the line under its name.
struct LibraryPlace: Equatable {
    /// "Studio · Atlas / Billing", or "Studio · 2 folders".
    var label: String
    /// The same with every path, for VoiceOver.
    var spoken: String
    /// The vault, when the line names it: the row then has its dot.
    var vaultID: String?

    /// nil for an item at the top level of the only vault.
    init?(_ entry: LibraryEntry, showsVault: Bool) {
        let vault = showsVault ? entry.vaultName : nil
        let label = [vault, entry.placeLabel].compactMap { $0 }.joined(separator: " · ")
        guard !label.isEmpty else { return nil }
        self.label = label
        spoken = ([vault].compactMap { $0 } + entry.places.map { "in \($0)" }).joined(separator: ", ")
        vaultID = showsVault ? entry.id.vault : nil
    }
}

/// The line under a name in a list, after the dot of its vault.
struct R9RowLine: View {
    let text: String
    let spoken: String
    var vaultID: String?
    @Environment(VaultModel.self) private var vault
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ScaledMetric(relativeTo: .subheadline) private var size: CGFloat = 14

    var body: some View {
        let large = dynamicTypeSize.isAccessibilitySize
        HStack(spacing: 6) {
            if let vaultID, let index = vault.vaults.firstIndex(where: { $0.id == vaultID }) {
                R9VaultDot(index: index)
            }
            Text(verbatim: text)
                .font(.system(size: size))
                .foregroundStyle(R9.mut)
                .lineLimit(large ? nil : 1)
                .fixedSize(horizontal: false, vertical: large)
                .accessibilityLabel(spoken)
        }
    }
}

/// A credential in a list: its tile, its title, one line with its place and its detail, and one
/// short value or mark at the end.
struct ItemRowView: View {
    let item: ItemRow
    var favorite = false
    var place: LibraryPlace?
    /// The plain details of the item, when the list has read them.
    var extra: RowExtra?
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ScaledMetric(relativeTo: .body) private var titleSize: CGFloat = 16.5
    @ScaledMetric(relativeTo: .body) private var restSize: CGFloat = 15
    @ScaledMetric(relativeTo: .subheadline) private var trailingSize: CGFloat = 14

    var body: some View {
        let large = dynamicTypeSize.isAccessibilitySize
        // The largest text has the whole width below a smaller tile, so a name breaks between words.
        let layout =
            large ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 11))
        layout {
            ProviderTile(item, size: large ? 24 : 39)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 4) {
                    title
                        .lineLimit(large ? nil : 1)
                        .fixedSize(horizontal: false, vertical: large)
                    if favorite {
                        Image(systemName: "star.fill")
                            .font(.caption2)
                            .foregroundStyle(R9.warn)
                            .accessibilityLabel("Favorite")
                    }
                }
                R9RowLine(text: line(place?.label), spoken: line(place?.spoken), vaultID: place?.vaultID)
            }
            if !large { Spacer(minLength: 4) }
            marks
            trailing
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var marks: some View {
        if item.conflictOf != nil || item.hasTotp {
            HStack(spacing: 11) {
                if item.conflictOf != nil {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(R9.warn)
                        .accessibilityLabel("Conflict copy")
                }
                if item.hasTotp {
                    Image(systemName: "clock.badge.checkmark")
                        .font(.footnote)
                        .foregroundStyle(R9.mut)
                        .accessibilityLabel("Has a one-time password")
                }
            }
        }
    }

    private var title: Text {
        let parts = CredentialLooks.titleParts(item.title)
        let name = Text(verbatim: parts.name)
            .font(.system(size: titleSize, weight: .medium))
            .foregroundStyle(R9.fg)
        guard let rest = parts.rest else { return name }
        let second = Text(verbatim: " · \(rest)").font(.system(size: restSize)).foregroundStyle(R9.mut)
        return Text("\(name)\(second)")
    }

    @ViewBuilder
    private var trailing: some View {
        if item.production == true {
            EnvironmentMark(label: "Production", isProduction: true)
        } else if let environment = extra?.environment {
            EnvironmentMark(label: environment)
        } else if let text = CredentialLooks.sshKeyType(item) ?? extra?.trailing {
            Text(verbatim: text)
                .font(.system(size: trailingSize))
                .monospacedDigit()
                .foregroundStyle(R9.mut)
                .lineLimit(1)
        }
    }

    private func line(_ place: String?) -> String {
        [place, CredentialLooks.rowDetail(item, hasPlace: place != nil)].compactMap { $0 }.joined(separator: " · ")
    }
}

/// A row that opens the item, with the swipe actions and the context menu of the lists. A file has
/// no Copy here: its secret is encoded data, and the item screen exports it as a file.
///
/// The core works with the active vault, so each action on the item activates its vault first.
struct ItemListRow: View {
    let item: ItemRow
    /// The vault of the item; nil: the active one.
    var vaultID: String? = nil
    /// The folder of the list: its context menu can take the item out of it.
    var folder: String? = nil
    var place: LibraryPlace?
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @Environment(\.openURL) private var openURL

    private var offersCopy: Bool { R9TemplateType(item) != .template(.file) }
    private var home: String? { vaultID ?? vault.vault?.id }
    private var record: LibraryID? { home.map { .item(item.id, in: $0) } }
    private var isFavorite: Bool { record.map { vault.isFavorite($0) } ?? false }

    /// Run `work` with the vault of the item active; nothing runs when it cannot be.
    private func act(_ work: @escaping @MainActor () async -> Void) {
        guard let home else { return }
        Task {
            if await vault.activateVault(home) { await work() }
        }
    }

    private func present(_ sheet: VaultSheet) {
        guard let home else { return }
        ui.present(sheet, in: home, of: vault)
    }

    private func archiveOrRestore() {
        guard let home else { return }
        act {
            if let note = await vault.archiveNote(item, archived: !item.archived, in: home) {
                Toast.shared.show(note, seconds: 4)
            }
        }
    }

    private func toggleFavorite() {
        if let record { vault.toggleFavorite(record) }
    }

    var body: some View {
        NavigationLink(value: VaultRoute.item(item.id, vault: home)) {
            R9LinkLabel {
                ItemRowView(item: item, favorite: isFavorite, place: place, extra: ui.extras.known(record, item))
            }
        }
        .navigationLinkIndicatorVisibility(.hidden)
        .task(id: record.map { RowExtras.Key(id: $0, revision: item.revision) }) {
            await ui.extras.load(record, item, from: vault)
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            if offersCopy {
                Button {
                    act { await vault.copyMainSecret(item) }
                } label: {
                    Label("Copy \(VaultText.phrase(VaultModel.mainSecretLabel(item.kind)))", systemImage: "key.fill")
                }
                .tint(R9.blue)
            }
            if !item.subtitle.isEmpty, item.kind == .login || item.kind == .database {
                Button {
                    vault.copyUsername(item)
                } label: {
                    Label("Copy username", systemImage: "person.fill")
                }
                .tint(Color(rgb: 0x64646C))
            }
        }
        .swipeActions(edge: .trailing) {
            Button {
                archiveOrRestore()
            } label: {
                Label(
                    item.archived ? "Restore" : "Archive",
                    systemImage: item.archived ? "tray.and.arrow.up" : "archivebox")
            }
            .tint(Color(rgb: 0x945000))
            if !item.archived {
                Button {
                    toggleFavorite()
                } label: {
                    Label(
                        isFavorite ? "Remove from favorites" : "Favorite",
                        systemImage: isFavorite ? "star.slash" : "star")
                }
                .tint(Color(rgb: 0x7A5410))
            }
        }
        .contextMenu {
            if !item.subtitle.isEmpty, item.kind == .login || item.kind == .database {
                Button("Copy username", systemImage: "person") { vault.copyUsername(item) }
            }
            if offersCopy {
                Button("Copy \(VaultText.phrase(VaultModel.mainSecretLabel(item.kind)))", systemImage: "key") {
                    act { await vault.copyMainSecret(item) }
                }
            }
            if let site = item.websites.first, let url = VaultText.websiteURL(site) {
                Button("Open \(VaultText.host(site))", systemImage: "safari") { openURL(url) }
            }
            if vault.offersMove, !item.archived {
                Button("Move…", systemImage: "folder") { present(.moveItem(item, from: folder)) }
            }
            if vault.hasFolders, !item.archived {
                if let home, !vault.folderTree(in: home).folders.isEmpty {
                    Button("Add to Folder…", systemImage: "folder.badge.plus") { present(.addItemToFolder(item)) }
                }
                if let folder {
                    Button("Remove from This Folder", systemImage: "folder.badge.minus") {
                        act { await vault.removeFromFolder(item.id, folder: folder) }
                    }
                }
            }
            Button("Who has access", systemImage: "person.2") { present(.sharing(.item(item.id))) }
            Divider()
            if !item.archived {
                Button(
                    isFavorite ? "Remove from favorites" : "Favorite",
                    systemImage: isFavorite ? "star.slash" : "star"
                ) { toggleFavorite() }
            }
            Button(
                item.archived ? "Restore" : "Archive", systemImage: item.archived ? "tray.and.arrow.up" : "archivebox"
            ) {
                archiveOrRestore()
            }
        }
    }
}

/// A secret as text: digits and symbols in their own colors, so `0` and `O`, `1` and `l` differ.
enum SecretText {
    static func attributed(_ value: String) -> AttributedString {
        var text = AttributedString()
        for character in value {
            var piece = AttributedString(String(character))
            switch VaultText.characterClass(character) {
            case .digit: piece.foregroundColor = R9.link
            case .symbol: piece.foregroundColor = R9.warn
            case .letter, .space: break
            }
            text += piece
        }
        return text
    }
}

/// The dots of a hidden secret. VoiceOver reads "hidden".
struct HiddenSecret: View {
    /// On a line of its own, below the name.
    var isLarge = false
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 15

    var body: some View {
        Text(verbatim: String(repeating: "·", count: isLarge ? 12 : 10))
            .font(.system(size: isLarge ? size * 1.2 : size, weight: .bold))
            .tracking(isLarge ? 3 : 2.2)
            .lineLimit(1)
            .foregroundStyle(R9.mut)
            .accessibilityLabel("hidden")
    }
}

/// Sync status stays readable; problems open Settings with the recovery controls.
struct SyncCapsule: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        Button {
            if showsProblem {
                ui.sheet = .syncSettings
            } else {
                Task { await vault.syncNow() }
            }
        } label: {
            HStack(alignment: .top, spacing: 8) {
                if vault.isSyncing {
                    ProgressView()
                } else {
                    Image(systemName: symbol)
                        .foregroundStyle(tint ?? .primary)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(R9.fg)
                        .fixedSize(horizontal: false, vertical: true)
                    if showsProblem {
                        Text("Open sync settings")
                            .font(.footnote)
                            .foregroundStyle(R9.mut)
                    }
                }
                .multilineTextAlignment(.leading)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .glassEffect(
                .regular.tint(tint?.opacity(0.28)).interactive(),
                in: .rect(cornerRadius: 20))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityHint(showsProblem ? "Opens sync settings" : "Syncs now")
        .disabled(vault.isSyncing)
    }

    private var showsProblem: Bool {
        guard !vault.isSyncing else { return false }
        return SyncStatusLook.of(vault.syncStatus?.state).isProblem
    }

    private var title: String {
        if vault.isSyncing { return "Syncing" }
        guard let status = vault.syncStatus, !status.message.isEmpty else { return "Not synced yet" }
        // Among several open vaults the status names its own.
        guard vault.openVaults.count > 1, let name = vault.vault?.name else { return status.message }
        return "\(name) · \(status.message)"
    }

    private var symbol: String {
        switch vault.syncStatus?.state {
        case .ok?: "checkmark.circle.fill"
        case .offline?: "wifi.exclamationmark"
        case .needsPassphrase?: "key.fill"
        // A plain wait for another device of the account: no warning sign.
        case .waitsForDevice?: "clock"
        default:
            SyncStatusLook.of(vault.syncStatus?.state) == .critical
                ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath"
        }
    }

    private var tint: Color? {
        switch SyncStatusLook.of(vault.syncStatus?.state) {
        case .ok: R9.ok
        case .busy, .attention: R9.warn
        case .critical: R9.bad
        case .plain: nil
        }
    }
}

/// "+": New Credential, into the folder on the screen (ADR 0026 §4).
struct NewCredentialButton: View {
    @Environment(VaultUI.self) private var ui
    var folder: String?
    /// The vault of the folder, or the only one in the list; nil: the owner chooses.
    let vaultID: String?

    var body: some View {
        Button {
            ui.sheet = .newCredential(folder: folder, vault: vaultID)
        } label: {
            Label("New Credential", systemImage: "plus")
        }
    }
}

extension VaultModel {
    /// "Move…" has somewhere to go: a folder, or another open vault.
    var offersMove: Bool { hasFolders || openVaults.count > 1 }
}

extension View {
    /// The screens that a vault tab pushes.
    func vaultDestinations() -> some View {
        navigationDestination(for: VaultRoute.self) { route in
            switch route {
            case .item(let id, let vault): R9VaultTarget(vaultID: vault) { ItemDetailScreen(id: id) }
            case .category(let category): CategoryListView(category: category)
            case .folder(let uuid, let vault): FolderView(uuid: uuid, vaultID: vault)
            case .allCredentials: ItemsView()
            case .folders: VaultFoldersView()
            case .favorites: FavoritesView()
            case .watchtower(let vault): R9VaultTarget(vaultID: vault) { WatchtowerView() }
            case .duplicates(let vault): R9VaultTarget(vaultID: vault) { DuplicatesScreen() }
            }
        }
    }
}

/// The items of one category: the archive, from the Vault root.
struct CategoryListView: View {
    let category: ItemCategory
    @Environment(VaultModel.self) private var vault

    var body: some View {
        let library = vault.library
        let items = library.items(in: category)
        Group {
            if items.isEmpty {
                ContentUnavailableView(
                    "No items in “\(category.label)”", systemImage: category.symbol,
                    description: Text(
                        category == .archive ? "Archived credentials show here." : "Add one with the + button."))
            } else {
                List(items) { entry in
                    R9LibraryItemRow(entry: entry, showsVault: library.vaults.count > 1)
                        .r9SurfaceRow()
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
            }
        }
        .r9SurfaceBackground()
        .navigationTitle(category.label)
        .navigationBarTitleDisplayMode(.inline)
    }
}
