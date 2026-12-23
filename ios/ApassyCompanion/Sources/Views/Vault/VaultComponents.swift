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
        if case .watchtower(let id?) = self { return library.vaults.contains { $0.id == id } }
        return true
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
    /// New Folder, Rename, or Delete of a folder, as an alert over the tabs.
    var folderPrompt: FolderPrompt?
    var homePath: [VaultRoute] = []
    var searchPath: [VaultRoute] = []
    var searchText = ""
    /// How the lists look. `VaultTabView` keeps it on this iPhone, except in the demo.
    var libraryOptions = LibraryOptions()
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
    }
}

/// A provider tile (Stripe, GitHub, Postgres…) as on the Mac, or the symbol of the type when no
/// provider is known: a rounded square with a letter or symbol. A type, and a provider whose color
/// is purple, have the neutral tile of R9.
struct ProviderTile: View {
    let style: ProviderTileStyle
    /// The symbol of a structured type; nil: that of the kind.
    private var symbol: String?
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 38
    var scale: CGFloat = 1

    init(_ row: ItemRow, scale: CGFloat = 1) {
        self.init(style: ProviderTileStyle.of(row), scale: scale)
        symbol = CredentialLooks.symbol(row)
    }

    init(style: ProviderTileStyle, scale: CGFloat = 1) {
        self.style = style
        self.scale = scale
    }

    var body: some View {
        let side = size * scale
        Group {
            switch style.mark {
            case .letter(let letter):
                Text(verbatim: letter)
                    .font(.system(size: side * 0.45, weight: .bold))
            case .database:
                Image(systemName: "cylinder.split.1x2")
                    .font(.system(size: side * 0.46, weight: .medium))
            case .kind(let kind):
                Image(systemName: symbol ?? kind.symbol)
                    .font(.system(size: side * 0.46, weight: .medium))
            }
        }
        .foregroundStyle(color == nil ? R9.mut : .white)
        .frame(width: side, height: side)
        .background(
            color.map { AnyShapeStyle($0.gradient) } ?? AnyShapeStyle(R9.raised),
            in: .rect(cornerRadius: side * 0.26, style: .continuous))
        .accessibilityHidden(true)
    }

    /// The color of the provider; nil for the neutral tile.
    private var color: Color? {
        guard let rgb = style.rgb, !Self.isPurple(rgb) else { return nil }
        return Color(rgb: rgb)
    }

    /// Indigo to magenta (a hue of 240° to 310°).
    private static func isPurple(_ rgb: UInt32) -> Bool {
        let red = Double((rgb >> 16) & 0xFF), green = Double((rgb >> 8) & 0xFF), blue = Double(rgb & 0xFF)
        let low = min(red, green, blue), spread = max(red, green, blue) - low
        // Nearly gray: black and white tiles stay.
        guard spread > 24 else { return false }
        let hue: Double
        if blue >= red, blue >= green {
            hue = 240 + 60 * (red - green) / spread
        } else if red >= green {
            hue = 360 + 60 * (green - blue) / spread
        } else {
            hue = 120 + 60 * (blue - red) / spread
        }
        return (240...310).contains(hue)
    }
}

extension Color {
    /// A color from 0xRRGGBB.
    init(rgb: UInt32) {
        self.init(
            red: Double((rgb >> 16) & 0xFF) / 255, green: Double((rgb >> 8) & 0xFF) / 255,
            blue: Double(rgb & 0xFF) / 255)
    }

    /// The color of a folder tile.
    static let folderTile = Color(rgb: 0x5AC8FA)
}

/// A symbol in a small rounded square, as in System Settings: the rows of the Vault root.
struct SymbolTile: View {
    let symbol: String
    let color: Color
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 30

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.5, weight: .medium))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(color.gradient, in: .rect(cornerRadius: size * 0.27, style: .continuous))
            .accessibilityHidden(true)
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
        .foregroundStyle(red ? Color.red : Color.secondary)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(
            red ? AnyShapeStyle(Color.red.opacity(0.12)) : AnyShapeStyle(.fill.tertiary),
            in: .rect(cornerRadius: 7, style: .continuous))
    }
}

/// Production in a list: the word with its dot, so it does not depend on the color.
struct ProductionMark: View {
    var body: some View {
        HStack(spacing: 5) {
            Circle()
                .fill(R9.warn)
                .frame(width: 7, height: 7)
                .accessibilityHidden(true)
            Text("Production")
                .font(.footnote)
                .foregroundStyle(R9.warn)
                .lineLimit(1)
        }
    }
}

/// Where a record is, for the line under its name.
struct LibraryPlace: Equatable {
    /// "Studio · Acme › Billing", or "Studio · 2 folders".
    var label: String
    /// The same with every path, for VoiceOver.
    var spoken: String

    /// nil for an item at the top level of the only vault.
    init?(_ entry: LibraryEntry, showsVault: Bool) {
        let vault = showsVault ? entry.vaultName : nil
        let label = [vault, entry.placeLabel].compactMap { $0 }.joined(separator: " · ")
        guard !label.isEmpty else { return nil }
        self.label = label
        spoken = ([vault].compactMap { $0 } + entry.places.map { "in \($0)" }).joined(separator: ", ")
    }
}

/// A credential in a list: its provider tile, its title, one line with its place and its detail,
/// and marks for production, a code, and a conflict copy.
struct ItemRowView: View {
    let item: ItemRow
    var favorite = false
    var place: LibraryPlace?
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        let large = dynamicTypeSize.isAccessibilitySize
        HStack(spacing: 12) {
            ProviderTile(item)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Text(item.title)
                        .font(.body)
                        .foregroundStyle(R9.fg)
                        .lineLimit(large ? nil : 1)
                        .fixedSize(horizontal: false, vertical: large)
                    if favorite {
                        Image(systemName: "star.fill")
                            .font(.caption2)
                            .foregroundStyle(.yellow)
                            .accessibilityLabel("Favorite")
                    }
                }
                Text(line(place?.label))
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
                    .lineLimit(large ? nil : 1)
                    .fixedSize(horizontal: false, vertical: large)
                    .accessibilityLabel(line(place?.spoken))
                if large, item.production == true { ProductionMark() }
            }
            Spacer(minLength: 4)
            if item.conflictOf != nil {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(R9.warn)
                    .accessibilityLabel("Conflict copy")
            }
            if item.hasTotp {
                Image(systemName: "clock.badge.checkmark")
                    .foregroundStyle(R9.mut)
                    .accessibilityLabel("Has a one-time password")
            }
            if !large, item.production == true { ProductionMark() }
        }
        .accessibilityElement(children: .combine)
    }

    private func line(_ place: String?) -> String {
        [place, CredentialLooks.detailLine(item)].compactMap { $0 }.joined(separator: " · ")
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

    private func toggleFavorite() {
        if let record { vault.toggleFavorite(record) }
    }

    var body: some View {
        NavigationLink(value: VaultRoute.item(item.id, vault: home)) {
            ItemRowView(item: item, favorite: isFavorite, place: place)
        }
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            if offersCopy {
                Button {
                    act { await vault.copyMainSecret(item) }
                } label: {
                    Label("Copy \(VaultText.phrase(VaultModel.mainSecretLabel(item.kind)))", systemImage: "key.fill")
                }
                .tint(.blue)
            }
            if !item.subtitle.isEmpty, item.kind == .login || item.kind == .database {
                Button {
                    vault.copyUsername(item)
                } label: {
                    Label("Copy username", systemImage: "person.fill")
                }
                .tint(.gray)
            }
        }
        .swipeActions(edge: .trailing) {
            Button {
                act { await vault.setArchived(item, !item.archived) }
            } label: {
                Label(
                    item.archived ? "Restore" : "Archive",
                    systemImage: item.archived ? "tray.and.arrow.up" : "archivebox")
            }
            .tint(.orange)
            if !item.archived {
                Button {
                    toggleFavorite()
                } label: {
                    Label(
                        isFavorite ? "Remove from favorites" : "Favorite",
                        systemImage: isFavorite ? "star.slash" : "star")
                }
                .tint(.yellow)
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
            Button("Sharing…", systemImage: "person.2") { present(.sharing(.item(item.id))) }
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
                act { await vault.setArchived(item, !item.archived) }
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
            case .digit: piece.foregroundColor = .blue
            case .symbol: piece.foregroundColor = .orange
            case .letter, .space: break
            }
            text += piece
        }
        return text
    }
}

/// The dots of a hidden secret. VoiceOver reads "hidden".
struct HiddenSecret: View {
    var body: some View {
        Text(verbatim: "••••••••••")
            .font(.body.monospaced())
            .foregroundStyle(.secondary)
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
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                    if showsProblem {
                        Text("Open sync settings")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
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
        case .ok: .green
        case .busy, .attention: .orange
        case .critical: .red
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
        .buttonStyle(.glassProminent)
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
                }
            }
        }
        .navigationTitle(category.label)
        .navigationBarTitleDisplayMode(.inline)
    }
}
