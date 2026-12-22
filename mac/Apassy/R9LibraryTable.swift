import ApassyMacKit
import SwiftUI

/// The keys that work while the list has the focus.
enum R9LibraryKey {
    case move(Int)
    case first, last
    /// Opens the current row, or closes it when it is open.
    case activate
    case expand, collapse, cancel
}

/// The column names and the rows. The open item shows its details in place of its row.
struct R9LibraryTable: View {
    let library: R9Library
    let sources: [R9LibrarySource]
    let session: SessionModel
    /// Nil while the order of the rows is fixed.
    let sort: R9LibrarySort?
    let cursor: R9LibraryID?
    let opened: R9LibraryID?
    /// The folder on the page.
    let scope: VaultFolderID?
    @Binding var scrollTarget: R9LibraryID?
    var focus: FocusState<R9LibraryFocus?>.Binding
    let chooseSort: (R9LibraryColumn) -> Void
    let activate: (R9LibraryRow) -> Void
    /// False when the key has no effect now.
    let press: (R9LibraryKey) -> Bool

    @Environment(ItemEditModel.self) private var edit: ItemEditModel?
    @Environment(R9WindowNavigation.self) private var navigation: R9WindowNavigation?
    @State private var layout = R9LibraryLayout(width: 900)
    @FocusState private var detailsFocused: Bool

    /// The space at both ends of a row: the page margin and the arrow.
    private static let margins = R9.inset * 2 + DS.icon + R9LibraryLayout.gap

    private var canAct: Bool { session.session?.state == .unlocked && !session.isWorking }
    private var list: MultiVaultModel { session.multiVault }

    /// The item whose details are here now.
    private var shown: R9LibraryID? {
        switch list.detail {
        case .active(let id, _): R9LibraryID(id)
        case .additional(let details): R9LibraryID(details.id)
        case .none, .loading: nil
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            R9LibraryDivider()
            ScrollViewReader { reader in
                rows
                    .onChange(of: scrollTarget) { _, target in
                        guard let target else { return }
                        reader.scrollTo(target)
                        scrollTarget = nil
                    }
                    .onChange(of: shown) { _, id in
                        // The card is higher than the row that it replaces.
                        if let opened, id == opened { reader.scrollTo(opened) }
                    }
                    .onChange(of: edit?.ownerCheck?.checkID, initial: true) {
                        if opened != nil, edit?.isConfirmingReview == true, edit?.ownerCheck != nil {
                            reader.scrollTo(ItemReviewSection.checkAnchor, anchor: .bottom)
                        }
                    }
            }
        }
        // The columns have fixed widths. Without this frame they keep the table wide in a narrower window.
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
            let next = R9LibraryLayout(width: max(width - Self.margins, 0))
            if next != layout { layout = next }
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: R9LibraryLayout.gap) {
            ForEach(layout.columns, id: \.self) { column in
                columnTitle(column).frame(width: layout.widths[column], alignment: .leading)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, R9.inset)
        .frame(minHeight: 32)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Columns")
    }

    @ViewBuilder private func columnTitle(_ column: R9LibraryColumn) -> some View {
        let selected = sort?.column == column
        Button { chooseSort(column) } label: {
            HStack(spacing: DS.s1) {
                Text(column.title)
                if selected {
                    Image(systemName: sort?.ascending == true ? "chevron.up" : "chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .accessibilityHidden(true)
                }
            }
            .font(.system(size: 13))
            .foregroundStyle(selected ? R9.fg : R9.mut)
            .lineLimit(1)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(sort == nil)
        .accessibilityValue(selected ? (sort?.ascending == true ? "Sorted ascending" : "Sorted descending") : "")
        .accessibilityHint("Sorts the list")
    }

    // MARK: Rows

    private var rows: some View {
        let active = list.activeVault
        let detail = opened != nil && shown == opened ? list.detail : .none
        return ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(library.rows) { row in
                    if row.id == opened, case .active(_, let item) = detail {
                        details(item, row)
                    } else if row.id == opened, case .additional(let details) = detail {
                        additionalDetails(details, row)
                    } else {
                        // Only the records of the active vault have actions.
                        let vault = row.id.vault == active?.id ? active : nil
                        R9LibraryRowView(
                            row: row, layout: layout, isCurrent: row.id == cursor,
                            isFocused: focus.wrappedValue == .list && !detailsFocused,
                            session: session, vault: canAct ? vault : nil,
                            placement: { placement($0, in: row.id.vault) }, activate: { activate(row) }
                        )
                        .contextMenu { if canAct, let vault { menu(row, vault) } }
                    }
                }
            }
            .padding(.vertical, DS.s1)
        }
        // `edit` accepts the focus without the system setting for keyboard navigation, as a list does.
        .focusable(true, interactions: .edit)
        .focused(focus, equals: .list)
        // The current row shows the focus.
        .focusEffectDisabled()
        .onKeyPress(
            keys: [.upArrow, .downArrow, .leftArrow, .rightArrow, .home, .end, .return, .escape],
            phases: [.down, .repeat]
        ) { handle($0) }
        .accessibilityLabel("Items and folders")
    }

    private func details(_ item: ItemDetails, _ row: R9LibraryRow) -> some View {
        let canInteract = session.canInteractWithDetail
        return DetailView(item: item, session: session, onCollapse: { activate(row) })
            .allowsHitTesting(canInteract)
            .accessibilityHidden(!canInteract)
            .focused($detailsFocused)
            .padding(.horizontal, DS.s3)
            .padding(.vertical, DS.s1)
    }

    @ViewBuilder private func additionalDetails(_ details: MultiVaultItemDetails, _ row: R9LibraryRow) -> some View {
        if let vault = list.vault(details.id.vault) {
            R9LibraryVaultDetail(
                item: details.item, vault: vault, active: list.activeVault?.name, paths: row.paths ?? [],
                isEnabled: canAct, makeActive: {
                    Task {
                        guard canAct, list.selection == details.id,
                              list.vault(vault.id)?.unlockID == details.unlockID else { return }
                        await list.makeActive(vault.id)
                        guard let active = list.activeVault, active.id == details.id.vault,
                              active.unlockID == details.unlockID, await session.isCurrent(active),
                              list.selection == details.id else { return }
                        navigation?.openItem(details.id.item, in: session)
                    }
                },
                onCollapse: { activate(row) }
            )
            .focused($detailsFocused)
            .padding(.horizontal, DS.s3)
            .padding(.vertical, DS.s1)
        }
    }

    @ViewBuilder private func menu(_ row: R9LibraryRow, _ vault: VaultStatus) -> some View {
        if let folder = row.folder {
            R9LibraryFolderMenu(folder: folder, vault: vault, session: session)
        } else if let id = row.id.item, let source = source(vault.id) {
            R9LibraryItemMenu(
                id: id, item: row.item, folder: holder(of: row), source: source, vault: vault, session: session
            )
        }
    }

    private func source(_ vault: String) -> R9LibrarySource? { sources.first { $0.vault == vault } }

    /// The folder that shows the row: the row above it, or the open page.
    private func holder(of row: R9LibraryRow?) -> String? { row?.parent?.folder ?? scope?.uuid }

    private func placement(_ id: Int64, in vault: String) -> R9LibraryPlacement {
        let row = library[R9LibraryID(vault: vault, record: .item(id))]
        return source(vault)?.placement(of: id, in: holder(of: row)) ?? .unclear
    }

    private func handle(_ key: KeyPress) -> KeyPress.Result {
        // A control in the details keeps its own keys.
        guard focus.wrappedValue == .list, !detailsFocused,
              key.modifiers.isDisjoint(with: [.command, .option, .control]) else { return .ignored }
        let action: R9LibraryKey? = switch key.key {
        case .upArrow: .move(-1)
        case .downArrow: .move(1)
        case .home: .first
        case .end: .last
        case .rightArrow: .expand
        case .leftArrow: .collapse
        case .return: key.phase == .down ? .activate : nil
        case .escape: key.phase == .down ? .cancel : nil
        default: nil
        }
        guard let action else { return .ignored }
        return press(action) ? .handled : .ignored
    }
}

private struct R9LibraryRowView: View {
    let row: R9LibraryRow
    let layout: R9LibraryLayout
    let isCurrent: Bool
    let isFocused: Bool
    let session: SessionModel
    /// The active vault, when the row belongs to it and can change now. Without it there is no drag.
    let vault: VaultStatus?
    let placement: (Int64) -> R9LibraryPlacement
    let activate: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isHovered = false
    @State private var isTargeted = false

    var body: some View {
        if let folder = row.folder {
            content.modifier(R9LibraryFolderDrop(
                folder: folder, vault: vault, session: session, placement: placement, isTargeted: $isTargeted
            ))
        } else if let item = row.item, let vault, let drag = R9LibraryDrag(item: item.id, in: vault) {
            content.draggable(drag.text)
        } else {
            content
        }
    }

    private var content: some View {
        HStack(spacing: R9LibraryLayout.gap) {
            ForEach(layout.columns, id: \.self) { column in
                cell(column).frame(width: layout.widths[column], alignment: .leading)
            }
            Icon(name: "chevron-right", size: DS.signifier)
                .foregroundStyle(R9.mut)
                .rotationEffect(.degrees(row.isOpen == true ? 90 : 0))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: row.isOpen)
        }
        .font(.system(size: 14))
        .foregroundStyle(R9.mut)
        .lineLimit(1)
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s1_5)
        .frame(minHeight: R9.rowHeight)
        .background { highlight.padding(.horizontal, DS.s2) }
        .contentShape(Rectangle())
        .onHover { isHovered = $0 }
        .onTapGesture(perform: activate)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityValue(row.isOpen.map { $0 ? "Expanded" : "Collapsed" } ?? "")
        .accessibilityHint(hint)
        .accessibilityAddTraits(isCurrent ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { activate() }
    }

    private var highlight: some View {
        let shape = RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
        let marked = isTargeted || (isCurrent && isFocused)
        return shape
            .fill(marked ? R9.selection : isCurrent || isHovered ? R9.raised : .clear)
            .overlay { shape.strokeBorder(marked ? R9.outline : .clear) }
    }

    @ViewBuilder private func cell(_ column: R9LibraryColumn) -> some View {
        switch column {
        case .name:
            name
        case .folder:
            // An empty cell means that the folders are not known yet.
            Text(row.paths?.isEmpty == true ? "—" : row.text(.folder))
                .truncationMode(.middle)
                .help(row.paths?.joined(separator: "\n") ?? "")
        default:
            Text(row.text(column)).help(row.text(column))
        }
    }

    private var name: some View {
        HStack(spacing: DS.s3) {
            if row.folder != nil {
                Image(systemName: row.icon)
                    .font(.system(size: 20))
                    .foregroundStyle(R9.link)
                    .frame(width: 28, height: 28)
            } else if row.isSymbol {
                RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
                    .fill(.quaternary)
                    .frame(width: 28, height: 28)
                    .overlay { Image(systemName: row.icon).font(.system(size: 14)).foregroundStyle(R9.fg) }
            } else {
                Tile(icon: row.icon)
            }
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: DS.s1_5) {
                    Text(row.name).fontWeight(.medium).foregroundStyle(R9.fg).help(row.name)
                    if row.folder?.link == true {
                        Icon(name: "link", size: DS.signifier).help("Shared by link")
                    }
                }
                if !hiddenValues.isEmpty {
                    Text(hiddenValues).font(.system(size: 12)).help(hiddenValues)
                }
            }
        }
        .padding(.leading, CGFloat(row.depth) * DS.s5)
    }

    /// The values of the columns that the window has no space for.
    private var hiddenValues: String {
        layout.hidden.map(row.text).filter { !$0.isEmpty }.joined(separator: " · ")
    }

    private var label: String {
        var parts = [row.name, row.type, row.vault]
        if let paths = row.paths, !paths.isEmpty { parts.append("in " + paths.joined(separator: ", ")) }
        parts.append(row.details)
        if row.folder?.link == true { parts.append("shared by link") }
        return parts.filter { !$0.isEmpty }.joined(separator: ", ")
    }

    private var hint: String {
        if row.folder == nil { return "Shows the details" }
        return row.isOpen == nil ? "Opens the folder" : "Shows or hides the contents of the folder"
    }
}
