import ApassyMacKit
import SwiftUI

enum R9LibraryFocus: Hashable {
    case search, list
}

/// The line between the parts of the vault page.
struct R9LibraryDivider: View {
    var body: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }
}

/// The search field of the vault. It is always on the page.
struct R9LibrarySearchField: View {
    @Binding var query: String
    /// The vault, or all of them.
    let scope: String
    var focus: FocusState<R9LibraryFocus?>.Binding
    /// Moves the current row while the text keeps the focus.
    let move: (Int) -> Void
    let submit: () -> Void

    var body: some View {
        HStack(spacing: DS.s3) {
            Icon(name: "search", size: DS.iconLead).foregroundStyle(R9.mut)
            TextField("Search items and folders", text: $query)
                .textFieldStyle(.plain)
                .font(.system(size: 17))
                .foregroundStyle(R9.fg)
                .focused(focus, equals: .search)
                .accessibilityLabel("Search \(scope)")
                .onKeyPress(.upArrow, phases: [.down, .repeat]) { _ in
                    move(-1)
                    return .handled
                }
                .onKeyPress(.downArrow, phases: [.down, .repeat]) { _ in
                    move(1)
                    return .handled
                }
                .onKeyPress(.escape) {
                    if query.isEmpty { focus.wrappedValue = .list } else { query = "" }
                    return .handled
                }
                .onSubmit(submit)
            if query.isEmpty {
                R9LibraryKeyHint("⌘K")
            } else {
                IconButton(icon: "x", label: "Clear Search") {
                    query = ""
                    focus.wrappedValue = .search
                }
            }
        }
        .padding(.horizontal, R9.inset)
        .frame(minHeight: R9.headerHeight)
        .background {
            // The menu has ⌘K. This adds the system shortcut for Find.
            Button("Find") { focus.wrappedValue = .search }
                .keyboardShortcut("f", modifiers: .command)
                .opacity(0)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
    }
}

struct R9LibraryKeyHint: View {
    private let keys: String

    init(_ keys: String) { self.keys = keys }

    var body: some View {
        Text(keys)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(R9.mut)
            .padding(.horizontal, DS.s1_5)
            .frame(minWidth: DS.s5, minHeight: DS.s5)
            .overlay {
                RoundedRectangle(cornerRadius: DS.rSm, style: .continuous).strokeBorder(R9.edge)
            }
            .accessibilityHidden(true)
    }
}

struct R9LibraryFilterBar: View {
    let filters: [R9LibraryFilter]
    /// Nil while the list shows conflicts.
    let selection: R9LibraryFilter?
    @Binding var showsFolders: Bool
    @Binding var expandsFolders: Bool
    let choose: (R9LibraryFilter) -> Void

    @State private var showsOptions = false

    var body: some View {
        HStack(spacing: DS.s3) {
            ScrollView(.horizontal) {
                HStack(spacing: DS.s1) {
                    ForEach(filters, id: \.self) { filter in button(filter) }
                }
            }
            .scrollIndicators(.hidden)
            .scrollBounceBehavior(.basedOnSize, axes: .horizontal)
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Filters")
            Button { showsOptions.toggle() } label: {
                HStack(spacing: DS.s1_5) {
                    Image(systemName: "slider.horizontal.3").accessibilityHidden(true)
                    Text("View")
                }
                .font(.system(size: 13))
                .foregroundStyle(R9.fg)
                .padding(.horizontal, DS.s2)
                .frame(minHeight: 30)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("View options")
            .accessibilityLabel("View options")
            .popover(isPresented: $showsOptions, arrowEdge: .bottom) { options }
        }
        .padding(.horizontal, R9.inset - DS.s2)
        .padding(.vertical, DS.s2)
    }

    private func button(_ filter: R9LibraryFilter) -> some View {
        let selected = filter == selection
        let shape = RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
        return Button { choose(filter) } label: {
            Text(filter.title)
                .font(.system(size: 13, weight: selected ? .semibold : .regular))
                .foregroundStyle(selected ? R9.link : R9.mut)
                .padding(.horizontal, DS.s2)
                .frame(minHeight: 30)
                .background(selected ? R9.selection : .clear, in: shape)
                .contentShape(shape)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var options: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Toggle("Show folders", isOn: $showsFolders)
                .toggleStyle(.switch)
            Picker("Open folders", selection: $expandsFolders) {
                Text("Expand in list").tag(true)
                Text("Open separately").tag(false)
            }
            .pickerStyle(.radioGroup)
            .disabled(!showsFolders)
        }
        .padding(R9.inset)
        .frame(minWidth: 260, alignment: .leading)
    }
}

/// The open folder and the folders above it.
struct R9LibraryPath: View {
    /// The list that the folder opened from: one vault, or all of them.
    let root: String
    /// The vault of the folder, when `root` does not name it.
    let vault: String?
    let path: [FolderRow]
    let back: () -> Void
    /// Nil opens the list of `root`.
    let open: (FolderRow?) -> Void

    var body: some View {
        HStack(spacing: DS.s1_5) {
            Button(action: back) {
                Image(systemName: "chevron.left")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(R9.link)
                    .frame(width: DS.iconButton, height: DS.iconButton)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .keyboardShortcut("[", modifiers: .command)
            .help("Back (⌘[)")
            .accessibilityLabel("Back")
            step(root) { open(nil) }
            if let vault {
                separator
                Text(vault).foregroundStyle(R9.mut)
            }
            ForEach(path) { folder in
                separator
                if folder.id == path.last?.id {
                    Text(folder.name)
                        .fontWeight(.semibold)
                        .foregroundStyle(R9.fg)
                        .accessibilityAddTraits(.isHeader)
                } else {
                    step(folder.name) { open(folder) }
                }
            }
            Spacer(minLength: 0)
        }
        .font(.system(size: 13))
        .lineLimit(1)
        .truncationMode(.middle)
        .padding(.horizontal, R9.inset - DS.s2)
        .frame(minHeight: 36)
        .help(([root, vault].compactMap(\.self) + path.map(\.name)).joined(separator: " / "))
    }

    private var separator: some View {
        Text(verbatim: "/").foregroundStyle(R9.mut).accessibilityHidden(true)
    }

    private func step(_ name: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(name).foregroundStyle(R9.link) }
            .buttonStyle(.plain)
            .accessibilityLabel("Show \(name)")
    }
}

struct R9LibraryConflictNotice: View {
    let count: Int
    let isReviewing: Bool
    let toggle: () -> Void

    var body: some View {
        HStack(spacing: DS.s3) {
            Icon(name: "triangle-alert").foregroundStyle(R9.warn)
            Text(count == 1
                 ? "One credential was changed on two devices."
                 : "\(count) credentials were changed on two devices.")
                .font(.system(size: 13))
                .foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button(isReviewing ? "Show All" : "Review", action: toggle).fixedSize()
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s2)
        .background(R9.warningBg)
        .accessibilityElement(children: .contain)
    }
}

/// Says that the list is not complete, and why.
struct R9LibraryProblemNotice: View {
    let message: String
    let retry: () -> Void

    var body: some View {
        HStack(spacing: DS.s3) {
            Icon(name: "circle-alert").foregroundStyle(R9.bad)
            Text(message)
                .font(.system(size: 13))
                .foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button("Try Again", action: retry).fixedSize()
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s2)
        .background(R9.dangerBg)
        .accessibilityElement(children: .contain)
    }
}

struct R9LibraryFooter: View {
    let summary: String
    let isEnabled: Bool
    let canCreateFolder: Bool
    /// Nil hides the command.
    let newFolder: (() -> Void)?

    @Environment(\.newCredential) private var newCredential
    @Environment(\.vaultActions) private var vaultActions

    var body: some View {
        ZStack {
            HStack(spacing: DS.s2) {
                Menu {
                    Button("New Credential…") { newCredential?.wrappedValue = true }
                        .disabled(newCredential == nil)
                    if let newFolder {
                        Button("New Folder…", action: newFolder).disabled(!canCreateFolder)
                    }
                } label: {
                    HStack(spacing: DS.s2) {
                        Icon(name: "plus")
                        Text("New…")
                        R9LibraryKeyHint("⌘N")
                    }
                    .contentShape(Rectangle())
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(!isEnabled)
                .accessibilityLabel("New credential or folder")
                if let vaultActions {
                    Menu {
                        Button(vaultActions.shareTitle, action: vaultActions.share)
                            .disabled(!vaultActions.canShare)
                        Button("Join Shared Vault…", action: vaultActions.join)
                    } label: {
                        HStack(spacing: DS.s2) {
                            Icon(name: "users")
                            Text("Share")
                        }
                        .contentShape(Rectangle())
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .disabled(!isEnabled)
                    .padding(.leading, DS.s2)
                    .accessibilityLabel("Share or join a vault")
                }
                Spacer(minLength: DS.s3)
                HStack(spacing: DS.s1_5) {
                    Text("Navigate")
                    R9LibraryKeyHint("↑")
                    R9LibraryKeyHint("↓")
                    Text("Open").padding(.leading, DS.s2)
                    R9LibraryKeyHint("↩")
                }
                .accessibilityHidden(true)
            }
            Text(summary)
                .monospacedDigit()
                .accessibilityLabel("Showing \(summary)")
        }
        .font(.system(size: 13))
        .foregroundStyle(R9.mut)
        .lineLimit(1)
        .padding(.horizontal, R9.inset)
        .frame(minHeight: 36)
        .background(R9.panel)
    }
}
