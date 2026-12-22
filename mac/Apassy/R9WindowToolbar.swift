import ApassyMacKit
import SwiftUI

/// The top bar of the main window: the vault picker, the tabs, and the utility buttons.
///
/// It replaces the window title. The selected tab names the page, so the pages have no titles.
struct R9WindowToolbar: ViewModifier {
    let model: SessionModel
    let navigation: R9WindowNavigation
    let usesTemporaryData: Bool

    @Environment(QuestionsModel.self) private var questions: QuestionsModel?
    @Environment(ReviewModel.self) private var review: ReviewModel?
    @State private var showNewVault = false

    private var waiting: Int { questions?.waiting.count ?? 0 }

    private var reviewItems: [ReviewItem] {
        model.session?.state == .unlocked ? review?.items ?? [] : []
    }

    /// Shows one vault in the list, or all unlocked vaults with nil. The filter of a folder also selects
    /// its vault, so the folder must go.
    private func show(_ vault: String?) {
        navigation.select(.vault)
        var filter = model.multiVault.filter
        filter.folder = nil
        filter.vault = vault
        if filter != model.multiVault.filter { model.multiVault.filter = filter }
    }

    func body(content: Content) -> some View {
        content
            .toolbar(removing: .title)
            .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
            .toolbar {
                ToolbarItem(placement: .navigation) {
                    HStack(spacing: DS.s2) {
                        if let session = model.session, let vault = session.vault {
                            R9VaultPicker(
                                model: model, session: session, vault: vault, waiting: waiting,
                                show: show,
                                newVault: {
                                    model.clearError()
                                    showNewVault = true
                                }
                            )
                        }
                        if usesTemporaryData { Tag(text: "Temporary data", tone: .warning) }
                    }
                }
                .sharedBackgroundVisibility(.hidden)

                ToolbarItem(placement: .principal) {
                    R9WindowTabs(navigation: navigation, waiting: waiting)
                        .disabled(model.session?.state != .unlocked || model.isWorking)
                }
                .sharedBackgroundVisibility(.hidden)

                if !reviewItems.isEmpty {
                    ToolbarItem(placement: .primaryAction) {
                        R9ReviewMenu(items: reviewItems) { navigation.openItem($0, in: model) }
                            .disabled(model.isWorking)
                    }
                }

                ToolbarItemGroup(placement: .primaryAction) {
                    Button { Task { await model.lock() } } label: { Icon(name: "lock") }
                        .help("Lock Vault (⌘L)")
                        .accessibilityLabel("Lock Vault")
                        .disabled(model.session?.state != .unlocked || model.isWorking)
                    if SettingsRoot.isAvailable {
                        SettingsLink { Icon(name: "settings") }
                            .help("Settings (⌘,)")
                            .accessibilityLabel("Settings")
                    }
                }
            }
            .sheet(isPresented: $showNewVault) {
                CreateVaultSheet(model: model, cancel: { showNewVault = false })
                    .onChange(of: model.session?.vault?.path) { _, _ in showNewVault = false }
            }
    }
}

private struct R9VaultPicker: View {
    let model: SessionModel
    let session: Session
    let vault: Session.Vault
    let waiting: Int
    let show: (String?) -> Void
    let newVault: () -> Void

    @State private var showVaults = false

    private var status: String {
        switch session.state {
        case .locked: "Locked"
        case .unlocked: "Unlocked"
        case .unknown, .noVault: "Status unavailable"
        }
    }

    var body: some View {
        Button { showVaults.toggle() } label: {
            HStack(spacing: DS.s2) {
                MenuBarMark()
                    .foregroundStyle(R9.link)
                    .frame(width: DS.s6, height: DS.s6)
                    .background(R9.selection, in: RoundedRectangle(cornerRadius: DS.rMd, style: .continuous))
                WidthLimit(width: 160) {
                    Text(vault.name)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(R9.fg)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                if session.state == .locked {
                    Icon(name: "lock", size: DS.signifier).foregroundStyle(R9.mut)
                }
                Image(systemName: "chevron.down")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(R9.mut)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, DS.s1)
            .frame(minHeight: DS.iconButton)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(vault.name) · \(status)")
        .accessibilityLabel("Switch vault")
        .accessibilityValue("\(vault.name), \(status)")
        .disabled(model.isWorking || session.state == .unknown)
        .popover(isPresented: $showVaults, arrowEdge: .bottom) {
            VaultSwitcher(
                vaults: model.vaults, session: session,
                newVault: {
                    showVaults = false
                    newVault()
                },
                openFile: { path in
                    showVaults = false
                    await model.open(path: path)
                },
                waiting: waiting, multiVault: model.multiVault,
                show: { vault in
                    showVaults = false
                    show(vault)
                }
            ) { path in
                showVaults = false
                Task { await model.open(path: path) }
            }
        }
    }
}

/// Gives its view the ideal width up to a limit. A toolbar measures items at their ideal size, where
/// `frame(maxWidth:)` does not truncate a long name.
private struct WidthLimit: Layout {
    let width: CGFloat

    private func limited(_ subview: LayoutSubview) -> ProposedViewSize {
        ProposedViewSize(width: min(width, subview.sizeThatFits(.unspecified).width), height: nil)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        subviews.first.map { $0.sizeThatFits(limited($0)) } ?? .zero
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        guard let subview = subviews.first else { return }
        subview.place(at: bounds.origin, proposal: limited(subview))
    }
}

struct R9WindowTabs: View {
    let navigation: R9WindowNavigation
    /// The number of requests that wait for an answer.
    let waiting: Int

    var body: some View {
        HStack(spacing: DS.s0_5) {
            ForEach(R9WindowTab.available) { tab in button(tab) }
        }
        .padding(3)
        .background(R9.panel, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(R9.stroke)
        }
        .fixedSize()
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Sections")
        .accessibilityAddTraits(.isTabBar)
    }

    private func button(_ tab: R9WindowTab) -> some View {
        let selected = navigation.tab == tab
        let count = tab == .requests ? waiting : 0
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        return Button { navigation.select(tab) } label: {
            HStack(spacing: DS.s1_5) {
                Icon(name: tab.icon, size: DS.signifier)
                Text(tab.title).font(.system(size: 13, weight: selected ? .semibold : .regular))
                if count > 0 {
                    Text(count, format: .number)
                        .font(.system(size: 11, weight: .semibold).monospacedDigit())
                        .foregroundStyle(.white)
                        .padding(.horizontal, DS.s1)
                        .frame(minWidth: DS.icon, minHeight: DS.icon)
                        .background(R9.blue, in: Capsule())
                }
            }
            .foregroundStyle(selected ? R9.fg : R9.mut)
            .padding(.horizontal, DS.s3)
            .frame(minHeight: DS.iconButton)
            .background(selected ? R9.raised : .clear, in: shape)
            .overlay { shape.strokeBorder(selected ? R9.edge : .clear) }
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .help("\(tab.title) (⌘\(tab.rawValue))")
        .accessibilityLabel(tab.title)
        .accessibilityValue(count > 0 ? "\(count) waiting" : "")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// The credentials that need the owner's review. The toolbar shows it only when there are some.
private struct R9ReviewMenu: View {
    let items: [ReviewItem]
    let open: (Int64) -> Void

    private var title: String {
        items.count == 1 ? "1 credential needs review" : "\(items.count) credentials need review"
    }

    var body: some View {
        Menu {
            Section("Needs review") {
                ForEach(items) { item in
                    Button(item.name) { open(item.id) }
                }
            }
        } label: {
            Icon(name: "circle-alert").foregroundStyle(R9.warn)
        }
        .menuIndicator(.hidden)
        .help(title)
        .accessibilityLabel(title)
    }
}

#if DEBUG
#Preview("Window tabs · Light") {
    R9WindowTabs(navigation: R9WindowNavigation(), waiting: 2)
        .padding()
        .background(R9.bg)
        .preferredColorScheme(.light)
}

#Preview("Window tabs · Dark") {
    R9WindowTabs(navigation: R9WindowNavigation(), waiting: 2)
        .padding()
        .background(R9.bg)
        .preferredColorScheme(.dark)
}
#endif
