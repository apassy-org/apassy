import AppKit
import ApassyMacKit
import SwiftUI

struct QuickAccessView: View {
    let model: QuickAccessModel
    let session: SessionModel
    let close: () -> Void
    let openMain: () -> Void
    let openItem: () -> Void
    let resize: (CGFloat) -> Void

    @FocusState private var searchFocused: Bool

    var body: some View {
        R9Card {
            if !session.isLocking {
                searchBar
                divider
                content
                divider
                footer
            }
        }
        .frame(width: DS.quickAccess)
        .fixedSize(horizontal: false, vertical: true)
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { resize($0) }
        .onAppear { focusSearch() }
        .onChange(of: session.isLocking) {
            if session.isLocking, model.isOpen { close() }
        }
        .onChange(of: model.isOpen) { focusSearch() }
        .onChange(of: model.isCopying) { if !model.isCopying { focusSearch() } }
        .onChange(of: model.state) {
            if case .copied = model.state { AccessibilityNotification.Announcement("Copied").post() }
        }
        .onKeyPress(.escape) {
            close()
            return .handled
        }
    }

    private var divider: some View { Divider().overlay(R9.stroke) }

    private var searchBar: some View {
        HStack(spacing: DS.s3) {
            Icon(name: "search", size: DS.iconLead).foregroundStyle(R9.mut)
            TextField("Search", text: Binding(get: { model.query }, set: { model.setQuery($0) }))
                .textFieldStyle(.plain)
                .font(.system(size: 17))
                .foregroundStyle(R9.fg)
                .focused($searchFocused)
                .disabled(model.isCopying)
                .onKeyPress(.upArrow, phases: [.down, .repeat]) { _ in
                    model.moveSelection(by: -1)
                    return .handled
                }
                .onKeyPress(.downArrow, phases: [.down, .repeat]) { _ in
                    model.moveSelection(by: 1)
                    return .handled
                }
                .onSubmit { submit() }
            if let vault = model.vault ?? session.session?.vault?.name {
                Text(vault).font(.system(size: 13)).foregroundStyle(R9.mut).lineLimit(1)
            }
        }
        .padding(.horizontal, R9.inset)
        .frame(height: DS.quickSearch)
    }

    @ViewBuilder
    private var content: some View {
        switch model.state {
        case .idle:
            EmptyView()
        case .searching where model.results.isEmpty:
            statusRow("Searching…")
        case .locked:
            let vault = session.session?.vault?.name ?? "The vault"
            statusRow("\(vault) is locked") {
                Button("Unlock") { Task { await unlock() } }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(session.isWorking)
            }
        case .noVault:
            statusRow("Open a vault first.") {
                Button("Open Apassy", action: openMain).buttonStyle(R9SecondaryButtonStyle())
            }
        case .failed(let error) where model.results.isEmpty:
            statusRow(error.userMessage)
        default:
            if model.results.isEmpty {
                statusRow("No credentials found.")
            } else {
                results
            }
        }
    }

    private var results: some View {
        ScrollViewReader { reader in
            ScrollView {
                VStack(spacing: DS.s0_5) {
                    ForEach(Array(model.results.enumerated()), id: \.element.id) { index, result in
                        let active = index == model.activeIndex
                        Button {
                            model.select(index)
                            focusSearch()
                        } label: {
                            resultRow(result, active: active)
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(active ? .isSelected : [])
                        .id(result.id)
                    }
                }
                .padding(DS.s2)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxHeight: 360)
            .onChange(of: model.activeResult?.id) {
                if let id = model.activeResult?.id { reader.scrollTo(id) }
            }
        }
    }

    private func resultRow(_ result: QuickResult, active: Bool) -> some View {
        let subtitle = [result.kind.title, result.username ?? result.variable].compactMap { $0 }.joined(separator: " · ")
        return HStack(spacing: DS.s3) {
            Tile(icon: result.kind.icon, tint: active ? R9.link : R9.mut)
            VStack(alignment: .leading, spacing: 1) {
                Text(result.name).font(.system(size: 14, weight: .medium)).foregroundStyle(R9.fg).lineLimit(1)
                Text(subtitle).font(.callout).foregroundStyle(R9.mut).lineLimit(1)
            }
            Spacer(minLength: DS.s2)
            if result.production { Tag(text: "Production", tone: .production) }
        }
        // With the margin of the list, the icons line up with the search icon.
        .padding(.horizontal, R9.inset - DS.s2)
        .padding(.vertical, DS.s1)
        .frame(minHeight: R9.rowHeight)
        .contentShape(Rectangle())
        .background {
            if active {
                let shape = RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
                shape.fill(R9.selection)
                shape.strokeBorder(R9.outline, lineWidth: 1)
            }
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var footer: some View {
        Group {
            switch model.state {
            case .checking(let check):
                ItemOwnerCheck(check: check, model: model.itemEdit)
                    .buttonStyle(R9SecondaryButtonStyle())
                    .foregroundStyle(R9.fg)
                    .padding(.vertical, DS.s2)
            case .copying:
                footerStatus("Copying…")
            case .copied(let seconds):
                footerStatus(
                    seconds.map { "Copied. The clipboard clears in \($0) seconds." } ?? "Copied.",
                    icon: "circle-check", color: R9.ok
                )
            case .failed(let error) where !model.results.isEmpty:
                footerStatus(error.userMessage, icon: "circle-alert", color: R9.bad)
            default:
                VStack(alignment: .leading, spacing: 0) {
                    if let note = model.clipboardNote, model.activeResult?.copyLabel != nil {
                        Text(note).fixedSize(horizontal: false, vertical: true).padding(.top, DS.s1)
                    }
                    HStack(spacing: DS.s4) {
                        if let result = model.activeResult {
                            if let label = result.copyLabel {
                                // A key is shown only while it does something.
                                let canCopy = model.clipboardNote == nil
                                footerButton(label, key: canCopy ? "↩" : nil, action: copyPrimary)
                                    .disabled(!canCopy)
                                    .help("↩")
                            }
                            if result.kind == .login, result.username != nil {
                                footerButton("Copy Username", key: "⌘C", action: copyUsername)
                                    .help("⌘C")
                            }
                            footerButton("Open in Apassy", key: "⌘O", action: openItem)
                                .help("⌘O")
                        }
                        Spacer(minLength: 0)
                        escapeButton
                    }
                }
            }
        }
        .font(.callout)
        .foregroundStyle(R9.mut)
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s1)
        .frame(maxWidth: .infinity, minHeight: DS.quickFooter, alignment: .leading)
    }

    private var escapeButton: some View {
        footerButton("Close", key: "⎋", action: close)
            .help("⎋")
            .keyboardShortcut(.cancelAction)
    }

    private func footerButton(_ title: String, key: String?, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: DS.s1_5) {
                Text(title).lineLimit(1)
                if let key {
                    Text(key)
                        .font(.system(size: 11))
                        .padding(.horizontal, DS.s1)
                        .frame(minWidth: DS.s5, minHeight: DS.s5)
                        .overlay { RoundedRectangle(cornerRadius: DS.rSm, style: .continuous).strokeBorder(R9.edge) }
                        .accessibilityHidden(true)
                }
            }
            .frame(minHeight: DS.iconButton)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func footerStatus(_ message: String, icon: String? = nil, color: Color = R9.mut) -> some View {
        HStack(spacing: DS.s2) {
            if let icon { Icon(name: icon).foregroundStyle(color) }
            Text(message).foregroundStyle(color)
            Spacer(minLength: DS.s2)
            escapeButton
        }
    }

    private func statusRow<Actions: View>(_ message: String, @ViewBuilder actions: () -> Actions) -> some View {
        HStack {
            Text(message).font(.system(size: 14)).foregroundStyle(R9.mut)
            Spacer()
            actions()
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s2)
        .frame(minHeight: R9.rowHeight)
    }

    private func statusRow(_ message: String) -> some View { statusRow(message) { EmptyView() } }

    private func focusSearch() {
        searchFocused = model.isOpen && !model.isCopying
    }

    /// Return copies the secret. A file has nothing to copy, so it opens.
    private func submit() {
        if let result = model.activeResult, result.copyLabel == nil {
            openItem()
        } else {
            copyPrimary()
        }
    }

    private func copyPrimary() { Task { await model.copyPrimary() } }

    private func copyUsername() {
        Task { await model.copyUsername(write: { QuickAccessController.writeUsername($0) }) }
    }

    private func unlock() async {
        await session.unlockTouchID()
        if session.touchIDUnlockUnavailable || session.error == .needsPassphrase {
            openMain()
        } else if session.session?.state == .unlocked {
            model.reload()
        }
    }
}

#if DEBUG
private struct QuickAccessPreview: View {
    @State private var model: QuickAccessModel
    @State private var session: SessionModel

    init() {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        _model = State(initialValue: QuickAccessModel(core: core))
        _session = State(initialValue: SessionModel(core: core))
    }

    var body: some View {
        QuickAccessView(model: model, session: session, close: {}, openMain: {}, openItem: {}, resize: { _ in })
            .task { model.open(); model.setQuery("stri") }
    }
}

#Preview("Quick Access · Light") {
    QuickAccessPreview().preferredColorScheme(.light)
}

#Preview("Quick Access · Dark") {
    QuickAccessPreview().preferredColorScheme(.dark)
}
#endif
