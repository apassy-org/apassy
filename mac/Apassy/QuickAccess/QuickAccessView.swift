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
        VStack(spacing: 0) {
            if !session.isLocking {
                searchBar
                Divider()
                content
                footer
            }
        }
        .frame(width: DS.quickAccess)
        .fixedSize(horizontal: false, vertical: true)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: DS.rWindow))
        .clipShape(RoundedRectangle(cornerRadius: DS.rWindow))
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

    private var searchBar: some View {
        HStack(spacing: DS.s3) {
            Icon(name: "search", size: DS.iconLead).foregroundStyle(.secondary)
            TextField("Search", text: Binding(get: { model.query }, set: { model.setQuery($0) }))
                .textFieldStyle(.plain)
                .font(.system(size: 17))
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
                .onSubmit { copyPrimary() }
            if let vault = model.vault ?? session.session?.vault?.name {
                Text(vault).font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(.horizontal, DS.s4)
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
                    .buttonStyle(.borderedProminent)
                    .disabled(session.isWorking)
            }
        case .noVault:
            statusRow("Open a vault first.") { Button("Open Apassy", action: openMain) }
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
            Tile(icon: result.kind.icon, tint: active ? .white : nil)
            VStack(alignment: .leading, spacing: 1) {
                Text(result.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(active ? AnyShapeStyle(.white.opacity(0.9)) : AnyShapeStyle(.secondary))
                    .lineLimit(1)
            }
            .foregroundStyle(active ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
            Spacer(minLength: DS.s2)
            if result.production { Tag(text: "Production", tone: .production, onAccent: active) }
        }
        .padding(.horizontal, DS.s2)
        .padding(.vertical, DS.s0_5)
        .frame(minHeight: 36)
        .contentShape(Rectangle())
        .background(active ? Color.accentColor : .clear, in: RoundedRectangle(cornerRadius: DS.rLg))
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var footer: some View {
        Group {
            switch model.state {
            case .checking(let check):
                ItemOwnerCheck(check: check, model: model.itemEdit)
                    .padding(.vertical, DS.s2)
            case .copying:
                footerStatus("Copying…")
            case .copied(let seconds):
                footerStatus(seconds.map { "Copied. The clipboard clears in \($0) seconds." } ?? "Copied.")
            case .failed(let error) where !model.results.isEmpty:
                footerStatus(error.userMessage)
            default:
                HStack(spacing: DS.s4) {
                    if let result = model.activeResult {
                        Button(result.copyLabel) { copyPrimary() }
                            .disabled(model.clipboardNote != nil)
                            .help("↩")
                        if result.kind == .login, result.username != nil {
                            Button("Copy Username") { copyUsername() }
                                .help("⌘C")
                        }
                        Button("Open in Apassy", action: openItem)
                            .help("⌘O")
                    }
                    if let note = model.clipboardNote, model.activeResult != nil {
                        Text(note)
                    }
                    escapeButton
                    Spacer(minLength: 0)
                }
                .buttonStyle(.plain)
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .padding(.horizontal, DS.s4)
        .frame(minHeight: DS.quickFooter)
        .background(.quaternary.opacity(0.6))
    }

    private var escapeButton: some View {
        Button("Close", action: close)
            .help("⎋")
            .buttonStyle(.plain)
            .keyboardShortcut(.cancelAction)
    }

    private func footerStatus(_ message: String) -> some View {
        HStack { Text(message); Spacer(); escapeButton }
    }

    private func statusRow<Actions: View>(_ message: String, @ViewBuilder actions: () -> Actions) -> some View {
        HStack {
            Text(message).foregroundStyle(.secondary)
            Spacer()
            actions()
        }
        .padding(.horizontal, DS.s4)
        .frame(minHeight: 44)
    }

    private func statusRow(_ message: String) -> some View { statusRow(message) { EmptyView() } }

    private func focusSearch() {
        searchFocused = model.isOpen && !model.isCopying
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
