import ApassyMacKit
import SwiftUI

struct MenuWindowView: View {
    let session: SessionModel
    let questions: QuestionsModel
    let menu: MenuModel
    let openMain: () -> Void
    let openSettings: () -> Void
    let settingsAvailable: Bool
    let summon: (UInt64) -> Void
    let openDecision: (UInt64, VaultScope) -> Void
    let showQuickAccess: () -> Void
    let quickAccessShortcut: String?
    let quit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let vault = session.session?.vault {
                vaultRow(vault.name)
            }
            if !questions.waiting.isEmpty {
                heading("Waiting")
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(questions.waiting) { question in requestRow(question) }
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxHeight: 240)
            }
            if let snapshot = menu.snapshot(for: session.session), let scope = snapshot.scope,
               !snapshot.today.isEmpty {
                heading("Today")
                ForEach(snapshot.today) { decisionRow($0, in: scope) }
            }
            if session.session?.vault != nil || !questions.waiting.isEmpty {
                divider
            }
            actionRow("Quick Access", shortcut: quickAccessShortcut, action: showQuickAccess)
            actionRow("Open Apassy", action: openMain)
            actionRow("Settings…", shortcut: "⌘,", action: openSettings)
                .disabled(!settingsAvailable)
            UpdatesMenuRow()
            divider
            actionRow("Quit Apassy", shortcut: "⌘Q", action: quit)
        }
        .padding(DS.s2)
        .frame(width: DS.menuBar)
        .background(R9.panel)
    }

    private func vaultRow(_ name: String) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "shield-check", size: 28, tint: R9.mut)
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.system(size: 14, weight: .semibold)).foregroundStyle(R9.fg)
                Text(vaultStatus).font(.callout).foregroundStyle(R9.mut)
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: 0)
            if session.session?.state == .unlocked {
                Button("Lock") {
                    Task {
                        await session.lock()
                        await menu.load()
                    }
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .fixedSize()
                .disabled(session.isWorking)
            } else if session.session?.state == .locked {
                Button("Unlock") {
                    if let locked = questions.waiting.first(where: \.waitingForUnlock) {
                        summon(locked.id)
                    } else {
                        openMain()
                    }
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .fixedSize()
                .disabled(session.isWorking)
            }
        }
        .padding(.horizontal, DS.s2)
        .padding(.vertical, DS.s1_5)
    }

    private var vaultStatus: String {
        switch session.session?.state {
        case .unlocked:
            guard let count = menu.snapshot(for: session.session)?.credentials else {
                return "Unlocked"
            }
            return count == 1 ? "Unlocked · 1 credential" : "Unlocked · \(count) credentials"
        case .locked:
            switch questions.waiting.count {
            case 0: return "Locked"
            case 1: return "Locked · 1 request waits"
            default: return "Locked · \(questions.waiting.count) requests wait"
            }
        default:
            return "Status unavailable"
        }
    }

    private func requestRow(_ question: Question) -> some View {
        let card = question.card
        let title = card?.title ?? ([question.agent] + question.credentials).joined(separator: " · ")
        let subtitle = card?.device.map { "Request from \($0)" }
            ?? [question.projectText, question.action].filter { !$0.isEmpty }.joined(separator: " · ")
        return HStack(spacing: DS.s3) {
            Tile(icon: card?.source.icon ?? "terminal", size: 28, tint: R9.mut)
            VStack(alignment: .leading, spacing: 0) {
                Text(verbatim: title).font(.system(size: 13, weight: .medium)).foregroundStyle(R9.fg).lineLimit(3)
                if !subtitle.isEmpty {
                    Text(verbatim: subtitle).font(.callout).foregroundStyle(R9.mut).lineLimit(2)
                }
                if let deadline = questions.deadline(for: question.id) {
                    RequestCountdown(deadline: deadline)
                }
            }
            Spacer(minLength: 0)
            // Each request has this button, so none of them is the one main action of the menu.
            Button(card?.readOnly == true ? "View" : "Answer…") { summon(question.id) }
                .buttonStyle(R9SecondaryButtonStyle())
                .fixedSize()
        }
        .padding(.horizontal, DS.s2)
        .padding(.vertical, DS.s1)
        .frame(minHeight: R9.rowHeight)
        .accessibilityElement(children: .combine)
    }

    private func heading(_ title: String) -> some View {
        R9SectionHeader(title)
            .padding(.horizontal, DS.s2)
            .padding(.top, DS.s3)
            .padding(.bottom, DS.s1)
    }

    private func decisionRow(_ decision: TodayEntry, in scope: VaultScope) -> some View {
        let identity = ([decision.agent].compactMap { $0 } + decision.credentials).filter { !$0.isEmpty }
        let title = identity.isEmpty ? "Decision" : identity.joined(separator: " · ")
        let status = decision.status
        let time = Date(timeIntervalSince1970: decision.at).formatted(.dateTime.hour().minute())
        let dot: Color = switch status.tone {
        case .success: R9.ok
        case .warning: R9.warn
        case .neutral: R9.mut
        case .production: R9.bad
        }
        return MenuRow(action: { openDecision(decision.id, scope) }) {
            HStack(spacing: DS.s3) {
                Tile(icon: "terminal", size: 28, tint: R9.mut)
                VStack(alignment: .leading, spacing: 0) {
                    Text(title).font(.system(size: 13, weight: .medium)).lineLimit(1)
                    HStack(spacing: DS.s1_5) {
                        Circle().fill(dot).frame(width: 6, height: 6)
                            .accessibilityHidden(true)
                        Text("\(status.label) · \(time)").foregroundStyle(R9.mut)
                            .lineLimit(1)
                    }
                    .font(.callout)
                }
            }
            .padding(.vertical, DS.s1)
            .frame(minHeight: R9.rowHeight)
        }
        .accessibilityLabel([title, status.label, time].joined(separator: ", "))
    }

    private var divider: some View {
        Divider().overlay(R9.stroke).padding(.vertical, DS.s1_5).padding(.horizontal, DS.s2)
    }

    private func actionRow(_ title: String, shortcut: String? = nil, action: @escaping () -> Void) -> some View {
        MenuRow(action: action) {
            HStack {
                Text(title)
                Spacer()
                if let shortcut { Text(shortcut).foregroundStyle(R9.mut).accessibilityHidden(true) }
            }
        }
    }
}

#if DEBUG
private struct MenuWindowPreview: View {
    @State private var session: SessionModel
    @State private var questions: QuestionsModel
    @State private var menu: MenuModel

    init(locked: Bool) {
        let core = MacCore(transport: FakeTransport(questions: locked ? .locked : .answers))
        _session = State(initialValue: SessionModel(core: core))
        _questions = State(initialValue: QuestionsModel(core: core))
        _menu = State(initialValue: MenuModel(core: core))
    }

    var body: some View {
        MenuWindowView(
            session: session, questions: questions, menu: menu,
            openMain: {}, openSettings: {}, settingsAvailable: false, summon: { _ in },
            openDecision: { _, _ in }, showQuickAccess: {}, quickAccessShortcut: "⌘⇧Space", quit: {}
        )
        .task {
            await session.load()
            await questions.load()
            await menu.show()
        }
    }
}

#Preview("Menu bar window · Light") {
    MenuWindowPreview(locked: false).preferredColorScheme(.light)
}

#Preview("Menu bar window · Dark") {
    MenuWindowPreview(locked: true).preferredColorScheme(.dark)
}
#endif
