import AppKit
import ApassyMacKit
import SwiftUI

struct MenuBarLabel: View {
    let count: Int

    var body: some View {
        HStack(spacing: DS.s1) {
            Icon(name: "apassy-mark")
            if count > 0 { Text(count, format: .number).monospacedDigit() }
        }
        .accessibilityLabel(count == 0 ? "Apassy" : "Apassy, \(count) requests waiting")
    }
}

struct MenuBarContent: View {
    let session: SessionModel
    let questions: QuestionsModel
    let summon: (UInt64?) -> Void
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        if MenuBarRoot.isAvailable {
            MenuBarRoot(session: session, questions: questions, summon: summon)
        } else {
            currentMenu
        }
    }

    private var currentMenu: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let vault = session.session?.vault {
                vaultRow(vault.name)
            }
            if !questions.waiting.isEmpty {
                Text("Waiting")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, DS.s2)
                    .padding(.top, DS.s2)
                    .padding(.bottom, DS.s0_5)
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(questions.waiting) { question in requestRow(question) }
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxHeight: 240)
            }
            divider
            MenuAction("Open Apassy", action: openMainWindow)
            MenuAction("Settings…", shortcut: "⌘,") {
                dismiss()
                openSettings()
                NSApplication.shared.activate()
            }
            .disabled(!SettingsRoot.isAvailable)
            divider
            MenuAction("Quit Apassy", shortcut: "⌘Q") { NSApplication.shared.terminate(nil) }
        }
        .padding(DS.s2)
        .frame(width: DS.menuBar)
    }

    private func vaultRow(_ name: String) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "shield-check")
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.system(size: 13, weight: .semibold))
                Text(vaultStatus).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            if session.session?.state == .unlocked {
                Button("Lock") { Task { await session.lock() } }.disabled(session.isWorking)
            } else if session.session?.state == .locked {
                Button("Unlock") {
                    if let locked = questions.waiting.first(where: \.waitingForUnlock) {
                        dismiss()
                        summon(locked.id)
                    } else {
                        openMainWindow()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(session.isWorking)
            }
        }
        .padding(.horizontal, DS.s2)
        .padding(.vertical, DS.s1_5)
    }

    private var vaultStatus: String {
        switch session.session?.state {
        case .unlocked: "Unlocked"
        case .locked:
            switch questions.waiting.count {
            case 0: "Locked"
            case 1: "Locked · 1 request waits"
            default: "Locked · \(questions.waiting.count) requests wait"
            }
        default: "Status unavailable"
        }
    }

    private func requestRow(_ question: Question) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "terminal")
            VStack(alignment: .leading, spacing: 0) {
                Text(([question.agent] + question.credentials).joined(separator: " · "))
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(2)
                Text([question.projectText, question.action].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if let deadline = questions.deadline(for: question.id) {
                    RequestCountdown(deadline: deadline)
                }
            }
            Spacer()
            Button("Answer…") {
                dismiss()
                summon(question.id)
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(.horizontal, DS.s2)
        .padding(.vertical, DS.s1)
    }

    private var divider: some View {
        Divider().padding(.vertical, DS.s1_5).padding(.horizontal, DS.s2)
    }

    private func openMainWindow() {
        dismiss()
        openWindow(id: "main")
        NSApplication.shared.activate()
    }
}

private struct MenuAction: View {
    let title: String
    let shortcut: String?
    let action: () -> Void
    @Environment(\.isEnabled) private var enabled
    @State private var hovering = false

    init(_ title: String, shortcut: String? = nil, action: @escaping () -> Void) {
        self.title = title
        self.shortcut = shortcut
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            HStack {
                Text(title)
                Spacer()
                if let shortcut { Text(shortcut).foregroundStyle(.secondary) }
            }
            .padding(.horizontal, DS.s2)
            .frame(minHeight: 28)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(hovering && enabled ? AnyShapeStyle(.quaternary) : AnyShapeStyle(.clear),
                    in: RoundedRectangle(cornerRadius: DS.rLg))
        .onHover { hovering = $0 }
    }
}
