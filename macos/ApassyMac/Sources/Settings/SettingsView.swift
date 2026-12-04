import SwiftUI

/// Settings (⌘,): a window with a sidebar of sections, as System Settings. Each section
/// is a grouped form.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(SettingsModel.self) private var settings

    var body: some View {
        @Bindable var settings = settings
        NavigationSplitView {
            List(SettingsModel.Section.allCases, selection: $settings.section) { section in
                Label {
                    Text(section.title)
                } icon: {
                    SettingsTile(symbol: section.icon, color: section.color)
                }
                .tag(section)
            }
            .navigationSplitViewColumnWidth(200)
            .toolbar(removing: .sidebarToggle)
        } detail: {
            detail
                .navigationTitle(settings.section?.title ?? "Settings")
        }
        .frame(width: 800)
        .frame(minHeight: SettingsModel.minHeight, maxHeight: .infinity)
        .onAppear {
            settings.visible = true
            Task { await settings.reload(refresh: true) }
        }
        .onDisappear { settings.visible = false }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            guard settings.visible else { return }
            Task { await settings.reload(refresh: true) }
        }
        .onChange(of: model.isOpen) { _, open in
            if open { Task { await settings.reload() } }
        }
        // Guarded actions of Settings (backup, how often to confirm) ask here.
        .ownerCheckSheet(window: "settings")
        .statusToast()
        .alert(isPresented: Binding(get: { settings.error != nil }, set: { if !$0 { settings.error = nil } }),
               error: settings.error) {
            Button("OK") { settings.error = nil }
        }
    }

    @ViewBuilder
    private var detail: some View {
        if !model.isOpen {
            ContentUnavailableView("Apassy Is Locked", systemImage: "lock.fill",
                                   description: Text("Unlock the vault to change its settings."))
        } else if let data = settings.data {
            switch settings.section ?? .vault {
            case .vault: VaultSettingsView(data: data)
            case .security: SecuritySettingsView(security: data.security)
            case .tools: ToolsSettingsView(tools: data.tools)
            case .updates: UpdatesSettingsView(updates: data.updates)
            case .devices: DevicesSettingsView()
            case .connect: ConnectSettingsView()
            case .bouncer: BouncerSettingsView()
            }
        } else {
            ProgressView()
        }
    }
}

/// The tile of a section in the sidebar: a white symbol on a colored rounded square, as
/// the panes of System Settings.
struct SettingsTile: View {
    let symbol: String
    let color: Color

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: 20, height: 20)
            .background(color.gradient, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// A state as a small colored dot and its words, the same everywhere in Settings: the
/// words carry the meaning, the dot only repeats it.
struct StatusLabel: View {
    let text: String
    let tone: String

    var body: some View {
        // Text baseline: a row's label lines up with the text, not with the small dot.
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Image(systemName: "circle.fill")
                .font(.system(size: 7))
                .foregroundStyle(tone == "neutral" ? Color.secondary.opacity(0.6) : SettingsData.color(tone))
                .alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 4 }
                .accessibilityHidden(true)
            Text(text).foregroundStyle(.secondary)
        }
    }
}

/// A small gray capsule after a name: "This Mac", "Open".
struct NameBadge: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.caption)
            .padding(.horizontal, 6).padding(.vertical, 1)
            .background(.quaternary, in: Capsule())
    }
}

/// A link to another section of Settings, as the "…" links of System Settings.
struct SectionLink: View {
    @Environment(SettingsModel.self) private var settings
    let title: String
    let section: SettingsModel.Section

    var body: some View {
        Button(title) { settings.section = section }
            .buttonStyle(.link)
    }
}

/// The color of a tone of the backend: only for meaning (good, warning, problem).
extension SettingsData {
    static func color(_ tone: String) -> Color {
        switch tone {
        case "good": .green
        case "warning": .orange
        case "critical": .red
        case "accent": .accentColor
        default: .secondary
        }
    }
}
