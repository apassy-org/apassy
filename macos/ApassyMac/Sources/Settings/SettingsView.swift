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
                Label(section.title, systemImage: section.icon)
                    .tag(section)
            }
            .navigationSplitViewColumnWidth(190)
            .toolbar(removing: .sidebarToggle)
        } detail: {
            detail
                .navigationTitle(settings.section?.title ?? "Settings")
        }
        .frame(width: 780, height: 560)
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

/// The color of a tone of the backend: only for meaning (good, warning, problem).
extension SettingsData {
    static func color(_ tone: String) -> Color {
        switch tone {
        case "good": .green
        case "warning": .orange
        case "critical": .red
        default: .secondary
        }
    }
}
