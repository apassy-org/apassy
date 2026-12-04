import AppKit
import SwiftUI

/// The native Mac window (ADR 0050): SwiftUI over the Rust desktop backend in this process.
/// `Main` starts it when the executable runs without a command.
struct ApassyMacApp: App {
    @NSApplicationDelegateAdaptor private var delegate: AppDelegate

    var body: some Scene {
        Window("Apassy", id: "main") {
            ContentView()
                .decisionsQuestionWindow()
                .environment(delegate.model)
                .environment(delegate.model.vault)
                .environment(delegate.model.decisions)
                .environment(delegate.model.agents)
                .environment(delegate.model.settings)
                .task { delegate.model.start() }
        }
        .defaultSize(width: 1180, height: 760)
        .commands {
            AppCommands(model: delegate.model)
            VaultCommands(model: delegate.model)
            DecisionsCommands(model: delegate.model)
            AgentsCommands(model: delegate.model)
        }

        Settings {
            SettingsView()
                .environment(delegate.model)
                .environment(delegate.model.settings)
                .environment(delegate.model.vault)
        }

        DecisionsScenes(model: delegate.model)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel(demo: CommandLine.arguments.contains { $0.hasPrefix("-ApassyDemo") })

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationDidFinishLaunching(_ notification: Notification) {
        #if DEBUG
        Snapshot.scheduleIfAsked()
        #endif
        #if DEBUG && APASSY_DEV_CORE
        SelfTest.scheduleIfAsked(model)
        #endif
    }

    /// The vault locks and the backend stops as when the egui window closes.
    func applicationWillTerminate(_ notification: Notification) {
        model.stop()
    }
}

/// The commands of the whole app: the lock.
struct AppCommands: Commands {
    let model: AppModel

    var body: some Commands {
        CommandMenu("Vault") {
            Button("Lock") { Task { await model.runState("lock") } }
                .keyboardShortcut("l", modifiers: [.command, .control])
                .disabled(!model.isOpen)
        }
    }
}

struct ContentView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Group {
            if model.otherAppRunning {
                OtherAppView()
            } else if model.startFailed {
                ContentUnavailableView("Apassy Did Not Start", systemImage: "exclamationmark.triangle",
                                       description: Text("The vault backend could not start. Quit and open Apassy again."))
            } else if let state = model.state {
                if !state.hasVault {
                    StartView(creating: true)
                } else if state.locked {
                    StartView(creating: false)
                } else {
                    MainView()
                }
            } else {
                ProgressView()
            }
        }
        .frame(minWidth: 900, minHeight: 560)
        .ownerCheckSheet(window: "main")
        .statusToast()
        .alert(isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } }), error: model.error) {
            Button("OK") { model.error = nil }
        }
    }
}

private struct OtherAppView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ContentUnavailableView {
            Label("Apassy Is Open", systemImage: "macwindow.on.rectangle")
        } description: {
            Text("The native window uses the same vault and agent broker. Quit the Apassy app to open it here.")
        } actions: {
            Button("Quit Apassy and Continue") { model.quitOtherApp() }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
        }
    }
}
