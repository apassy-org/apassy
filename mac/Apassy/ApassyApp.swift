import AppKit
import ApassyMacKit
import SwiftUI

@main
struct ApassyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    private var model: SessionModel { delegate.model }

    var body: some Scene {
        Window("Apassy", id: "main") {
            MainWindow(model: model, usesTemporaryData: delegate.usesTemporaryData)
        }
        .defaultSize(width: 840, height: 560)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Lock Vault") {
                    Task { await model.lock() }
                }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(model.session?.state != .unlocked || model.isWorking)
            }
        }
    }
}

@MainActor
private final class AppDelegate: NSObject, NSApplicationDelegate {
    let model: SessionModel
    let usesTemporaryData: Bool
    private var monitor: Any?

    override init() {
        let (transport, temporary) = Self.makeTransport()
        model = SessionModel(core: MacCore(transport: transport))
        usesTemporaryData = temporary
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        model.startEventReader()
        Task { [model] in await model.load() }
        monitor = NSEvent.addLocalMonitorForEvents(
            matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]
        ) { [weak model] event in
            MainActor.assumeIsolated { model?.noteActivity() }
            return event
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
    }

    private static func makeTransport() -> (any CoreTransport, Bool) {
        let process = ProcessInfo.processInfo
        #if DEBUG
        let arguments = process.arguments
        if let flag = arguments.firstIndex(of: "-ApassyFakeCore"),
           arguments.dropFirst(flag + 1).first == "YES" {
            let fixture = process.environment["APASSY_FAKE_STATE"]
            return (FakeTransport(state: fixture.flatMap(Session.State.init(rawValue:)) ?? .noVault), false)
        }
        let debug = true
        #else
        let debug = false
        #endif
        do {
            let configuration = try CoreConfiguration.forApp(debug: debug, environment: process.environment)
            return (try FFITransport(configuration: configuration), configuration.usesTemporaryData)
        } catch {
            return (UnavailableTransport(), false)
        }
    }
}

private struct UnavailableTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }

    func call(_ request: CoreRequestBytes) async throws -> String {
        throw CoreError.transportFailed("The Apassy core is unavailable.")
    }
}

extension CoreError {
    var userMessage: String {
        switch self {
        case .invalidInput: "Check the information and try again."
        case .noVault: "Open a vault first."
        case .locked: "Unlock the vault."
        case .wrongPassphrase: "The passphrase is incorrect."
        case .notFound: "The vault or credential does not exist."
        case .exists: "A vault with that name already exists."
        case .cancelled: "The operation stopped."
        case .unavailable: "This operation is not available."
        case .transportFailed: "The Apassy core is unavailable."
        case .needsPassphrase: "Enter your passphrase to unlock the vault."
        case .internal: "Apassy could not complete the operation."
        }
    }
}
