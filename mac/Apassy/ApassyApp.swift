import AppKit
import ApassyMacKit
import SwiftUI

@main
struct ApassyApp: App {
    @State private var model = SessionModel(core: MacCore(transport: Self.makeTransport()))

    var body: some Scene {
        Window("Apassy", id: "main") {
            MainWindow(model: model)
                .task { await model.load() }
                .task {
                    let monitor = NSEvent.addLocalMonitorForEvents(
                        matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]
                    ) { event in
                        Task { await model.noteActivity() }
                        return event
                    }
                    defer { if let monitor { NSEvent.removeMonitor(monitor) } }
                    await model.observeEvents()
                }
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

    private static func makeTransport() -> any CoreTransport {
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if let flag = arguments.firstIndex(of: "-ApassyFakeCore"),
           arguments.dropFirst(flag + 1).first == "YES" {
            let fixture = ProcessInfo.processInfo.environment["APASSY_FAKE_STATE"]
            return FakeTransport(state: fixture.flatMap(Session.State.init(rawValue:)) ?? .noVault)
        }
        #endif
        return UnavailableTransport()
    }
}

private struct UnavailableTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }

    func call(_ json: String) async throws -> String {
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
        case .unavailable: "Touch ID is not available. Enter your passphrase."
        case .transportFailed: "The Apassy core is unavailable."
        case .needsPassphrase: "Enter your passphrase to unlock the vault."
        case .internal: "Apassy could not complete the operation."
        }
    }
}
