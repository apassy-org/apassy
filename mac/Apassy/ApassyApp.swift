import ApassyMacKit
import SwiftUI

@main
struct ApassyApp: App {
    @State private var model = SessionModel(core: MacCore(transport: Self.makeTransport()))

    var body: some Scene {
        Window("Apassy", id: "main") {
            MainWindow(model: model)
                .task { await model.load() }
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
        let arguments = ProcessInfo.processInfo.arguments
        guard let flag = arguments.firstIndex(of: "-ApassyFakeCore"),
              arguments.dropFirst(flag + 1).first == "YES" else {
            return UnavailableTransport()
        }
        #if DEBUG
        let fixture = ProcessInfo.processInfo.environment["APASSY_FAKE_STATE"]
        if let fixture, let state = Session.State(rawValue: fixture) {
            return FakeTransport(state: state)
        }
        #endif
        return FakeTransport()
    }
}

private struct UnavailableTransport: CoreTransport {
    func call(_ json: String) async throws -> String {
        #"{"ok":false,"error":{"code":"unavailable","message":"The Mac core is unavailable."}}"#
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
        case .unavailable: "The Apassy core is unavailable."
        case .needsPassphrase: "Enter your passphrase to unlock the vault."
        case .internal: "Apassy could not complete the operation."
        }
    }
}
