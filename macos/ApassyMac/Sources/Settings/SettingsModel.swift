import AppKit
import Foundation
import Observation
import SwiftUI

/// The settings of the window: its data, loaded from the backend
/// (`src/desktop/headless/settings.rs`) while the Settings window shows, and reloaded
/// when `state.changes` grows.
@MainActor
@Observable
final class SettingsModel {
    /// The sections in the order an owner looks for them: the vault and its protection,
    /// the devices and the account that reach it, then the bouncer, the tools, and updates.
    enum Section: String, CaseIterable, Identifiable, Hashable {
        case vault, security, devices, connect, bouncer, tools, updates

        var id: Self { self }

        var title: String {
            switch self {
            case .vault: "Vault"
            case .security: "Security"
            case .devices: "Devices"
            case .connect: "Connect"
            case .bouncer: "Bouncer"
            case .tools: "Tools"
            case .updates: "Updates"
            }
        }

        var icon: String {
            switch self {
            case .vault: "lock.fill"
            case .security: "touchid"
            case .devices: "laptopcomputer.and.iphone"
            case .connect: "network"
            case .bouncer: "checkmark.shield.fill"
            case .tools: "terminal.fill"
            case .updates: "arrow.down.circle.fill"
            }
        }

        var color: Color {
            switch self {
            case .vault: .blue
            case .security: .red
            case .devices: .gray
            case .connect: .indigo
            case .bouncer: .green
            case .tools: .gray
            case .updates: .gray
            }
        }
    }

    @ObservationIgnored unowned let app: AppModel
    var section: Section? = .vault
    private(set) var data: SettingsData?
    /// A failed action, for the alert of the Settings window.
    var error: BackendError?
    /// The Settings window shows: only then the data loads.
    @ObservationIgnored var visible = false

    init(app: AppModel) {
        self.app = app
        // Demo screenshots of a section: `-ApassySettingsSection vault|security|tools|updates|devices|connect|bouncer`.
        let arguments = CommandLine.arguments
        if let index = arguments.firstIndex(of: "-ApassySettingsSection"), index + 1 < arguments.count {
            section = Section(rawValue: arguments[index + 1]) ?? .vault
        }
        #if DEBUG
        // Snapshots in each appearance: `-ApassyAppearance light|dark`.
        if let index = arguments.firstIndex(of: "-ApassyAppearance"), index + 1 < arguments.count {
            NSApp.appearance = NSAppearance(named: arguments[index + 1] == "dark" ? .darkAqua : .aqua)
        }
        #endif
    }

    /// The height that Settings opens with; the owner can make it taller.
    /// `-ApassySettingsTall` (Debug): a whole long section in one snapshot.
    static var minHeight: CGFloat {
        #if DEBUG
        if CommandLine.arguments.contains("-ApassySettingsTall") { return 1500 }
        #endif
        return 560
    }

    /// The vault locked: forget everything.
    func clear() {
        data = nil
    }

    func stateChanged(_ state: BackendState) async {
        guard visible else { return }
        await reload()
    }

    /// `refresh` reads the AutoFill state again: the owner may have changed it in System Settings.
    func reload(refresh: Bool = false) async {
        guard app.isOpen else {
            data = nil
            return
        }
        data = try? await app.call("settings", ["refresh": .bool(refresh)])
    }

    /// An action that answers the new `state`. A failure shows in the Settings window.
    @discardableResult
    func act(_ method: String, _ fields: [String: JSONValue] = [:]) async -> Bool {
        do {
            try await attempt(method, fields)
            return true
        } catch let failure as BackendError {
            error = failure
        } catch {
            self.error = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
        }
        return false
    }

    /// An action whose failure the caller shows itself (a sheet shows it under its fields).
    func attempt(_ method: String, _ fields: [String: JSONValue] = [:]) async throws {
        let new: BackendState = try await app.call(method, fields)
        app.apply(new)
        await reload()
    }

    /// "Back Up Now…": a file to write, then the owner check. The vault locks after the backup.
    func backUp() async {
        let name = (app.state?.vaultName ?? "Apassy").replacingOccurrences(of: "/", with: "-")
        let day = Date.now.formatted(.iso8601.year().month().day())
        guard let url = await FilePanels.save(
            title: "Back Up the Vault",
            message: "Apassy writes an encrypted copy. A restore needs the passphrase that the vault has now. The vault locks after the backup.",
            prompt: "Back Up",
            name: "\(name) \(day).backup"
        ) else { return }
        await act("backup", ["path": .string(url.path)])
    }
}

/// The open and save panels of the start screens and Settings: the backend reads and
/// writes the file, so a panel only picks the path.
@MainActor
enum FilePanels {
    static func save(title: String, message: String, prompt: String, name: String) async -> URL? {
        let panel = NSSavePanel()
        panel.title = title
        panel.message = message
        panel.prompt = prompt
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        let response = await withCheckedContinuation { continuation in
            panel.begin { continuation.resume(returning: $0) }
        }
        return response == .OK ? panel.url : nil
    }

    static func open(title: String, prompt: String, folders: Bool = false) async -> URL? {
        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = prompt
        panel.canChooseFiles = !folders
        panel.canChooseDirectories = folders
        panel.canCreateDirectories = folders
        panel.allowsMultipleSelection = false
        let response = await withCheckedContinuation { continuation in
            panel.begin { continuation.resume(returning: $0) }
        }
        return response == .OK ? panel.url : nil
    }
}

/// `settings`: everything Settings shows (`src/desktop/headless/settings.rs`).
struct SettingsData: Codable, Equatable, Sendable {
    struct Vault: Codable, Equatable, Sendable, Identifiable {
        var id: String
        var name: String
        var path: String
        /// Where it lives, in short words: "On this Mac", "iCloud Drive › Apassy".
        var place: String
        var current: Bool
        var missing: Bool
        var sync: Sync
    }

    struct Sync: Codable, Equatable, Sendable {
        /// "Not synced", the folder, or the relay.
        var method: String
        /// The relay or Apassy Connect: Devices changes it.
        var relay: Bool
        var folder: String?
        var label: String?
        var file: String?
        var tag: Tag?
        var line: String?
        var needsPassphrase: Bool
        var damaged: Bool
    }

    struct Tag: Codable, Equatable, Sendable {
        var text: String
        var tone: String
    }

    struct SyncState: Codable, Equatable, Sendable {
        var offered: Bool
        var folders: [StartSummary.Folder]
        var notice: Notice?
    }

    struct Notice: Codable, Equatable, Sendable {
        var title: String
        var text: String
        var warning: Bool
        var vault: String
    }

    struct Security: Codable, Equatable, Sendable {
        var touchId: TouchID
        var ownerFrequency: Choice
        var autoLock: Choice
    }

    struct TouchID: Codable, Equatable, Sendable {
        var on: Bool
        var canSetUp: Bool
        var busy: Bool
        var note: String
        var warning: Bool
    }

    struct Choice: Codable, Equatable, Sendable {
        var value: String
        var options: [Option]
        var enabled: Bool
        var note: String?
    }

    struct Option: Codable, Equatable, Sendable, Hashable {
        var code: String
        var label: String
    }

    struct Tools: Codable, Equatable, Sendable {
        var cli: CLI
        var browser: Browser
        var autofill: AutoFill?
    }

    struct CLI: Codable, Equatable, Sendable {
        var value: String
        var footer: String
        var install: Bool
        var sessions: Int
        var problem: String?
    }

    struct Browser: Codable, Equatable, Sendable {
        var available: Bool
        var note: String?
        var rows: [BrowserRow]
        var warnings: [String]
        var lastSeen: String?
        var problem: String?
        var debugging: Debugging?
    }

    struct BrowserRow: Codable, Equatable, Sendable, Identifiable {
        var id: String
        var name: String
        var status: String
        var tone: String
        var note: String?
        var buttons: [BrowserButton]
    }

    struct BrowserButton: Codable, Equatable, Sendable, Hashable {
        var action: String
        var label: String
        var help: String?
    }

    struct Debugging: Codable, Equatable, Sendable {
        var untrusted: String?
        var trusted: [String]
        var error: Bool
    }

    struct AutoFill: Codable, Equatable, Sendable {
        var value: String
        var tone: String
        var button: Bool
    }

    struct Updates: Codable, Equatable, Sendable {
        struct Button: Codable, Equatable, Sendable {
            var label: String
            var help: String
            var action: String
        }

        struct Install: Codable, Equatable, Sendable {
            var text: String
            var ok: Bool
        }

        var supported: Bool
        var version: String
        var footer: String
        var running: Bool?
        var busy: Bool?
        var line: String?
        var tone: String?
        var lastCheck: String?
        var button: Button?
        var progress: Double?
        var note: Tag?
        var autoCheck: Bool?
        var autoInstall: Bool?
        var lastInstall: Install?
    }

    var vaults: [Vault]
    var sync: SyncState
    var security: Security
    var tools: Tools
    var updates: Updates
}
