import Foundation

/// The start screens of the demo: two vaults, the switch, create, open, and restore.
/// `-ApassyDemoStart first|welcome|create|restore|missing` opens a screen for a snapshot;
/// `-ApassyDemoTouchID` turns on Touch ID unlock, `-ApassyDemoTouchIDWaiting` shows it waiting.
actor DemoStart: DemoArea {
    struct Vault: Sendable {
        var id: String
        var name: String
        var path: String
        var missing = false
    }

    private(set) var vaults: [Vault] = [
        Vault(id: "v1", name: "Personal (demo)", path: "/Users/demo/Library/Application Support/Apassy/vaults/Personal.db"),
        Vault(id: "v2", name: "Work (demo)", path: "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Apassy/Work.db"),
    ]
    private(set) var current: String? = "v1"
    private var step = "home"
    private var missing: String?
    private var touchID = CommandLine.arguments.contains("-ApassyDemoTouchID")
        || CommandLine.arguments.contains("-ApassyDemoTouchIDWaiting")
    private var waiting = CommandLine.arguments.contains("-ApassyDemoTouchIDWaiting")
    private var lock: Bool?

    init() {
        let arguments = CommandLine.arguments
        if arguments.contains("-ApassyDemoLong") { vaults[0].name = "Shared Family and Small Business Vault (demo)" }
        guard let index = arguments.firstIndex(of: "-ApassyDemoStart"), index + 1 < arguments.count else { return }
        switch arguments[index + 1] {
        case "first":
            vaults = []
            current = nil
        case "welcome":
            current = nil
            vaults[1].missing = true
        case "missing":
            vaults[1].missing = true
            missing = "v2"
        case let other:
            step = other
        }
    }

    var hasVault: Bool { current != nil }
    var vaultName: String? { vaults.first { $0.id == current }?.name }

    /// A lock or an unlock that the last call asked for, once.
    func takeLock() -> Bool? {
        defer { lock = nil }
        return lock
    }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        switch method {
        case "create":
            guard (request["passphrase"].string ?? "").count >= 12 else {
                return .fail("invalid_input", "The passphrase needs 12 or more characters.")
            }
            let name = request["name"].string.flatMap { $0.isEmpty ? nil : $0 } ?? "Personal"
            guard !vaults.contains(where: { $0.name == name }) else {
                return .fail("invalid_input", "A vault named “\(name)” is in the list already.")
            }
            let id = "v\(vaults.count + 1)"
            vaults.append(Vault(id: id, name: name, path: "/Users/demo/Library/Application Support/Apassy/vaults/\(name).db"))
            current = id
            step = "home"
            lock = false
        case "restore":
            let name = request["name"].string.flatMap { $0.isEmpty ? nil : $0 } ?? "Restored"
            guard request["passphrase"].string == DemoBackend.passphrase else {
                return .fail("wrong_passphrase", "The passphrase does not open this backup. The demo passphrase is “\(DemoBackend.passphrase)”.")
            }
            let id = "v\(vaults.count + 1)"
            vaults.append(Vault(id: id, name: name, path: "/Users/demo/Library/Application Support/Apassy/vaults/\(name).db"))
            current = id
            step = "home"
            lock = true
        case "start_step":
            step = request["step"].string ?? "home"
            if step == "create" { lock = true }
        case "unlock_touch_id":
            guard touchID else { return .fail("not_allowed", "Touch ID unlock is not on for this vault. Type the passphrase.") }
            // The automatic start does not unlock the demo: the screen stays for a look.
            guard request["auto"].bool != true else { return .ok(.null) }
            waiting = false
            lock = false
        case "vault_switch":
            guard let index = vaults.firstIndex(where: { $0.id == request["id"].string }) else {
                return .fail("invalid_input", "This vault is not in the list any more.")
            }
            guard !vaults[index].missing else {
                missing = vaults[index].id
                return .fail("not_allowed", "Apassy cannot find the file of “\(vaults[index].name)”.")
            }
            if current != vaults[index].id { lock = true }
            current = vaults[index].id
            step = "home"
        case "vault_open_file":
            let path = request["path"].string ?? ""
            if let vault = vaults.first(where: { $0.path == path }) {
                current = vault.id
            } else {
                let id = "v\(vaults.count + 1)"
                vaults.append(Vault(id: id, name: URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent, path: path))
                current = id
            }
            lock = true
        case "vault_rename":
            guard let index = vaults.firstIndex(where: { $0.id == request["id"].string }) else { return .fail("invalid_input", "This vault is not in the list any more.") }
            let name = (request["name"].string ?? "").trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return .fail("invalid_input", "Type a name for the vault.") }
            vaults[index].name = name
        case "vault_remove":
            guard request["id"].string != current else {
                return .fail("not_allowed", "The open vault stays in the list. Open another vault first, then remove this one.")
            }
            vaults.removeAll { $0.id == request["id"].string }
            if missing == request["id"].string { missing = nil }
        case "vault_show_in_finder", "vault_list_note_close":
            break
        default:
            return nil
        }
        return .ok(.null)
    }

    func summary() async -> JSONValue {
        let missingVault = vaults.first { $0.id == missing }
        return [
            "step": .string(step),
            "vaults": .array(vaults.map { vault in
                ["id": .string(vault.id), "name": .string(vault.name), "path": .string(vault.path),
                 "missing": .bool(vault.missing), "current": .bool(vault.id == current)]
            }),
            "missing": missingVault.map { vault in
                ["id": .string(vault.id), "name": .string(vault.name),
                 "text": .string("Apassy cannot find the file of “\(vault.name)” at \(vault.path). Move the file back, or remove the vault from the list. Apassy does not delete a file.")]
            } ?? .null,
            "list_note": nil,
            "touch_id": ["ready": .bool(touchID && current != nil), "waiting": .bool(waiting), "note": nil],
            "name_hint": vaults.isEmpty ? "Personal" : nil,
            "sync_folders": [
                ["label": "iCloud Drive", "path": "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Apassy"],
                ["label": "Dropbox", "path": "/Users/demo/Library/CloudStorage/Dropbox/Apassy"],
            ],
        ]
    }
}
