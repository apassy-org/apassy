import Foundation

/// The settings of the demo: the values in memory, in the shape of `settings`
/// (`src/desktop/headless/settings.rs`). The vault list is the one of `DemoStart`.
actor DemoSettings: DemoArea {
    private let start: DemoStart
    private var touchID = false
    private var touchIDNote = "Owner checks use the passphrase."
    private var asksFor: String { touchID ? "Touch ID" : "the passphrase" }
    private var ownerFrequency = "5m"
    private var autoLock = "1h"
    private var cliInstalled = false
    private var sessions = 2
    private var chrome = "Connected"
    private var arc = "Not connected"
    private var autoCheck = true
    private var autoInstall = false
    private var checked = "Last check: 2 hours ago"
    private var line = "Apassy is up to date."
    /// The synced folder of each vault, by id.
    private var sync: [String: String] = ["v1": "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Apassy"]

    private static let folders: [(label: String, path: String)] = [
        ("iCloud Drive", "/Users/demo/Library/Mobile Documents/com~apple~CloudDocs/Apassy"),
        ("Dropbox", "/Users/demo/Library/CloudStorage/Dropbox/Apassy"),
    ]

    init(start: DemoStart) {
        self.start = start
    }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        switch method {
        case "settings":
            return .ok(await settings())
        case "sync_folder":
            guard let id = request["id"].string, let folder = request["folder"].string else { return .fail("invalid_input", "Choose a folder.") }
            sync[id] = folder
        case "sync_off":
            sync[request["id"].string ?? ""] = nil
        case "sync_now", "sync_notice_close", "sync_replace_damaged", "cli_end_sessions":
            if method == "cli_end_sessions" { sessions = 0 }
        case "sync_passphrase":
            guard request["passphrase"].string == DemoBackend.passphrase else {
                return .fail("invalid_input", "This passphrase does not open the synced copy. Nothing changed.")
            }
        case "backup":
            return .ownerCheck(action: "Write an encrypted vault backup to \(request["path"].string ?? "")? The vault locks afterwards.") {}
        case "change_passphrase":
            guard request["current"].string == DemoBackend.passphrase else {
                return .fail("wrong_passphrase", "The current passphrase is wrong. The demo passphrase is “\(DemoBackend.passphrase)”.")
            }
        case "touch_id_on":
            guard request["passphrase"].string == DemoBackend.passphrase else {
                return .fail("wrong_passphrase", "The passphrase is wrong. The demo passphrase is “\(DemoBackend.passphrase)”.")
            }
            touchID = true
            touchIDNote = "Owner checks use Touch ID."
        case "touch_id_off":
            touchID = false
            touchIDNote = "Owner checks use the passphrase."
        case "auto_lock":
            autoLock = request["policy"].string ?? autoLock
        case "owner_frequency":
            let policy = request["policy"].string ?? ownerFrequency
            let label = Self.frequencies.first { $0.0 == policy }?.1 ?? policy
            return .ownerCheck(action: "Change how often Apassy asks for \(asksFor) to \(label) on this Mac?") { [self] in
                await self.setFrequency(policy)
            }
        case "cli_install":
            cliInstalled = true
        case "browser_action":
            let connect = request["action"].string == "connect"
            if request["browser"].string == "arc" { arc = connect ? "Connected" : "Not connected" } else { chrome = connect ? "Connected" : "Not connected" }
        case "browser_trust", "browser_untrust", "autofill_open_settings":
            break
        case "update_action":
            if request["action"].string == "check_now" {
                checked = "Last check: just now"
                line = "Apassy is up to date."
            }
        case "update_auto":
            if let on = request["check"].bool { autoCheck = on }
            if let on = request["install"].bool { autoInstall = on }
        default:
            return nil
        }
        return .ok(.null)
    }

    func summary() async -> JSONValue { .null }

    private func setFrequency(_ policy: String) {
        ownerFrequency = policy
    }

    private static let frequencies = [
        ("every_time", "Every time"), ("1m", "1 minute"), ("5m", "5 minutes"),
        ("15m", "15 minutes"), ("1h", "1 hour"), ("until_lock", "Until the Mac locks"),
    ]
    private static let lockTimes = [
        ("never", "Never"), ("15m", "15 minutes"), ("1h", "1 hour"), ("4h", "4 hours"),
        ("session", "When the Mac locks or sleeps"),
    ]

    private func settings() async -> JSONValue {
        let vaults = await start.vaults
        let current = await start.current
        let rows: [JSONValue] = vaults.map { vault in
            let folder = sync[vault.id]
            let label = folder.map { path in Self.folders.first { $0.path == path }?.label ?? URL(fileURLWithPath: path).lastPathComponent }
            let place = vault.path.contains("CloudDocs") ? "iCloud Drive › Apassy" : "On this Mac"
            return [
                "id": .string(vault.id), "name": .string(vault.name), "path": .string(vault.path), "place": .string(place),
                "current": .bool(vault.id == current), "missing": .bool(vault.missing),
                "sync": [
                    "method": .string(label ?? "Not synced"), "relay": false, "folder": JSONValue(folder), "label": JSONValue(label),
                    "file": folder == nil ? nil : .string("\(vault.name.replacingOccurrences(of: " (demo)", with: "")).apassy"),
                    "tag": folder == nil ? nil : ["text": "Saved to sync folder", "tone": "good"],
                    "line": folder == nil ? nil : "This Mac matches the local file in the sync folder. Last folder sync 3 minutes ago.",
                    "needs_passphrase": false, "damaged": false,
                ],
            ]
        }
        let options = { (list: [(String, String)]) -> JSONValue in
            .array(list.map { ["code": .string($0.0), "label": .string($0.1)] })
        }
        let browser = { (id: String, name: String, status: String) -> JSONValue in
            let connected = status == "Connected"
            return [
                "id": .string(id), "name": .string(name), "status": .string(status), "tone": connected ? "good" : "neutral", "note": nil,
                "buttons": connected
                    ? [["action": "disconnect", "label": "Disconnect", "help": nil], ["action": "open_store", "label": "Get the Extension", "help": nil]]
                    : [["action": "connect", "label": "Connect", "help": "Connect opens the Apassy page of the Chrome Web Store in the browser."]],
            ]
        }
        return [
            "vaults": .array(rows),
            "sync": [
                "offered": true,
                "folders": .array(Self.folders.map { ["label": .string($0.label), "path": .string($0.path)] }),
                "notice": nil,
            ],
            "security": [
                "touch_id": ["on": .bool(touchID), "asks_for": .string(asksFor), "can_set_up": true, "busy": false, "note": .string(touchIDNote), "warning": false],
                "owner_frequency": ["value": .string(ownerFrequency), "options": options(Self.frequencies), "enabled": true, "note": nil],
                "auto_lock": ["value": .string(autoLock), "options": options(Self.lockTimes), "enabled": true, "note": nil],
            ],
            "tools": [
                "cli": [
                    "value": cliInstalled ? "~/.local/bin" : "Not installed",
                    "footer": cliInstalled ? "In Terminal: add ~/.local/bin to PATH, then run eval \"$(apassy login)\"." : "Commands never show a secret value.",
                    "install": .bool(!cliInstalled), "sessions": .number(Double(sessions)), "problem": nil,
                ],
                "browser": [
                    "available": true, "note": nil,
                    "rows": [browser("chrome", "Google Chrome", chrome), browser("arc", "Arc", arc)],
                    "warnings": [], "last_seen": "Last request 4 min ago", "problem": nil,
                    "debugging": ["untrusted": nil, "trusted": [], "error": false],
                ],
                "autofill": ["value": "Off", "tone": "warning", "button": true],
            ],
            "updates": [
                "supported": true, "version": "0.5.23 (demo)",
                "footer": "Apassy installs only a newer version that Apple notarized and the Apassy team signed.",
                "running": true, "busy": false, "line": .string(line), "tone": "neutral", "last_check": .string(checked),
                "button": nil, "progress": nil, "note": nil,
                "auto_check": .bool(autoCheck), "auto_install": .bool(autoInstall), "last_install": nil,
            ],
        ]
    }
}
