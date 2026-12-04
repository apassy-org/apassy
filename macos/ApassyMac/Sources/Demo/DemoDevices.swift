import Foundation

/// Settings › Devices of the demo: this Mac, an iPhone with its Apple Watch, a Mac mini
/// that syncs through the relay, and a pairing that a synthetic iPhone answers after a few
/// seconds. No link, word, or address is real. `-ApassyDemoDevices <state>` opens a state
/// for screenshots: choose, pair, words, added, remove, relay-setup, relay-add, relay-devices,
/// turn-off, team, notifications, direct.
actor DemoDevices: DemoArea {
    private struct Device {
        var name: String
        var kind: String
        var detail: String
        var line: String?
        var contact: String?
    }

    private enum Sheet {
        case choose
        case add(kind: String, started: Date, confirmed: Bool)
        case remove(index: Int)
        case relaySetup
        case relayDevices
        case turnOff
        case team
    }

    /// The synthetic device answers this long after the code shows.
    private static let answersAfter: TimeInterval = 5

    private var devices: [Device] = [
        Device(name: "Demo iPhone", kind: "iphone", detail: "iPhone · Approves runs",
               line: "Connected through Apassy Connect", contact: "4 min ago"),
        Device(name: "Demo Apple Watch", kind: "watch", detail: "Apple Watch · Allows requests",
               line: "Connected through Apassy Connect", contact: "1 h ago"),
        Device(name: "Mac mini", kind: "mac", detail: "Mac · Syncs Personal (demo)",
               line: "Syncs through the Apassy relay", contact: "Now"),
    ]
    private var notificationsWorking = true
    private var relayOn = true
    private var requestsOn = true
    private var showAgents = true
    private var directOn = false
    private var wifiListening = false
    private var wifi: [(id: String, name: String)] = []
    private var sheet: Sheet?

    init() {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyDemoDevices"), index + 1 < arguments.count else { return }
        switch arguments[index + 1] {
        case "choose": sheet = .choose
        case "pair": sheet = .add(kind: "iphone", started: .now, confirmed: false)
        case "words": sheet = .add(kind: "iphone", started: .now.addingTimeInterval(-60), confirmed: false)
        case "added": sheet = .add(kind: "iphone", started: .now.addingTimeInterval(-60), confirmed: true)
        case "remove": sheet = .remove(index: 1)
        case "relay-setup":
            relayOn = false
            sheet = .relaySetup
        case "relay-add": sheet = .add(kind: "relay", started: .now, confirmed: false)
        case "relay-devices": sheet = .relayDevices
        case "turn-off": sheet = .turnOff
        case "team": sheet = .team
        case "notifications": notificationsWorking = false
        case "direct":
            directOn = true
            wifiListening = true
            wifi = [(id: "w1", name: "Old Demo iPhone")]
        default: break
        }
    }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        let action = request["action"].string ?? ""
        switch method {
        case "devices":
            return .ok(pane())
        case "devices_action":
            return act(action, request)
        case "devices_add":
            // A Mac joins the Apassy Connect account of the demo: Settings › Connect.
            guard request["kind"].string != "mac" else {
                sheet = nil
                return .fail("connect_account", "This Mac is on Apassy Connect: add the other Mac in Settings › Connect.")
            }
            sheet = .add(kind: request["kind"].string ?? "iphone", started: .now, confirmed: false)
        case "devices_remove":
            guard case .remove(let index) = sheet, index > 0, index <= devices.count else {
                return .fail("invalid_input", "No removal is open.")
            }
            let name = devices[index - 1].name
            sheet = nil
            let watches = request["watches"]
            return .ownerCheck(action: "Remove the device “\(name)” from the requests of this vault?") { [self] in
                await self.remove(index: index - 1, watch: watches == [true])
            }
        case "devices_sheet_close":
            sheet = nil
        case "devices_link":
            guard case .add(let kind, let started, _) = sheet else { return .fail("invalid_input", "No device link is open.") }
            switch action {
            case "confirm":
                return .ownerCheck(action: "Add the device “\(Self.name(kind))” to the requests of this vault?") { [self] in
                    await self.confirm(kind: kind, started: started)
                }
            case "refuse":
                sheet = nil
            case "new":
                sheet = .add(kind: kind, started: .now, confirmed: false)
            default:
                break
            }
        case "devices_notifications":
            notificationsWorking = true
        case "devices_wifi":
            switch action {
            case "listen": wifiListening = request["on"].bool ?? false
            case "remove": wifi.removeAll { $0.id == request["id"].string }
            case "reset": wifi = []
            default: break
            }
        case "devices_team":
            sheet = nil
            return .ownerCheck(action: "Connect the requests of this vault to \(request["url"].string ?? "the server")?") {}
        case "devices_relay":
            return relay(action, request)
        default:
            return nil
        }
        return .ok(.null)
    }

    /// A mark of the open sheet, as the backend's: the window reads `devices` again when
    /// it changes (here, the phase of a pairing).
    func summary() async -> JSONValue {
        guard case .add(_, let started, let confirmed) = sheet else { return .null }
        return ["sheet": .string(confirmed ? "added" : Date.now.timeIntervalSince(started) >= Self.answersAfter ? "words" : "code")]
    }

    private static func name(_ kind: String) -> String {
        switch kind {
        case "watch": "Demo Apple Watch 2"
        case "mac": "Demo MacBook Air"
        default: "Demo iPhone 2"
        }
    }

    private func act(_ action: String, _ request: JSONValue) -> DemoReply {
        switch action {
        case "add":
            sheet = .choose
        case "remove":
            sheet = .remove(index: Int(request["index"].uint64 ?? 0))
        case "route":
            let on = request["on"].bool ?? false
            return .ownerCheck(action: "Turn \(on ? "on" : "off") the direct connection (Tailscale) of this Mac?") { [self] in
                await self.setDirect(on)
            }
        case "requests":
            guard request["on"].bool == true else {
                requestsOn = false
                return .ok(.null)
            }
            return .ownerCheck(action: "Send the requests of this vault to its other devices?") { [self] in
                await self.setRequests(true)
            }
        case "show_agents":
            showAgents = request["on"].bool ?? true
        case "own_server":
            sheet = .team
        default:
            break
        }
        return .ok(.null)
    }

    private func relay(_ action: String, _ request: JSONValue) -> DemoReply {
        switch action {
        case "setup": sheet = .relaySetup
        case "add": sheet = .add(kind: "relay", started: .now, confirmed: false)
        case "devices": sheet = .relayDevices
        case "turn_off_sheet": sheet = .turnOff
        case "enable", "join":
            relayOn = true
            sheet = nil
        case "turn_off":
            relayOn = false
            sheet = nil
        case "remove_device":
            devices.removeAll { $0.kind == "mac" }
        default:
            break
        }
        return .ok(.null)
    }

    private func setDirect(_ on: Bool) { directOn = on }
    private func setRequests(_ on: Bool) { requestsOn = on }

    private func remove(index: Int, watch: Bool) {
        guard devices.indices.contains(index) else { return }
        let removed = devices.remove(at: index)
        if watch, removed.kind == "iphone", devices.indices.contains(index), devices[index].kind == "watch" {
            devices.remove(at: index)
        }
    }

    private func confirm(kind: String, started: Date) {
        sheet = .add(kind: kind, started: started, confirmed: true)
        let device = kind == "relay" ? "mac" : kind
        devices.append(Device(name: Self.name(kind), kind: device, detail: device == "mac" ? "Mac · Syncs Personal (demo)" : "iPhone · Approves runs",
                              line: "Connected through Apassy Connect", contact: "Now"))
    }

    // MARK: The answer

    private func pane() -> JSONValue {
        let thisMac: JSONValue = [
            "index": 0, "name": "Demo MacBook Pro", "kind": "mac", "detail": "Mac · Hosts approvals", "line": nil, "tone": "neutral",
            "last_contact": nil, "button": nil, "waiting": false, "this_mac": true, "under": false,
        ]
        var rows: [JSONValue] = [thisMac]
        var afterPhone = false
        for (offset, device) in devices.enumerated() {
            let under = device.kind == "watch" && afterPhone
            afterPhone = device.kind == "iphone" || under
            rows.append([
                "index": .number(Double(offset + 1)), "name": .string(device.name), "kind": .string(device.kind),
                "detail": .string(device.detail), "line": JSONValue(device.line), "tone": "neutral",
                "last_contact": JSONValue(device.contact), "button": "Remove Device…", "waiting": false,
                "this_mac": false, "under": .bool(under),
            ])
        }
        let notifications: JSONValue = notificationsWorking
            ? ["value": "On", "working": true, "note": nil, "allow": false, "open_settings": false, "check": false, "failed": nil]
            : ["value": "Not allowed yet", "working": false,
               "note": "macOS has not allowed notifications for Apassy yet. Questions still wait in Decisions.",
               "allow": true, "open_settings": true, "check": true, "failed": nil]
        let direct: JSONValue = [
            "on": .bool(directOn), "enabled": true, "note": nil,
            "help": "Only devices in your Tailscale network can connect. Nothing opens to the internet. Switching needs Touch ID. It stops when the vault locks.",
            "address": directOn ? "100.101.7.12:8444" : nil,
            "words": directOn ? "maple river candle orbit velvet harbor" : nil,
            "words_help": "Six words from this Mac's certificate. Your iPhone shows them in Settings → Devices.",
            "starting": false, "problem": nil, "port": nil,
        ]
        let wifiValue: JSONValue = wifi.isEmpty && !wifiListening ? .null : [
            "end": "Wi-Fi pairing ends in two versions.",
            "help": "The iPhone app now uses Apassy Connect or the direct connection (Tailscale), on any network.",
            "listening": .bool(wifiListening), "starting": false, "failed": nil,
            "devices": .array(wifi.map { ["id": .string($0.id), "name": .string($0.name), "paired": "Paired 12 Sep", "last_contact": "Yesterday"] }),
        ]
        return [
            "this_mac": ["name": "Demo MacBook Pro", "notifications": notifications],
            "status_line": .string("\(devices.count + 1) devices"),
            "devices": .array(rows),
            "notes": [],
            "legacy": nil,
            "direct": direct,
            "approvals": ["move_here": false, "move_connect": false, "connect_pending": nil, "old_server_entry": nil],
            "requests": [
                "on": .bool(requestsOn), "enabled": true, "note": requestsOn ? nil : "Off. Only this Mac sees requests.", "fix": nil,
                "help": "End-to-end encrypted. The server sees no command or credential. Requests also reach your other devices of this vault.",
                "show_agents": requestsOn ? .bool(showAgents) : nil,
                "show_agents_help": "Your iPhone and your other Macs of this vault show this Mac's agents.",
            ],
            "own_server": nil,
            "wifi": wifiValue,
            "relay": [
                "vault": "Personal (demo)", "on": .bool(relayOn), "connect": false, "label": "Apassy relay", "folder": nil,
                "tag": relayOn ? ["text": "Saved to the relay", "tone": "good"] : nil,
                "line": relayOn ? "Received by Mac mini 2 minutes ago." : nil,
                "removed": false, "syncing": false, "progress": [],
            ],
            "sheet": sheetValue(),
        ]
    }

    private func sheetValue() -> JSONValue {
        switch sheet {
        case nil:
            return .null
        case .choose:
            return [
                "kind": "choose", "title": "Add a Device", "text": "What are you adding?",
                "kinds": [["code": "iphone", "label": "iPhone"], ["code": "watch", "label": "Apple Watch"], ["code": "mac", "label": "Mac"]],
            ]
        case .remove(let index):
            let device = devices.indices.contains(index - 1) ? devices[index - 1] : devices[0]
            let watches: JSONValue = device.kind == "iphone" && devices.contains { $0.kind == "watch" }
                ? [["name": "Demo Apple Watch", "remove": true]] : []
            return ["kind": "remove", "title": .string("Remove \(device.name)?"), "text": "It can no longer see or answer requests.", "watches": watches]
        case .add(let kind, let started, let confirmed):
            return addValue(kind: kind, started: started, confirmed: confirmed)
        case .relaySetup:
            return [
                "kind": "relay_setup", "vault": "Personal (demo)", "connect": false, "url": "https://relay.example.com",
                "device_name": "Demo MacBook Pro", "hosted_url": "https://relay.example.com", "join": nil, "progress": [], "error": nil,
                "texts": [
                    "lead": "The relay keeps one encrypted copy of this vault and passes the changes of each Mac to the others within seconds. It never gets the passphrase, so it cannot open the vault.",
                    "code": "The operator of the relay gives you a team code. It works once. Apassy makes a key for this Mac and keeps it in the vault.",
                    "codeless": "No team code needed. Apassy makes a key for this Mac, keeps it in the vault, and uploads the encrypted copy.",
                    "node": "Your own node keeps the encrypted copy of this vault on your Linux machine, over your tailnet. On the node, run “apassy pair” and paste the link that it prints.",
                    "join": "For a vault that is on the relay already. On the Mac that syncs it, select “Add a Device…” and copy the link. Apassy merges the relay copy with this vault.",
                    "connect": "Your Apassy Connect account keeps one encrypted copy of this vault.",
                    "merge": "Type the passphrase of the relay copy.",
                ],
            ]
        case .relayDevices:
            return [
                "kind": "relay_devices", "title": "Macs That Sync “Personal (demo)”",
                "text": "Each Mac has its own key on the relay. A removed Mac keeps its copy of the vault and the passphrase: to lock a person out, also change the passphrase and rotate each credential.",
                "loading": false,
                "list": .array([["id": 1, "name": "Demo MacBook Pro", "current": true, "seen": "Last seen just now"]]
                    + (devices.contains { $0.kind == "mac" } ? [["id": 2, "name": "Mac mini", "current": false, "seen": "Last seen 2 minutes ago"]] : [])),
                "error": nil, "removing": nil, "removed": false,
                "remove_text": "It keeps its vault but stops syncing, and it can no longer answer the questions of this vault.",
            ]
        case .turnOff:
            return [
                "kind": "relay_turn_off", "title": "Stop Syncing “Personal (demo)” Through the Relay?",
                "text": "Apassy stops merging this vault, and its key for the relay leaves the vault. The vault on this Mac stays. This Mac is the last Mac of the relay team: the copy on the relay stays unless you delete it now.",
                "last": true, "delete_text": "Apassy deletes every version of the copy on the relay. The vault on this Mac stays.",
                "button": "Turn Off", "enabled": true, "progress": [],
            ]
        case .team:
            return [
                "kind": "team_server", "title": "Use Your Own Server", "text": "Requests of this vault go through a server that you run.",
                "footer": "Connecting needs Touch ID or the passphrase.", "url": "", "device_name": "Demo MacBook Pro",
                "notice": nil, "busy": false, "error": nil,
            ]
        }
    }

    private func addValue(kind: String, started: Date, confirmed: Bool) -> JSONValue {
        let name = Self.name(kind)
        let base: [String: JSONValue] = [
            "kind": "add", "mode": kind == "relay" ? "mac" : "iphone", "progress": [], "error": nil, "can_new_link": false,
            "older_links": [], "deciding": false, "cancel": true,
        ]
        var step: [String: JSONValue]
        if confirmed {
            step = [
                "step": "result", "title": .string("\(name) Is Added"), "good": true,
                "lines": kind == "watch" ? ["An Apple Watch allows a request once, on a wrist."] : [], "again": [], "older": nil, "cancel": false,
            ]
        } else if Date.now.timeIntervalSince(started) >= Self.answersAfter {
            step = [
                "step": "words", "title": .string("\(name) Wants to Join"), "text": "Check that both show the same words.",
                "asking": ["id": 7, "name": .string(name), "kind": .string(kind == "relay" ? "mac" : kind),
                           "words": "amber canyon lantern meadow pebble violet", "watch_line": kind == "watch" ? "An Apple Watch allows a request once, on a wrist." : nil],
            ]
        } else {
            let link = "https://relay.example.com/link#demo-not-a-real-link"
            let (title, text): (String, String) = switch kind {
            case "watch": ("Scan with Your iPhone", "On the iPhone: Apassy › Settings › Devices › Add Apple Watch, then scan this code.")
            case "mac": ("Paste on the Other Mac", "On the other Mac, open this vault, then paste this link in Add a Device….")
            case "relay": ("Add a Device to “Personal (demo)”", "On an iPhone, open Apassy, select “Add your vault”, and scan this code. On another Mac, open Apassy, select “Use a vault from another Mac”, then Apassy relay, and paste the link.")
            default: ("Scan with Your iPhone", "On the iPhone: Apassy › Agents › Connect this iPhone, then scan this code.")
            }
            step = [
                "step": "code", "title": .string(title), "text": .string(text), "device": .string(kind),
                "qr": kind == "mac" ? nil : .string(link),
                "link": kind == "mac" ? "https://relay.example.com/link#…" : kind == "relay" ? .string(link) : nil,
                "copy": .bool(kind == "mac" || kind == "relay"),
                "expires_at": .number(started.timeIntervalSince1970 + 600), "expired_text": "The code expired.",
                "waiting": .bool(kind == "relay"),
            ]
        }
        return .object(base.merging(step) { $1 })
    }
}
