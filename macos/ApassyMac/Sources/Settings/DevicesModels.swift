import SwiftUI

/// `devices`: everything Settings › Devices shows, and the sheet of a flow that is open
/// (`src/desktop/headless/devices.rs`).
struct DevicesData: Codable, Equatable, Sendable {
    struct ThisMac: Codable, Equatable, Sendable {
        var name: String
        var notifications: Notifications
    }

    /// The notification row: the fixes show only while notifications do not work.
    struct Notifications: Codable, Equatable, Sendable {
        var value: String
        var working: Bool
        var note: String?
        var allow: Bool
        var openSettings: Bool
        var check: Bool
        var failed: String?
    }

    struct Device: Codable, Equatable, Sendable, Identifiable {
        var index: Int
        var name: String
        /// mac, iphone, watch, or linux.
        var kind: String
        /// "iPhone · Approves runs": the help of the name.
        var detail: String
        var line: String?
        var tone: String
        var lastContact: String?
        /// "Remove Device…" or "Try Again"; none for this Mac or while the relay revokes it.
        var button: String?
        var waiting: Bool
        var thisMac: Bool
        /// An Apple Watch under its iPhone.
        var under: Bool

        var id: Int { index }

        var symbol: String {
            switch kind {
            case "iphone": "iphone"
            case "watch": "applewatch"
            case "linux": "server.rack"
            default: "laptopcomputer"
            }
        }
    }

    struct Note: Codable, Equatable, Sendable, Hashable {
        var text: String
        var tone: String
    }

    struct Legacy: Codable, Equatable, Sendable {
        var line: String
        /// No other way can add a device: the line shows above the list.
        var blocks: Bool
    }

    struct Problem: Codable, Equatable, Sendable {
        var text: String
        var tone: String
        var action: String?
        var label: String?
    }

    /// The direct connection (Tailscale).
    struct Direct: Codable, Equatable, Sendable {
        var on: Bool
        var enabled: Bool
        var note: String?
        var help: String
        var address: String?
        var words: String?
        var wordsHelp: String
        var starting: Bool
        var problem: Problem?
        var port: Int?
    }

    struct Approvals: Codable, Equatable, Sendable {
        var moveHere: Bool
        var moveConnect: Bool
        /// The note of a move to Apassy Connect that waits for its first approval.
        var connectPending: String?
        /// The help of the old devices still on the old server.
        var oldServerEntry: String?
    }

    /// "Send Requests to My Devices" and "Show Agents on My Other Devices".
    struct Requests: Codable, Equatable, Sendable {
        var on: Bool
        var enabled: Bool
        var note: String?
        var fix: String?
        var help: String
        var showAgents: Bool?
        var showAgentsHelp: String
    }

    struct OwnServer: Codable, Equatable, Sendable {
        var host: String?
        var canSetUp: Bool
    }

    struct Wifi: Codable, Equatable, Sendable {
        struct Device: Codable, Equatable, Sendable, Identifiable {
            var id: String
            var name: String
            var paired: String
            var lastContact: String?
        }

        var end: String
        var help: String
        var listening: Bool
        var starting: Bool
        var failed: String?
        var devices: [Device]
    }

    struct Tag: Codable, Equatable, Sendable {
        var text: String
        var tone: String
    }

    /// Relay sync of the open vault.
    struct Relay: Codable, Equatable, Sendable {
        var vault: String
        var on: Bool
        var connect: Bool
        var label: String
        /// The folder that the vault syncs with now.
        var folder: String?
        var tag: Tag?
        var line: String?
        var removed: Bool
        var syncing: Bool
        var progress: [String]
    }

    var thisMac: ThisMac
    var statusLine: String
    var devices: [Device]
    var notes: [Note]
    var legacy: Legacy?
    var direct: Direct
    var approvals: Approvals
    var requests: Requests?
    var ownServer: OwnServer?
    var wifi: Wifi?
    var relay: Relay?
    var sheet: DevicesSheet?

    var iphones: [Device] { devices.filter { $0.kind == "iphone" || $0.kind == "watch" } }
    var otherMacs: [Device] { devices.filter { !$0.thisMac && ($0.kind == "mac" || $0.kind == "linux") } }
}

/// The sheet of a flow that is open. One shape for every kind; each kind fills its fields.
struct DevicesSheet: Codable, Equatable, Sendable {
    struct Watch: Codable, Equatable, Sendable, Hashable {
        var name: String
        var remove: Bool
    }

    struct Choice: Codable, Equatable, Sendable, Hashable {
        var code: String
        var label: String
    }

    struct Asking: Codable, Equatable, Sendable {
        var id: UInt64
        var name: String
        var kind: String
        var words: String?
        var watchLine: String?
    }

    struct OlderLink: Codable, Equatable, Sendable, Identifiable {
        var id: UInt64
        var name: String
    }

    struct Older: Codable, Equatable, Sendable {
        var kind: String
        var name: String
    }

    struct Step: Codable, Equatable, Sendable, Hashable {
        var title: String
        var line: String?
        /// -1 to come, 0 now, 1 done.
        var state: Int
    }

    struct Moved: Codable, Equatable, Sendable {
        var joined: [String]
        var removed: String?
    }

    struct Join: Codable, Equatable, Sendable {
        var step: String
        var text: String
        var words: String?
        var after: String?
    }

    struct SetupTexts: Codable, Equatable, Sendable {
        var lead: String
        var code: String
        var codeless: String
        var node: String
        var join: String
        var connect: String
        var merge: String
    }

    struct RelayDevice: Codable, Equatable, Sendable, Identifiable {
        var id: UInt64
        var name: String
        var current: Bool
        var seen: String
    }

    /// choose, starting, setup, remove, wifi_notice, add, team_server, team_join,
    /// relay_setup, relay_devices, relay_turn_off.
    var kind: String
    var title: String?
    var text: String?
    var line: String?
    var failed: Bool?
    var watches: [Watch]?
    var kinds: [Choice]?

    // "Add a Device…".
    var mode: String?
    /// making, code, words, result, move, finishing, moved, old_entry.
    var step: String?
    var device: String?
    var qr: String?
    var link: String?
    var copy: Bool?
    var expiresAt: Double?
    var expiredText: String?
    var waiting: Bool?
    var making: Bool?
    var asking: Asking?
    var olderLinks: [OlderLink]?
    var older: Older?
    var progress: [String]?
    var error: String?
    var canNewLink: Bool?
    var deciding: Bool?
    var cancel: Bool?
    var good: Bool?
    var lines: [String]?
    var again: [String]?
    var steps: [Step]?
    var moved: Moved?

    // The team sheets and relay sync.
    var footer: String?
    var url: String?
    var deviceName: String?
    var notice: String?
    var busy: Bool?
    var joining: Bool?
    var words: String?
    var wordsLead: String?
    var wordsAfter: String?
    var vault: String?
    var connect: Bool?
    var hostedUrl: String?
    var join: Join?
    var texts: SetupTexts?
    var loading: Bool?
    var list: [RelayDevice]?
    var removing: String?
    var removed: Bool?
    var removeText: String?
    var last: Bool?
    var deleteText: String?
    var button: String?
    var enabled: Bool?
}

extension DevicesData {
    /// The color of a tone of the backend: only for meaning.
    static func color(_ tone: String) -> Color {
        switch tone {
        case "good": .green
        case "warning": .orange
        case "critical": .red
        default: .secondary
        }
    }

    static func symbol(_ tone: String) -> String {
        tone == "critical" ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill"
    }
}
