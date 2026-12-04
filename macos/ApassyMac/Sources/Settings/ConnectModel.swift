import Foundation
import Observation

/// Apassy Connect: Settings › Connect and the start screen's Connect path
/// (`src/desktop/headless/connect.rs`). The backend runs every step and owner check; the
/// window shows what `connect` (or `connect_start`) answers and sends the owner's presses.
/// A code that a sheet shows comes only from `connect_code`, into that sheet's own state.
@MainActor
@Observable
final class ConnectModel {
    @ObservationIgnored unowned let app: AppModel
    /// The start screen's Connect path (no vault is unlocked), not Settings.
    let start: Bool
    private(set) var data: ConnectData?
    private(set) var startData: StartConnectData?

    init(app: AppModel, start: Bool) {
        self.app = app
        self.start = start
    }

    func reload() async {
        if start {
            startData = try? await app.call("connect_start")
        } else {
            data = app.isOpen ? try? await app.call("connect") : nil
        }
    }

    /// A press that answers `state`. A failure shows in the window's alert.
    func run(_ method: String, _ fields: [String: JSONValue] = [:]) async {
        do {
            try await attempt(method, fields)
        } catch let failure as BackendError {
            show(failure)
        } catch {
            show(BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read."))
        }
    }

    /// A press whose failure the caller shows itself (a sheet, under its fields).
    func attempt(_ method: String, _ fields: [String: JSONValue] = [:]) async throws {
        let new: BackendState = try await app.call(method, fields)
        app.apply(new)
        await reload()
    }

    func act(_ action: String, _ fields: [String: JSONValue] = [:]) async {
        await run("connect_act", fields.merging(["action": .string(action)]) { $1 })
    }

    /// A choice in the open sheet; "go" carries what the owner typed.
    func choose(_ choice: String, _ fields: [String: JSONValue] = [:]) async throws {
        try await attempt("connect_sheet", fields.merging(["choice": .string(choice)]) { $1 })
    }

    func copy(_ what: String) async {
        await run("connect_copy", ["what": .string(what)])
    }

    private func show(_ failure: BackendError) {
        if start { app.error = failure } else { app.settings.error = failure }
    }
}

/// `connect`: everything Settings › Connect shows.
struct ConnectData: Codable, Equatable, Sendable {
    struct Shown: Codable, Equatable, Sendable {
        /// none, signed_out, loading, unreachable, removed, old_file, account.
        var kind: String
        var name: String?
        var deviceName: String?
        var note: String?
        var account: Account?
    }

    struct Account: Codable, Equatable, Sendable {
        var accountId: String
        var name: String
        var email: String?
        var plan: Plan
        var seats: Seats?
        var group: Group?
        var canJoinGroup: Bool
        var devices: [Device]
        var listVerified: Bool
        var listNearlyFull: Bool
        var recoveryUnseen: Bool
        var recoveryChanged: String?
        var recovered: String?
        var joinRequests: Int
    }

    struct Plan: Codable, Equatable, Sendable {
        var value: String
        var tone: String
        var note: String?
        var noteTone: String?
        var canChoose: Bool
        var billing: Bool
        var entitled: Bool
    }

    struct Seats: Codable, Equatable, Sendable {
        var label: String
        var value: String
        var canChange: Bool
    }

    struct Group: Codable, Equatable, Sendable {
        var kind: String
        var label: String
        var role: String
        var manages: Bool
        var managedBy: String
        var managedTone: String
        var members: [Member]
    }

    struct Member: Codable, Equatable, Sendable, Identifiable {
        var accountId: String
        var name: String
        var role: String?
        var pending: Bool
        var detail: String
        var canRemove: Bool
        var id: String { accountId }
    }

    struct Device: Codable, Equatable, Sendable, Identifiable {
        var id: String
        var name: String
        var platform: String
        var kind: String
        var this: Bool
        var verified: Bool
        var detail: String
        var createdAt: UInt64
        var lastSeenAt: UInt64?

        var symbol: String {
            switch platform {
            case "iphone": "iphone"
            case "linux": "server.rack"
            default: "laptopcomputer"
            }
        }
    }

    struct Plans: Codable, Equatable, Sendable {
        var currency: String
        var offers: [Offer]
    }

    struct Offer: Codable, Equatable, Sendable, Identifiable {
        var plan: String
        var name: String
        var included: UInt64
        var max: UInt64
        var counted: Bool
        var unitLabel: String
        var prices: [Price]
        var id: String { plan }

        func price(_ interval: String) -> Price? { prices.first { $0.interval == interval } }

        /// The total in cents: the price, and each person or seat over the included ones.
        func total(_ interval: String, _ count: UInt64) -> UInt64? {
            guard count >= 1, count <= max, let price = price(interval) else { return nil }
            let further = count > included ? count - included : 0
            guard further > 0 else { return price.amount }
            guard let extra = price.extra else { return nil }
            return price.amount + further * extra
        }
    }

    struct Price: Codable, Equatable, Sendable {
        var interval: String
        var amount: UInt64
        var extra: UInt64?
        var text: String
        var unit: String
        var line: String
    }

    /// The open sheet of the account flows. Only the fields of its kind are set.
    struct Sheet: Codable, Equatable, Sendable {
        var kind: String
        var name: String?
        var deviceName: String?
        var accountId: String?
        var unrecorded: Bool?
        var plan: String?
        var interval: String?
        var count: UInt64?
        var stopped: Bool?
        var title: String?
        var line: String?
        var shown: String?
        var secondsLeft: UInt64?
        var platform: String?
        var words: String?
        var offerSync: Bool?
        var this: Bool?
        var detail: String?
        var confirmer: String?
        var note: String?
        var group: String?
        var chooseRole: Bool?
        var role: String?
        var link: String?
        var expires: String?
        var leave: Bool?
        var quantity: UInt64?
        var max: UInt64?
        var lead: String?
        var refused: Bool?
        var ownerName: String?
    }

    struct Share: Codable, Equatable, Sendable {
        var own: [OwnStore]
        var others: [OtherStore]
        var claims: [Claim]
        var inGroup: Bool
        var busy: Bool
        var error: String?
        var notes: [String]
    }

    struct OwnStore: Codable, Equatable, Sendable, Identifiable {
        var teamId: String
        var vault: String
        var people: [Person]
        var id: String { teamId }
    }

    struct Person: Codable, Equatable, Sendable, Identifiable {
        var name: String
        var label: String
        var account: String
        var state: String?
        var stateTone: String?
        var problem: String?
        var ended: Bool
        var reset: Bool
        var id: String { account }
    }

    struct OtherStore: Codable, Equatable, Sendable, Identifiable {
        var teamId: String
        var owner: String
        var ownerName: String
        var title: String
        var joined: Bool
        var line: String?
        var checking: Bool
        var download: Bool
        var left: Bool
        var id: String { teamId + owner }
    }

    struct Claim: Codable, Equatable, Sendable, Identifiable {
        var teamId: String
        var vault: String
        var line: String
        var id: String { teamId }
    }

    struct ShareSheet: Codable, Equatable, Sendable {
        struct Pick: Codable, Equatable, Sendable, Hashable {
            var account: String
            var name: String
        }

        var kind: String
        var vault: String?
        var people: [Pick]?
        var chosen: Int?
        var lead: String?
        var expiresAt: UInt64?
        var words: String?
        var name: String?
        var leave: Bool?
        var title: String?
        var line: String?
    }

    struct Links: Codable, Equatable, Sendable {
        var links: [Link]
        var unknown: [Link]
        var error: String?
        var busy: Bool
    }

    struct Link: Codable, Equatable, Sendable, Identifiable {
        var uuid: String
        var linkId: String
        var title: String
        var detail: String
        var canCopy: Bool
        var canRevoke: Bool
        var id: String { linkId }
    }

    var shown: Shown
    var statusLine: String
    var locked: Bool
    var busy: Bool
    var error: String?
    var plans: Plans?
    var sheet: Sheet?
    var sheetError: String?
    var share: Share?
    var shareSheet: ShareSheet?
    var links: Links
    var store: StoreJoin?
    var storeError: String?
}

/// The download of a vault store of the account: its step and the owner's one button.
struct StoreJoin: Codable, Equatable, Sendable {
    /// downloading, ready, opening, passphrase, departed, without_history, sending, waiting.
    var kind: String
    var team: String
    var line: String
    var tone: String
    var button: String?
}

/// `connect_start`: the start screen's Connect path.
struct StartConnectData: Codable, Equatable, Sendable {
    struct Account: Codable, Equatable, Sendable {
        /// join, old_file, opening, signed_out, removed, open.
        var kind: String
        var error: String?
        var note: String?
    }

    struct Stores: Codable, Equatable, Sendable {
        var error: String?
        var list: [Store]?
    }

    struct Store: Codable, Equatable, Sendable, Identifiable {
        var teamId: String
        var name: String
        var shared: Bool
        var id: String { teamId }
    }

    var account: Account
    var stores: Stores?
    var store: StoreJoin?
    var storeError: String?
    var sheet: ConnectData.Sheet?
    var sheetError: String?
    var busy: Bool
}

/// `state.areas.connect`.
struct ConnectSummary: Codable, Equatable, Sendable {
    var startPath: Bool
    var statusLine: String?
    var joinRequests: Int
}

extension BackendState {
    var connect: ConnectSummary? {
        guard let data = try? JSONEncoder().encode(areas["connect"]) else { return nil }
        return try? Client.decoder.decode(ConnectSummary.self, from: data)
    }
}
