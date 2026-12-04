import Foundation

/// Apassy Connect in the demo: a signed-in family account with devices, a plan, shared
/// vaults, links, and people, and the sign-in flows, in the shape of `connect` and
/// `connect_start` (`src/desktop/headless/connect.rs`). No code here is a real one.
///
/// `-ApassyDemoConnect none|signed_out|loading|unreachable|removed|old_file|account|member`
/// picks the state; `-ApassyDemoConnectSheet <kind>` opens a sheet (create, recovery,
/// recover, picker, waiting, active, add_device, words, device_added, join_account,
/// join_waiting, joined, invite, invite_link, seats, join_group, join_sent, revoke, delete,
/// remove_member, share_pick, share_code, share_match, store);
/// `-ApassyDemoConnectStart join|signed_out|open|empty|ready|join_waiting` shows the start
/// screen's Connect path (without `-ApassyDemoUnlocked`).
actor DemoConnect: DemoArea {
    static let shared = DemoConnect()

    private typealias Data = ConnectData

    private var shown = "account"
    private var member = false
    private var sheet: Data.Sheet?
    private var shareSheet: Data.ShareSheet?
    private var store: StoreJoin?
    private var startPath = false
    private var startAccount = "join"
    private var startStores: [StartConnectData.Store]? = [
        .init(teamId: "t1", name: "Personal", shared: false),
        .init(teamId: "t2", name: "Family", shared: true),
    ]
    private var joinedAt: Date?
    private var planStatus = "active"
    private var devices: [Data.Device] = [
        .init(id: "d1", name: "Ola's MacBook Pro", platform: "mac", kind: "Mac", this: true, verified: true,
              detail: "Mac · Added 21 Sep 2026 · Key c815 2d6e a093", createdAt: 1_790_000_000, lastSeenAt: nil),
        .init(id: "d2", name: "Ola's iPhone", platform: "iphone", kind: "iPhone", this: false, verified: true,
              detail: "iPhone · Added 2 Oct 2026 · Key 4b1e 90aa 7c21", createdAt: 1_791_000_000, lastSeenAt: nil),
        .init(id: "d3", name: "Home Server", platform: "linux", kind: "Linux", this: false, verified: true,
              detail: "Linux · Added 30 Oct 2026 · Key e0d2 113f 58b6", createdAt: 1_793_500_000, lastSeenAt: nil),
    ]
    private var members: [Data.Member] = [
        .init(accountId: "acc_demoola234", name: "Ola", role: "Organizer", pending: false, detail: "Organizer · Since 21 Sep 2026", canRemove: false),
        .init(accountId: "acc_demopiotr2", name: "Piotr", role: nil, pending: false, detail: "Member · Since 3 Oct 2026", canRemove: true),
        .init(accountId: "acc_demozosia3", name: "Zosia", role: nil, pending: true, detail: "Member · Pending", canRemove: true),
    ]
    private var links: [Data.Link] = [
        .init(uuid: "u1", linkId: "l1", title: "Wi-Fi at home", detail: "Expires 12 Dec 2026 · Opened 2 times", canCopy: true, canRevoke: true),
    ]
    private var sharedWithPiotr = true

    /// Synthetic words, plainly not a recovery code of the real word list.
    private static let demoWords = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
        "india", "juliett", "kilo", "lima", "mike", "november", "oscar", "papa",
    ]
    private static let demoCode = "apassy_alk_DEMO-not-a-real-code-0000"
    private static let safety = "maple river lantern copper meadow violet"

    init() {
        let arguments = CommandLine.arguments
        func value(_ flag: String) -> String? {
            guard let index = arguments.firstIndex(of: flag), index + 1 < arguments.count else { return nil }
            return arguments[index + 1]
        }
        if let state = value("-ApassyDemoConnect") {
            shown = state == "member" ? "account" : state
            member = state == "member"
        }
        if let kind = value("-ApassyDemoConnectSheet") {
            (sheet, shareSheet, store) = Self.make(kind)
        }
        if let stage = value("-ApassyDemoConnectStart") {
            startPath = true
            switch stage {
            case "join_waiting":
                startAccount = "join"
                sheet = .init(kind: "join_waiting", words: Self.safety, confirmer: "Ola's MacBook Pro")
                joinedAt = .distantFuture
            case "empty":
                startAccount = "open"
                startStores = []
            case "ready":
                startAccount = "open"
                store = StoreJoin(kind: "ready", team: "Personal",
                                  line: "“Personal” is on this Mac, still encrypted. Use the passphrase of the vault on the other Mac.",
                                  tone: "good", button: nil)
            default:
                startAccount = stage
            }
        }
    }

    private func open(_ kind: String) {
        let made = Self.make(kind)
        if let new = made.sheet { sheet = new }
        if let new = made.share { shareSheet = new }
        if let new = made.store { store = new }
    }

    /// The sheet of `kind` for a snapshot or a press.
    private static func make(_ kind: String) -> (sheet: Data.Sheet?, share: Data.ShareSheet?, store: StoreJoin?) {
        var sheet: Data.Sheet?
        var shareSheet: Data.ShareSheet?
        var store: StoreJoin?
        switch kind {
        case "create": sheet = .init(kind: kind, name: "", deviceName: "Ola's MacBook Air")
        case "recovery": sheet = .init(kind: kind, accountId: "acc_demoola234", unrecorded: false)
        case "recover": sheet = .init(kind: kind, deviceName: "Ola's MacBook Air", accountId: "")
        case "picker": sheet = .init(kind: kind, plan: "family", interval: "year", count: 4)
        case "waiting": sheet = .init(kind: kind, stopped: false)
        case "active": sheet = .init(kind: kind, title: "Connect Family Is Active", line: "Renews 10 Dec 2026\nInvite your family in Settings › Connect.")
        case "add_device": sheet = .init(kind: kind, shown: String(Self.demoCode.prefix(26)) + "…", secondsLeft: 540)
        case "words": sheet = .init(kind: kind, deviceName: "Ola's MacBook Air", platform: "mac", words: Self.safety)
        case "device_added": sheet = .init(kind: kind, name: "Ola's MacBook Air", platform: "mac", offerSync: true)
        case "join_account": sheet = .init(kind: kind)
        case "join_waiting": sheet = .init(kind: kind, words: Self.safety, confirmer: "Ola's MacBook Pro")
        case "joined": sheet = .init(kind: kind)
        case "invite": sheet = .init(kind: kind, group: "family", chooseRole: false, role: "member")
        case "invite_link":
            sheet = .init(kind: "invite", group: "family", chooseRole: false, role: "member",
                          link: "https://apassy.wyderka.cc/connect/join#…", expires: "11 Dec 2026")
        case "seats": sheet = .init(kind: kind, group: "family", quantity: 4, max: 10, lead: "Each person after 4 costs €1 a month.")
        case "join_group": sheet = .init(kind: kind, refused: false)
        case "join_sent": sheet = .init(kind: kind, ownerName: "Ola")
        case "revoke": sheet = .init(kind: kind, name: "Ola's iPhone", this: false, detail: "iPhone · Added 2 Oct 2026 · Key 4b1e 90aa 7c21")
        case "delete": sheet = .init(kind: kind)
        case "remove_member": sheet = .init(kind: kind, name: "Piotr", group: "family", leave: false)
        case "share_pick":
            shareSheet = .init(kind: "pick", vault: "Travel", people: [.init(account: "acc_demopiotr2", name: "Piotr")], chosen: 0)
        case "share_code":
            shareSheet = .init(kind: "code", lead: "Send this to Piotr.", expiresAt: UInt64(Date.now.timeIntervalSince1970) + 600)
        case "share_match":
            shareSheet = .init(kind: "match", lead: "“Piotr's MacBook” (Piotr) shares vaults with you. Go on only if the other device shows the same words.", words: Self.safety)
        case "store":
            store = StoreJoin(kind: "ready", team: "Garden",
                              line: "“Garden” is on this Mac, still encrypted. Use the passphrase of the vault on the other Mac.",
                              tone: "good", button: nil)
        default: break
        }
        return (sheet, shareSheet, store)
    }

    /// The calls that work while the demo vault is locked: the start screen's path.
    func handlesLocked(_ method: String) -> Bool {
        method.hasPrefix("connect_start") || method.hasPrefix("connect_store")
            || (startPath && ["connect_act", "connect_sheet"].contains(method))
    }

    func summary() async -> JSONValue {
        [
            "start_path": .bool(startPath),
            "status_line": .string(statusLine),
            "join_requests": .number(Double(members.filter(\.pending).count)),
        ]
    }

    /// `.ok(.null)` answers `state` (DemoBackend writes it).
    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        switch method {
        case "connect":
            advance()
            return .encode(view())
        case "connect_start":
            advance()
            return .encode(startView())
        case "connect_start_open":
            startPath = request["on"].bool ?? false
            return .ok(.null)
        case "connect_act":
            return act(request["action"].string ?? "", request)
        case "connect_sheet":
            return choose(request["choice"].string ?? "", request)
        case "connect_code":
            if sheet?.kind == "recovery" {
                return .ok(["account_id": "acc_demoola234", "words": .array(Self.demoWords.map(JSONValue.string))])
            }
            if sheet?.kind == "add_device" || shareSheet?.kind == "code" { return .ok(["code": .string(Self.demoCode)]) }
            return .fail("not_found", "No code is shown. Apassy shows a code one time.")
        case "connect_copy", "connect_link":
            if method == "connect_link", request["action"].string == "revoke" {
                links.removeAll { $0.linkId == request["link_id"].string }
            }
            return .ok(.null)
        case "connect_share_act":
            return shareAct(request["action"].string ?? "", request)
        case "connect_share_sheet":
            return shareChoose(request["choice"].string ?? "")
        case "connect_store_use":
            store = StoreJoin(kind: "ready", team: "Personal",
                              line: "“Personal” is on this Mac, still encrypted. Use the passphrase of the vault on the other Mac.",
                              tone: "good", button: nil)
            return .ok(.null)
        case "connect_store_open":
            guard request["passphrase"].string == DemoBackend.passphrase else {
                return .fail("wrong_passphrase", "The passphrase does not open this copy. The demo passphrase is “\(DemoBackend.passphrase)”.")
            }
            store = nil
            return .ok(.null)
        case "connect_store_cancel", "connect_store_take", "connect_stores_again":
            if method == "connect_store_cancel" { store = nil }
            return .ok(.null)
        default:
            return nil
        }
    }

    // MARK: Presses

    private func act(_ action: String, _ request: JSONValue) -> DemoReply {
        switch action {
        case "create": open("create")
        case "add_this_mac": open("join_account")
        case "recover": open("recover")
        case "sign_in":
            if startPath { startAccount = "open" } else { shown = "account" }
        case "choose_plan": open("picker")
        case "manage_billing": break
        case "add_device": open("add_device")
        case "revoke":
            guard let device = devices.first(where: { $0.id == request["device_id"].string }) else {
                return .fail("not_found", "This device is not in the account any more.")
            }
            sheet = .init(kind: "revoke", name: device.name, this: device.this, detail: device.detail)
        case "forget_removed": sheet = .init(kind: "forget_removed")
        case "forget_old":
            return .ownerCheck(action: "Remove this Mac's account file of an earlier Apassy?") { [self] in await self.set(shown: "none") }
        case "invite": open("invite")
        case "confirm_member":
            let id = request["account_id"].string
            return .ownerCheck(action: "Confirm Zosia in your Connect Family?") { [self] in await self.confirm(id) }
        case "remove_member":
            let name = members.first { $0.accountId == request["account_id"].string }?.name ?? ""
            sheet = .init(kind: "remove_member", name: name, group: "family", leave: false)
        case "change_seats": open("seats")
        case "leave": sheet = .init(kind: "remove_member", name: "Ola", group: "family", leave: true)
        case "join_group": open("join_group")
        case "new_recovery_code":
            return .ownerCheck(action: "Make a new recovery code for the Connect account acc_demoola234? The old code stops working.") { [self] in
                await self.openSheet("recovery")
            }
        case "delete": open("delete")
        default: break
        }
        return .ok(.null)
    }

    private func choose(_ choice: String, _ request: JSONValue) -> DemoReply {
        guard let open = sheet else { return .fail("not_found", "No Connect sheet is open.") }
        if choice == "cancel" {
            sheet = nil
            return .ok(.null)
        }
        switch (open.kind, choice) {
        case ("create", "go"):
            guard !(request["name"].string ?? "").trimmed.isEmpty else { return .fail("invalid_input", "Type your name.") }
            shown = "account"
            planStatus = "none"
            self.open("recovery")
        case ("recover", "go"):
            return .ownerCheck(action: "Recover the Connect account acc_demoola234 on this Mac?") { [self] in await self.openSheet("recovery") }
        case ("picker", "go"): self.open("waiting")
        case ("waiting", "check_again"): sheet?.stopped = false
        case ("waiting", "open_again"): break
        case ("add_device", "try_again"): break
        case ("words", "go"):
            return .ownerCheck(action: "Add “Ola's MacBook Air” to your Connect account?") { [self] in await self.openSheet("device_added") }
        case ("revoke", "go"), ("forget_removed", "go"):
            let name = open.name ?? "this Mac"
            return .ownerCheck(action: "Remove \(name) from your Connect account?") { [self] in await self.remove(name) }
        case ("join_account", "go"):
            guard !(request["code"].string ?? "").trimmed.isEmpty else { return .fail("invalid_input", "Paste the code of the other device.") }
            self.open("join_waiting")
            joinedAt = Date.now.addingTimeInterval(4)
        case ("joined", _):
            sheet = nil
            if startPath { startAccount = "open" } else { shown = "account" }
        case ("invite", "go"): self.open("invite_link")
        case ("remove_member", "go"):
            let name = open.name ?? ""
            return .ownerCheck(action: open.leave == true ? "Leave the Connect Family?" : "Remove \(name) from your Connect Family?") { [self] in
                await self.removeMember(name)
            }
        case ("seats", "go"):
            return .ownerCheck(action: "Change the people of your Connect Family to \(request["quantity"].uint64 ?? 4)?") { [self] in await self.close() }
        case ("join_group", "go"): self.open("join_sent")
        case ("delete", "go"):
            return .ownerCheck(action: "Delete the Connect account acc_demoola234?") { [self] in await self.set(shown: "none") }
        default:
            sheet = nil
        }
        return .ok(.null)
    }

    private func shareAct(_ action: String, _ request: JSONValue) -> DemoReply {
        switch action {
        case "share_with":
            shareSheet = .init(kind: "pick", vault: request["vault"].string, people: [.init(account: "acc_demopiotr2", name: "Piotr")], chosen: 0)
        case "accept": shareSheet = .init(kind: "paste")
        case "stop", "leave":
            shareSheet = .init(kind: "end", name: request["name"].string, leave: action == "leave")
        case "join":
            return .ownerCheck(action: "Join “Garden”, shared by Piotr?") { [self] in await self.openStore() }
        case "download": open("store")
        default: break
        }
        return .ok(.null)
    }

    private func shareChoose(_ choice: String) -> DemoReply {
        guard let open = shareSheet else { return .fail("not_found", "No sheet of Shared Vaults is open.") }
        shareSheet = nil
        switch (open.kind, choice) {
        case ("pick", "go"): self.open("share_code")
        case ("paste", "go"): self.open("share_match")
        case ("match", "go"), ("confirm", "go"):
            return .ownerCheck(action: "Trust “Piotr's MacBook” (Piotr) for shared vaults?") { [self] in await self.shareDone() }
        case ("end", "go"):
            return .ownerCheck(action: "Stop sharing “Family” with Piotr?") { [self] in await self.stopSharing() }
        default: break
        }
        return .ok(.null)
    }

    // MARK: Steps after an owner check

    private func set(shown: String) { self.shown = shown; sheet = nil }
    private func openSheet(_ kind: String) { open(kind) }
    private func close() { sheet = nil }
    private func openStore() { open("store") }
    private func confirm(_ id: String?) {
        if let index = members.firstIndex(where: { $0.accountId == id }) {
            members[index].pending = false
            members[index].detail = "Member · Since 4 Dec 2026"
        }
    }
    private func remove(_ name: String) {
        sheet = nil
        if let device = devices.first(where: { $0.name == name }), device.this { shown = "none" }
        devices.removeAll { $0.name == name && !$0.this }
    }
    private func removeMember(_ name: String) { sheet = nil; members.removeAll { $0.name == name } }
    private func stopSharing() { sharedWithPiotr = false }
    private func shareDone() { shareSheet = .init(kind: "done", title: "Shared with Piotr", line: "Their shared vaults show in Settings › Connect.") }

    /// The other device confirms the join a few seconds after the words show.
    private func advance() {
        if let at = joinedAt, Date.now >= at, sheet?.kind == "join_waiting" {
            joinedAt = nil
            sheet = .init(kind: "joined")
        }
    }

    // MARK: Views

    private var statusLine: String {
        switch shown {
        case "account": member ? "Managed by Ola" : planStatus == "none" ? "No plan" : "Connect Family · 2 of 4 people"
        case "none": "Not on Connect"
        case "removed": "Removed from the account"
        case "unreachable": "Connect unreachable"
        case "old_file": "Join the account again"
        default: "Signed out"
        }
    }

    private func view() -> Data {
        var shownValue = Data.Shown(kind: shown, name: shown == "none" ? nil : "Ola Nowak", deviceName: "Ola's MacBook Pro")
        switch shown {
        case "unreachable": shownValue.note = "Apassy Connect could not be reached. Check the internet connection and try again."
        case "removed": shownValue.note = "Apassy Connect removed this Mac from its account. Remove it here too."
        case "old_file": shownValue.note = "This Mac's account file is from an earlier Apassy. Remove this Mac, then add it again from another device."
        case "account": shownValue.account = account()
        default: break
        }
        let account = shownValue.account
        return Data(
            shown: shownValue, statusLine: statusLine, locked: false, busy: false, error: nil,
            plans: plans, sheet: sheet, sheetError: nil,
            share: account == nil ? nil : share(),
            shareSheet: shareSheet,
            links: .init(links: account == nil ? [] : links, unknown: [], error: nil, busy: false),
            store: store, storeError: nil)
    }

    private func account() -> Data.Account {
        let active = planStatus != "none"
        let group: Data.Group? = !active ? nil : member
            ? .init(kind: "family", label: "Family", role: "member", manages: false, managedBy: "Managed by Ola", managedTone: "neutral", members: [])
            : .init(kind: "family", label: "Family", role: "owner", manages: true, managedBy: "Managed by Ola", managedTone: "neutral", members: members)
        return .init(
            accountId: member ? "acc_demopiotr2" : "acc_demoola234", name: member ? "Piotr Nowak" : "Ola Nowak", email: member ? nil : "ola@example.com",
            plan: .init(value: active ? (member ? "Connect Family" : "Connect Family · Renews 10 Dec 2026") : "No plan", tone: "neutral",
                        note: nil, noteTone: nil, canChoose: !active, billing: active && !member, entitled: active),
            seats: active && !member ? .init(label: "People", value: "\(members.filter { !$0.pending }.count) of 4", canChange: true) : nil,
            group: group, canJoinGroup: !active, devices: devices, listVerified: true, listNearlyFull: false,
            recoveryUnseen: false, recoveryChanged: nil, recovered: nil, joinRequests: member ? 0 : members.filter(\.pending).count)
    }

    private func share() -> Data.Share {
        let piotr = Data.Person(name: "Piotr", label: "“Piotr's MacBook” (Piotr)", account: "acc_demopiotr2",
                                state: sharedWithPiotr ? nil : "Ended", stateTone: "neutral", problem: nil, ended: !sharedWithPiotr, reset: false)
        let zosia = Data.Person(name: "Zosia", label: "Zosia", account: "acc_demozosia3", state: "Not joined", stateTone: "neutral",
                                problem: nil, ended: false, reset: false)
        return .init(
            own: member ? [] : [
                .init(teamId: "t2", vault: "Family", people: [piotr]),
                .init(teamId: "t3", vault: "Travel", people: [zosia]),
            ],
            others: [
                .init(teamId: "t9", owner: "acc_demopiotr2", ownerName: "“Piotr's MacBook” (Piotr)", title: "Garden · Piotr",
                      joined: false, line: nil, checking: false, download: false, left: false),
            ],
            claims: [], inGroup: true, busy: false, error: nil, notes: [])
    }

    private var plans: Data.Plans {
        .init(currency: "eur", offers: [
            .init(plan: "personal", name: "Connect Personal", included: 1, max: 1, counted: false, unitLabel: "Seats", prices: [
                .init(interval: "month", amount: 300, extra: nil, text: "€3", unit: "a month", line: "One person and all of their devices"),
                .init(interval: "year", amount: 3000, extra: nil, text: "€30", unit: "a year", line: "One person and all of their devices"),
            ]),
            .init(plan: "family", name: "Connect Family", included: 4, max: 10, counted: true, unitLabel: "People", prices: [
                .init(interval: "month", amount: 500, extra: 100, text: "€5", unit: "a month", line: "4 people; each further person €1 a month"),
                .init(interval: "year", amount: 5000, extra: 1000, text: "€50", unit: "a year", line: "4 people; each further person €10 a year"),
            ]),
            .init(plan: "team", name: "Connect Team", included: 1, max: 250, counted: true, unitLabel: "Seats", prices: [
                .init(interval: "month", amount: 400, extra: 400, text: "€4", unit: "a member a month", line: "Members, roles, and billing per seat"),
                .init(interval: "year", amount: 4000, extra: 4000, text: "€40", unit: "a member a year", line: "Members, roles, and billing per seat"),
            ]),
        ])
    }

    private func startView() -> StartConnectData {
        let note: String? = startAccount == "removed" ? "Apassy Connect removed this Mac from its account." : nil
        return .init(
            account: .init(kind: startAccount, error: nil, note: note),
            stores: startAccount == "open" ? .init(error: nil, list: startStores) : nil,
            store: store, storeError: nil,
            sheet: ["join_account", "join_waiting", "joined"].contains(sheet?.kind ?? "") ? sheet : nil,
            sheetError: nil, busy: false)
    }
}
