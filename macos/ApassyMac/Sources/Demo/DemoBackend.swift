import Foundation

/// The answer of a demo area to one call.
enum DemoReply: Sendable {
    case ok(JSONValue)
    case fail(String, String)
    /// A guarded action: the demo shows the owner check, and runs `then` after the demo
    /// passphrase (or Touch ID) confirms it. The call answers the new `state`, with `status`
    /// as its result line ("" when the detail's note says it, as the backend's `state`).
    case ownerCheck(action: String, status: String = "Done.", then: @Sendable () async -> Void)
    /// The same, shown by the floating question window (`owner_check.question`).
    case questionCheck(action: String, then: @Sendable () async -> Void)

    /// Any Encodable value, with snake_case keys as the backend writes them.
    static func encode(_ value: some Encodable) -> DemoReply {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        guard let data = try? encoder.encode(value), let json = try? JSONDecoder().decode(JSONValue.self, from: data) else {
            return .fail("internal", "The demo could not write its answer.")
        }
        return .ok(json)
    }
}

/// One area of the demo: its own synthetic data and calls. No value is a real credential.
protocol DemoArea: Actor {
    /// The answer to `method`, or nil when it is not a call of this area. Calls of an
    /// open vault only come while it is unlocked.
    func handle(_ method: String, _ request: JSONValue) async -> DemoReply?
    /// What this area adds to `state.areas`.
    func summary() async -> JSONValue
}

/// Synthetic data in memory: the window without the Rust backend (`-ApassyDemo`, or a build
/// without `APASSY_FFI`). It answers the calls of `src/desktop/headless` in their shape.
actor DemoBackend: Backend {
    static let passphrase = "demo-passphrase"

    private var locked: Bool
    private var seq: UInt64 = 0
    private var changes: UInt64 = 0
    private var statusText = ""
    private var check: (action: String, question: Bool, status: String, then: @Sendable () async -> Void)?
    private var checkMessage: String?
    private let start: DemoStart
    private let connect: DemoConnect
    private let areas: [(name: String, area: any DemoArea)]

    /// `-ApassyDemoUnlocked` starts on the list, for screenshots. Each backend has its own
    /// data: the Share sheet names the credentials of its vault, Settings its vault list.
    init(unlocked: Bool = false) {
        locked = !unlocked
        let start = DemoStart()
        let vault = DemoVault()
        let connect = DemoConnect()
        self.start = start
        self.connect = connect
        areas = [
            ("vault", vault),
            ("decisions", DemoDecisions()),
            ("agents", DemoAgents()),
            ("settings", DemoSettings(start: start)),
            ("devices", DemoDevices()),
            ("connect", connect),
            ("bouncer", DemoBouncer()),
            ("share", DemoShare(vault: vault)),
        ]
    }

    func send(_ data: Data) async -> Data {
        guard let request = try? JSONDecoder().decode(JSONValue.self, from: data), let method = request["method"].string else {
            return Self.answer(.fail("invalid_input", "The call is not JSON."))
        }
        return Self.answer(await handle(method, request))
    }

    nonisolated func stop() {}

    private func handle(_ method: String, _ request: JSONValue) async -> DemoReply {
        switch method {
        case "state":
            return .ok(await state())
        case "unlock":
            guard request["passphrase"].string == Self.passphrase else {
                return .fail("wrong_passphrase", "The passphrase does not open this vault. The demo passphrase is “\(Self.passphrase)”.")
            }
            locked = false
            return .ok(await state())
        case "lock":
            locked = true
            check = nil
            return .ok(await state())
        case "owner_check_passphrase", "owner_check_touch_id":
            guard let pending = check else { return .fail("invalid_input", "No check is open.") }
            guard method == "owner_check_touch_id" || request["passphrase"].string == Self.passphrase else {
                checkMessage = "The passphrase is wrong. The demo passphrase is “\(Self.passphrase)”."
                return .ok(await state())
            }
            check = nil
            checkMessage = nil
            await pending.then()
            changes += 1
            done(pending.status)
            return .ok(await state())
        case "owner_check_cancel":
            check = nil
            checkMessage = nil
            return .ok(await state())
        default:
            break
        }
        if let reply = await start.handle(method, request) {
            // A start call answers `state`; it can lock or unlock the demo vault.
            if let lock = await start.takeLock() { locked = lock }
            guard case .ok = reply else { return reply }
            changes += 1
            return .ok(await state())
        }
        let connectWhileLocked = await connect.handlesLocked(method)
        guard !locked || connectWhileLocked else { return .fail("locked", "The vault is locked.") }
        // Connect answers `state` with `.ok(.null)`, as its backend calls do.
        if method.hasPrefix("connect"), let reply = await connect.handle(method, request) {
            switch reply {
            case .ok(.null): changes += 1
            case .ownerCheck(let action, let status, let then): check = (action, false, status, then)
            default: return reply
            }
            return .ok(await state())
        }
        for (_, area) in areas {
            guard let reply = await area.handle(method, request) else { continue }
            if case .ownerCheck(let action, let status, let then) = reply {
                check = (action, false, status, then)
                return .ok(await state())
            }
            if case .questionCheck(let action, let then) = reply {
                check = (action, true, "Done.", then)
                return .ok(await state())
            }
            guard case .ok(let result) = reply else { return reply }
            changes += 1
            // An area answers null for an action whose backend call answers `state`.
            guard result == .null else { return reply }
            done()
            return .ok(await state())
        }
        return .fail("invalid_input", "Apassy does not know this call.")
    }

    /// The result line of an action, as the backend's (`state.status`): the window's toast.
    private func done(_ text: String = "Done.") {
        seq += 1
        statusText = text
    }

    private func state() async -> JSONValue {
        var summaries: [String: JSONValue] = [:]
        for (name, area) in areas { summaries[name] = await area.summary() }
        summaries["start"] = await start.summary()
        let ownerCheck: JSONValue = check.map { pending in
            [
                "action": .string(pending.action), "notes": [], "remote_control": nil, "variables": [],
                "accounts": nil, "ready": true, "running": nil, "message": JSONValue(checkMessage),
                "touch_id": false,
                "touch_id_note": .string("Demo: Touch ID is not available. The passphrase is “\(Self.passphrase)”."),
                "question": .bool(pending.question),
            ]
        } ?? .null
        return [
            "has_vault": .bool(await start.hasVault), "locked": .bool(locked), "vault_name": JSONValue(await start.vaultName),
            "changes": .number(Double(changes)),
            "status": ["seq": .number(Double(seq)), "text": .string(statusText), "kind": "ok"],
            "owner_check": ownerCheck,
            "areas": .object(summaries),
        ]
    }

    private static func answer(_ reply: DemoReply) -> Data {
        let envelope: JSONValue = switch reply {
        case .ok(let result): ["ok": true, "result": result]
        case .fail(let code, let message): ["ok": false, "error": ["code": .string(code), "message": .string(message)]]
        case .ownerCheck, .questionCheck: ["ok": false, "error": ["code": "internal", "message": "The demo did not open the check."]]
        }
        return (try? JSONEncoder().encode(envelope)) ?? Data()
    }
}
