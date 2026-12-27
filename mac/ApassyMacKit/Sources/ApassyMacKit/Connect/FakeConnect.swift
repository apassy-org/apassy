import Foundation
import Synchronization

extension FakeTransport {
    static let connectHandlers: [String: Handler] = [
        "account": { fake, _ in
            try fake.success(AccountSnapshot(
                state: "none", text: nil, name: nil, accountId: nil, checkedAt: nil,
                plan: nil, devices: [], recovery: "ok", group: nil, sharedVaults: 0,
                syncedVaults: 0, onlyDevice: false, canRecover: fake.session.state == .unlocked,
                flow: nil
            ))
        },
        // An account without backups.
        "backups": { fake, _ in
            try fake.success(BackupSnapshot(
                state: "ready",
                load: .init(attempt: 1, step: "done", vaults: [], history: nil, error: nil), restore: nil
            ))
        },
        "backup_vaults": { fake, _ in try fake.success(AccountSyncAttempt(attempt: 1)) },
        "backup_cancel": { fake, _ in try fake.success(BackupCancelled(restored: nil)) }
    ]
}

#if DEBUG
/// Fixture replies for previews, renders, and tests. The transport does no I/O.
public final class FakeConnect: Sendable {
    private struct State {
        var fixture: String
        var calls: [String] = []
        var secretReads: Set<UInt64> = []
    }

    private final class Script: Sendable {
        let state: Mutex<State>
        let replies: [String: String]

        init(initial: String, replies: [String: String]) {
            state = Mutex(State(fixture: initial))
            self.replies = replies
        }
    }

    private struct SecretRequest: Decodable {
        let attempt: UInt64
        let kind: AccountSecretKind.RawValue
    }

    private struct Entry: Decodable {
        let request: AccountRequestName
    }

    private struct AccountRequestName: Decodable {
        let op: String
    }

    private let entries: [String: Entry]
    private let script: Script
    public let transport: FakeTransport

    public init(fixtures: Data, initial: String, session: Session.State = .unlocked) throws {
        entries = try JSONDecoder().decode([String: Entry].self, from: fixtures)
        guard let json = try JSONSerialization.jsonObject(with: fixtures) as? [String: [String: Any]],
              entries[initial]?.request.op == "account" else { throw CoreError.invalidInput }
        let replies = try json.mapValues { fixture in
            guard let response = fixture["response"] else { throw CoreError.invalidInput }
            let data = try JSONSerialization.data(withJSONObject: response)
            return String(decoding: data, as: UTF8.self)
        }
        script = Script(initial: initial, replies: replies)
        transport = FakeTransport(state: session)
    }

    public func install() async {
        let operations = Set(entries.values.map(\.request.op)).subtracting(["account_secret"])
        for op in operations {
            await transport.register(op: op) { [script] _, _ in
                try script.state.withLock { state in
                    state.calls.append(op)
                    let fixture = op == "account" ? state.fixture : op
                    guard let reply = script.replies[fixture] else { throw CoreError.invalidInput }
                    return reply
                }
            }
        }
        await transport.registerSecret(op: "account_secret") { [script] _, request in
            let secret = try JSONDecoder().decode(SecretRequest.self, from: request)
            let fixture = secret.kind == AccountSecretKind.linkCode.rawValue ? "account_secret_alternate" : "account_secret"
            return try script.state.withLock { state in
                state.calls.append("account_secret")
                guard state.secretReads.insert(secret.attempt).inserted, let reply = script.replies[fixture] else {
                    throw CoreError.unavailable
                }
                return SecretReply(Array(reply.utf8))
            }
        }
        await transport.registerOwnerCheckFinish(subject: "account") { [script] fake, _ in
            script.state.withLock { $0.calls.append("owner_check_finish") }
            return try fake.success(EmptyResult())
        }
    }

    public func select(_ fixture: String) async {
        precondition(entries[fixture]?.request.op == "account")
        script.state.withLock { $0.fixture = fixture }
        await transport.emit(topics: ["connect"])
    }

    public var calls: [String] { script.state.withLock { $0.calls } }
}
#endif
