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
        }
    ]
}

#if DEBUG
/// Fixture replies for previews, renders, and tests. The transport does no I/O.
public final class FakeConnect: Sendable {
    private struct State {
        var fixture: String
        var calls: [String] = []
        var secretRead = false
    }

    private struct Entry: Decodable {
        let request: AccountRequestName
    }

    private struct AccountRequestName: Decodable {
        let op: String
    }

    private let entries: [String: Entry]
    private let replies: [String: String]
    private let state: Mutex<State>
    public let transport: FakeTransport

    public init(fixtures: Data, initial: String, session: Session.State = .unlocked) throws {
        entries = try JSONDecoder().decode([String: Entry].self, from: fixtures)
        guard let json = try JSONSerialization.jsonObject(with: fixtures) as? [String: [String: Any]],
              entries[initial]?.request.op == "account" else { throw CoreError.invalidInput }
        replies = try json.mapValues {
            let data = try JSONSerialization.data(withJSONObject: $0["response"] as Any)
            return String(decoding: data, as: UTF8.self)
        }
        state = Mutex(State(fixture: initial))
        transport = FakeTransport(state: session)
    }

    public func install() async {
        let operations = Set(entries.values.map(\.request.op)).subtracting(["account_secret"])
        for op in operations {
            await transport.register(op: op) { [self] _, _ in
                try state.withLock { state in
                    state.calls.append(op)
                    let fixture = op == "account" ? state.fixture : op
                    guard let reply = replies[fixture] else { throw CoreError.invalidInput }
                    return reply
                }
            }
        }
        await transport.registerSecret(op: "account_secret") { [self] _, _ in
            try state.withLock { state in
                state.calls.append("account_secret")
                guard !state.secretRead, let reply = replies["account_secret"] else { throw CoreError.unavailable }
                state.secretRead = true
                return SecretReply(Array(reply.utf8))
            }
        }
        await transport.registerOwnerCheckFinish(subject: "account") { [self] fake, _ in
            state.withLock { $0.calls.append("owner_check_finish") }
            return try fake.success(EmptyResult())
        }
    }

    public func select(_ fixture: String) async {
        precondition(entries[fixture]?.request.op == "account")
        state.withLock { $0.fixture = fixture }
        await transport.emit(topics: ["connect"])
    }

    public var calls: [String] { state.withLock { $0.calls } }
}
#endif
