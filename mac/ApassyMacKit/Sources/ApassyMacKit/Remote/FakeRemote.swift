import Foundation

extension FakeTransport {
    static let remoteHandlers: [String: Handler] = [
        "remote_visibility": { fake, _ in try fake.success(EmptyResult()) },
        "remote": { fake, _ in
            try fake.success(FakeRemote.snapshot(.unavailable, unlocked: false))
        }
    ]
}

public enum FakeRemote {
    public enum State: String, CaseIterable, Identifiable, Sendable {
        case unavailable, locked, loading, off, starting, on, onWithAgent, onWithThreeAgents, onWithTenAgents
        case notInstalled, notConnected, policy, portTaken, httpsPublic, failed, offWithAgent

        public var id: String { rawValue }
    }

    static func snapshot(
        _ state: State, unlocked: Bool = true, agents override: [RemoteSnapshot.Agent]? = nil
    ) -> RemoteSnapshot {
        let on = [.starting, .on, .onWithAgent, .onWithThreeAgents, .onWithTenAgents, .policy, .portTaken, .httpsPublic, .failed].contains(state)
        let running = [.on, .onWithAgent, .onWithThreeAgents, .onWithTenAgents].contains(state)
        let problem: RemoteSnapshot.Problem? = switch state {
        case .notInstalled: .init(kind: .notInstalled)
        case .notConnected: .init(kind: .notConnected)
        case .policy: .init(kind: .policy)
        case .portTaken: .init(kind: .portTaken, port: 8443, alternative: 10000)
        case .httpsPublic: .init(kind: .httpsPublic)
        case .failed: .init(kind: .failed, message: "Tailscale did not respond before the time limit. Make sure Tailscale is running, then check again.")
        default: nil
        }
        let agents: [RemoteSnapshot.Agent] = switch state {
        case .onWithAgent, .offWithAgent:
            [.init(id: 1, name: "Remote agent")]
        case .onWithThreeAgents:
            [.init(id: 1, name: "Build agent", lastUsedAt: 1_796_696_400),
             .init(id: 2, name: "Deployment agent", lastUsedAt: 1_796_610_000),
             .init(id: 3, name: "Review agent")]
        case .onWithTenAgents:
            (1...10).map { .init(id: $0, name: "Synthetic agent \($0)", lastUsedAt: 1_796_696_400) }
        default: []
        }
        return RemoteSnapshot(
            available: state != .unavailable, unlocked: unlocked && state != .locked,
            routeOn: on, starting: state == .starting, running: running, loaded: state != .loading,
            address: running ? "https://mac.example.ts.net:8443/mcp" : nil,
            problem: problem, agents: override ?? agents
        )
    }

    public static func transport(_ state: State) async -> FakeTransport {
        let fake = FakeTransport(state: state == .locked ? .locked : .unlocked)
        await Session(state).install(fake)
        return fake
    }

    // Only the fake transport actor reads or writes the fixture.
    private final class Session: @unchecked Sendable {
        var state: State
        var next = 0
        var active: String?
        var agents: [RemoteSnapshot.Agent]

        init(_ state: State) {
            self.state = state
            agents = FakeRemote.snapshot(state).agents
        }

        func install(_ fake: FakeTransport) async {
            let revision = await fake.syntheticSessionRevision
            await fake.register(op: "remote") { [self] fake, _ in
                let current = fake.syntheticSessionRevision == revision
                return try fake.success(FakeRemote.snapshot(state, unlocked: current, agents: current ? agents : []))
            }
            await fake.register(op: "remote_off") { [self] fake, _ in
                state = .off
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_agent_remove") { [self] fake, data in
                let request = try JSONDecoder().decode(RemoteRequest.self, from: data)
                guard agents.contains(where: { $0.id == request.id }) else {
                    return try fake.failure("not_found", "Apassy cannot find this remote agent.")
                }
                agents.removeAll { $0.id == request.id }
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_retry") { [self] fake, _ in
                state = .off
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_on") { fake, _ in try fake.success(EmptyResult()) }
            await fake.registerCallGate(op: "remote_on") { [self] fake, _ in
                guard active == nil else { return try fake.failure("busy", "An owner check is active.") }
                next += 1
                let id = "remote-\(next)"
                active = id
                let (replies, reply) = AsyncStream<OwnerCheckOutcome>.makeStream()
                fake.registerOwnerCheckFinish(subject: "remote") { fake, bytes in
                    let response = try JSONDecoder().decode(CoreRequest.self, from: bytes)
                    if response.checkID == id, let outcome = response.outcome { reply.yield(outcome) }
                    return try fake.success(EmptyResult())
                }
                fake.emitOwnerCheck(.check(check(id, method: .touchID)))
                var iterator = replies.makeAsyncIterator()
                var outcome = await iterator.next()
                if outcome == .usePassphrase {
                    // Use a new check ID for the new method, as the real prompt does.
                    let passphraseID = "\(id)-passphrase"
                    fake.emitOwnerCheck(.cancel(id))
                    fake.registerOwnerCheckFinish(subject: "remote") { fake, bytes in
                        let response = try JSONDecoder().decode(CoreRequest.self, from: bytes)
                        if response.checkID == passphraseID, let outcome = response.outcome { reply.yield(outcome) }
                        return try fake.success(EmptyResult())
                    }
                    fake.emitOwnerCheck(.check(check(passphraseID, method: .passphrase)))
                    outcome = await iterator.next()
                    fake.emitOwnerCheck(.cancel(passphraseID))
                }
                reply.finish()
                fake.emitOwnerCheck(.cancel(id))
                active = nil
                guard fake.syntheticSessionRevision == revision, outcome == .passed || outcome == .passphrase else {
                    return try fake.failure("cancelled", "The owner check ended.")
                }
                state = .on
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
        }

        private func check(_ id: String, method: OwnerCheck.Method) -> OwnerCheck {
            OwnerCheck(
                checkID: id, attempt: UInt64(next), question: nil, method: method,
                title: "Turn on remote access from the internet", reason: "Allow remote agents to reach this Mac.",
                fresh: true, allowPassphrase: method == .touchID, error: nil, subject: "remote"
            )
        }
    }
}
